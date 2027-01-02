use std::fs::{self, File, Metadata};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::Path;

use bytes::Bytes;
use docket_spec::{Blake3Digest, CaseId, KeyDomain, RevisionNumber};
use tempfile::{NamedTempFile, TempPath};

use crate::fs_guard::{FsRoot, check_identity, file_metadata, open_regular_readonly};
#[cfg(unix)]
use crate::fs_guard::{private_file, sync_directory};
use crate::store::{
    Entry, MAX_CIPHERTEXT_BYTES, MAX_META_BYTES, Store, VAULT_META_PATH, parse_meta,
};
use crate::{
    BackendHealth, BoxFuture, RefKey, RefPage, SanitizedVaultReader, VaultError, VaultMeta,
    object_rel_path, paginate_refs, proof_rel_path, ref_rel_path,
};

/// Path guard for a staged file inside `<vault>/.tmp/` that auto-removes the temp file on drop.
#[derive(Debug)]
pub struct StagedVaultPath {
    path: TempPath,
}

/// A private (`0600`) staged file inside `<vault>/.tmp/` for streaming writes to [`LocalFsVault`].
/// Automatically removes the temp file on drop unless published via
/// [`LocalFsVault::persist_object_file`] or [`LocalFsVault::persist_ref_file`].
#[derive(Debug)]
pub struct StagedVaultFile {
    staged: NamedTempFile,
}

impl StagedVaultFile {
    #[must_use]
    pub fn as_file(&self) -> &File {
        self.staged.as_file()
    }

    pub fn as_file_mut(&mut self) -> &mut File {
        self.staged.as_file_mut()
    }

    /// Splits into `(file, path_guard)` matching [`Self::from_parts`] and Rust's tuple drop order:
    /// `.0` (`File`) closes before `.1` (`StagedVaultPath`) unlinks when stored in a tuple.
    /// Callers binding them to separate local variables should declare `path_guard` before `file`
    /// so reverse-order local drops still close the file before unlinking.
    #[must_use]
    pub fn into_parts(self) -> (File, StagedVaultPath) {
        let (file, path) = self.staged.into_parts();
        (file, StagedVaultPath { path })
    }

    #[must_use]
    pub fn from_parts(file: File, path: StagedVaultPath) -> Self {
        Self {
            staged: NamedTempFile::from_parts(file, path.path),
        }
    }
}

impl Write for StagedVaultFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.staged.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.staged.flush()
    }
}

#[cfg(windows)]
fn persist_file(
    mut staged: NamedTempFile,
    path: &Path,
    noclobber: bool,
) -> Result<File, tempfile::PersistError> {
    const MAX_ATTEMPTS: u32 = 12;
    let mut attempt = 0_u32;
    loop {
        let res = if noclobber {
            staged.persist_noclobber(path)
        } else {
            staged.persist(path)
        };
        match res {
            Ok(file) => return Ok(file),
            Err(err)
                if attempt + 1 < MAX_ATTEMPTS
                    && matches!(err.error.raw_os_error(), Some(5 | 32)) =>
            {
                attempt += 1;
                staged = err.file;
                std::thread::sleep(std::time::Duration::from_millis(u64::from(attempt) * 5));
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(not(windows))]
fn persist_file(
    staged: NamedTempFile,
    path: &Path,
    noclobber: bool,
) -> Result<File, tempfile::PersistError> {
    if noclobber {
        staged.persist_noclobber(path)
    } else {
        staged.persist(path)
    }
}

/// A dedicated filesystem CAS. Its futures perform blocking filesystem I/O when polled.
#[derive(Debug, Clone)]
pub struct LocalFsVault {
    root: FsRoot,
    backend_id: String,
    noclobber: bool,
}

impl LocalFsVault {
    /// Tightens permissions on an existing root without creating any directories.
    pub fn open_existing(root: impl AsRef<Path>) -> Result<Self, VaultError> {
        Self::open(root.as_ref(), false)
    }

    pub fn open_or_create(root: impl AsRef<Path>) -> Result<Self, VaultError> {
        Self::open(root.as_ref(), true)
    }

    /// Opens an existing filesystem vault for sanitized reads without changing its permissions
    /// or creating any files. On Unix, the reader rejects vault paths with group or other access.
    pub fn open_readonly(
        root: impl AsRef<Path>,
    ) -> Result<impl SanitizedVaultReader + 'static, VaultError> {
        FsRoot::open_readonly(root.as_ref())
    }

    fn open(root: &Path, create: bool) -> Result<Self, VaultError> {
        Ok(Self {
            root: FsRoot::open(root, create)?,
            backend_id: "primary".into(),
            noclobber: false,
        })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        self.root.path()
    }

    #[must_use]
    pub fn with_backend_id(mut self, id: impl Into<String>) -> Self {
        self.backend_id = id.into();
        self
    }

    /// Makes objects and refs write-once. Metadata is always write-once, proofs stay replaceable.
    #[must_use]
    pub fn with_noclobber_writes(mut self, enabled: bool) -> Self {
        self.noclobber = enabled;
        self
    }

    fn open_verified_file(&self, rel: &str) -> Result<(File, u64), VaultError> {
        let _lock = self.root.lock_entry_shared(rel)?;
        let (file, meta) = self.root.open_entry(rel)?;
        Ok((file, meta.len()))
    }

    /// Opens a verified private object file under the object bucket's shared lock.
    pub fn open_object_file(
        &self,
        domain: KeyDomain,
        digest: &Blake3Digest,
    ) -> Result<(File, u64), VaultError> {
        self.open_verified_file(&object_rel_path(domain, digest))
    }

    /// Opens a verified private ref file under the case's shared lock.
    pub fn open_ref_file(
        &self,
        id: &CaseId,
        rev: RevisionNumber,
    ) -> Result<(File, u64), VaultError> {
        self.open_verified_file(&ref_rel_path(id, rev))
    }

    /// Opens a verified private proof file under the case's shared lock.
    pub fn open_proof_file(
        &self,
        id: &CaseId,
        rev: RevisionNumber,
    ) -> Result<(File, u64), VaultError> {
        self.open_verified_file(&proof_rel_path(id, rev))
    }

    /// Creates a private (`0600`) temp file inside `<vault>/.tmp/` for streaming uploads.
    pub fn create_staging_file(&self) -> Result<StagedVaultFile, VaultError> {
        let tmp = self.root.directory(Path::new(".tmp"), true)?;
        let staged = NamedTempFile::new_in(&tmp)?;
        self.root.directory(Path::new(".tmp"), false)?;
        #[cfg(unix)]
        private_file(staged.as_file())?;
        Ok(StagedVaultFile { staged })
    }

    /// Publishes a streamed temp file as an immutable/replaceable object without buffering in RAM.
    pub fn persist_object_file(
        &self,
        domain: KeyDomain,
        digest: &Blake3Digest,
        staged: StagedVaultFile,
    ) -> Result<(), VaultError> {
        self.persist_staged(Entry::Object(domain, digest), staged)
    }

    /// Publishes a streamed temp file as an immutable/replaceable ref without buffering in RAM.
    pub fn persist_ref_file(
        &self,
        id: &CaseId,
        rev: RevisionNumber,
        staged: StagedVaultFile,
    ) -> Result<(), VaultError> {
        self.persist_staged(Entry::Ref(id, rev), staged)
    }

    pub(crate) fn write_legacy_entry(
        &self,
        rel: &str,
        data: &[u8],
        if_absent: bool,
    ) -> Result<bool, VaultError> {
        let limit = if rel == VAULT_META_PATH {
            MAX_META_BYTES
        } else {
            MAX_CIPHERTEXT_BYTES
        };
        if data.is_empty() || data.len() as u64 > limit {
            return Err(VaultError::Backend("invalid vault entry size".into()));
        }
        let path = self.root.entry(rel, true)?;
        // Atomic rename replaces the directory entry without writing through an existing hard link.
        match path.symlink_metadata() {
            Ok(meta) if meta.is_file() => {}
            Ok(_) => return Err(VaultError::Backend("invalid filesystem vault entry".into())),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(VaultError::from(e)),
        }
        let tmp = self.root.directory(Path::new(".tmp"), true)?;
        let mut staged = NamedTempFile::new_in(&tmp)?;
        self.root.directory(Path::new(".tmp"), false)?;
        #[cfg(unix)]
        private_file(staged.as_file())?;
        staged.write_all(data)?;
        staged.as_file().sync_all()?;

        let installed = {
            let _lock = self.root.lock_entry_exclusive(rel)?;
            self.root.directory(Path::new(".tmp"), false)?;
            let temp_meta = file_metadata(staged.path())?
                .ok_or_else(|| VaultError::Backend("missing staged file".into()))?;
            check_identity(&temp_meta, staged.as_file())?;
            self.root.entry(rel, false)?;
            match path.symlink_metadata() {
                Ok(meta) if meta.is_file() => {}
                Ok(_) => return Err(VaultError::Backend("invalid filesystem vault entry".into())),
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(VaultError::from(e)),
            }
            persist_file(staged, &path, if_absent)
        };
        match installed {
            Ok(_) => {
                self.sync_parent(rel)?;
                Ok(true)
            }
            Err(e) if if_absent && e.error.kind() == ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(VaultError::from(e.error)),
        }
    }

    fn sync_parent(&self, rel: &str) -> Result<(), VaultError> {
        let path = self.root.entry(rel, false)?;
        let parent = path
            .parent()
            .ok_or_else(|| VaultError::Backend("missing vault parent".into()))?;
        #[cfg(unix)]
        sync_directory(parent)?;
        #[cfg(not(unix))]
        let _ = parent;
        Ok(())
    }

    fn matches_bytes(&self, rel: &str, data: &[u8]) -> io::Result<bool> {
        let _lock = self.root.lock_entry_shared(rel)?;
        let (mut file, meta) = self.root.open_entry(rel)?;
        if meta.len() != data.len() as u64 {
            return Ok(false);
        }
        let mut buffer = [0; 16 * 1024];
        for chunk in data.chunks(buffer.len()) {
            let buf = &mut buffer[..chunk.len()];
            file.read_exact(buf)?;
            if buf != chunk {
                return Ok(false);
            }
        }
        check_identity(&meta, &file)?;
        Ok(file.metadata()?.len() == meta.len())
    }

    fn matches_staged_file(&self, rel: &str, staged: &mut NamedTempFile) -> io::Result<bool> {
        const COMPARE_CHUNK_BYTES: usize = 64 * 1024;
        let _lock = self.root.lock_entry_shared(rel)?;
        let (mut existing, existing_meta) = self.root.open_entry(rel)?;
        let temp_meta =
            file_metadata(staged.path())?.ok_or_else(|| io::Error::other("missing staged file"))?;
        check_identity(&temp_meta, staged.as_file())?;
        if existing_meta.len() != temp_meta.len() {
            return Ok(false);
        }
        let staged_file = staged.as_file_mut();
        staged_file.seek(SeekFrom::Start(0))?;
        let mut existing_buf = vec![0_u8; COMPARE_CHUNK_BYTES];
        let mut staged_buf = vec![0_u8; COMPARE_CHUNK_BYTES];
        let mut remaining = existing_meta.len();
        while remaining > 0 {
            let to_read = usize::try_from(remaining.min(COMPARE_CHUNK_BYTES as u64))
                .map_err(io::Error::other)?;
            existing.read_exact(&mut existing_buf[..to_read])?;
            staged_file.read_exact(&mut staged_buf[..to_read])?;
            if existing_buf[..to_read] != staged_buf[..to_read] {
                return Ok(false);
            }
            remaining -= to_read as u64;
        }
        check_identity(&existing_meta, &existing)?;
        check_identity(&temp_meta, staged_file)?;
        Ok(existing.metadata()?.len() == existing_meta.len()
            && staged_file.metadata()?.len() == temp_meta.len())
    }

    fn check_existing(&self, entry: Entry<'_>, data: &[u8]) -> Result<(), VaultError> {
        let rel = entry.path();
        let same = if matches!(entry, Entry::Meta) {
            parse_meta(&self.root.read_entry(entry)?)? == parse_meta(data)?
        } else {
            self.matches_bytes(&rel, data)?
        };
        if !same {
            return Err(VaultError::Conflict(format!(
                "{rel} already contains different data"
            )));
        }
        self.sync_parent(&rel)
    }

    fn check_existing_staged(
        &self,
        entry: Entry<'_>,
        mut staged: NamedTempFile,
    ) -> Result<(), VaultError> {
        let rel = entry.path();
        if !self.matches_staged_file(&rel, &mut staged)? {
            return Err(VaultError::Conflict(format!(
                "{rel} already contains different data"
            )));
        }
        self.sync_parent(&rel)
    }

    fn persist_staged(&self, entry: Entry<'_>, staged: StagedVaultFile) -> Result<(), VaultError> {
        let staged = staged.staged;
        let expected_tmp = self.root.directory(Path::new(".tmp"), false)?;
        if staged.path().parent() != Some(expected_tmp.as_path()) {
            return Err(VaultError::Backend(
                "staged file outside vault staging directory".into(),
            ));
        }
        #[cfg(unix)]
        private_file(staged.as_file())?;
        staged.as_file().sync_all()?;
        let pre_meta = file_metadata(staged.path())?
            .ok_or_else(|| VaultError::Backend("missing staged file".into()))?;
        check_identity(&pre_meta, staged.as_file())?;
        if pre_meta.len() == 0 || pre_meta.len() > entry.limit() {
            return Err(VaultError::Backend("invalid vault entry size".into()));
        }

        let rel = entry.path();
        let path = self.root.entry(&rel, true)?;
        let immutable = self.noclobber && matches!(entry, Entry::Object(..) | Entry::Ref(..));
        let installed = {
            let _lock = self.root.lock_entry_exclusive(&rel)?;
            self.root.directory(Path::new(".tmp"), false)?;
            let temp_meta = file_metadata(staged.path())?
                .ok_or_else(|| VaultError::Backend("missing staged file".into()))?;
            check_identity(&temp_meta, staged.as_file())?;
            if temp_meta.len() != pre_meta.len() {
                return Err(VaultError::Backend(
                    "staged file changed during publish".into(),
                ));
            }
            self.root.entry(&rel, false)?;
            file_metadata(&path)?;
            persist_file(staged, &path, matches!(entry, Entry::Meta) || immutable)
        };
        match installed {
            Ok(_) => self.sync_parent(&rel),
            Err(e) if e.error.kind() == ErrorKind::AlreadyExists => {
                self.check_existing_staged(entry, e.file)
            }
            Err(e) => Err(VaultError::from(e.error)),
        }
    }

    fn persist(&self, entry: Entry<'_>, data: &[u8]) -> Result<(), VaultError> {
        if data.is_empty() || data.len() as u64 > entry.limit() {
            return Err(VaultError::Backend("invalid vault entry size".into()));
        }
        if matches!(entry, Entry::Meta) {
            let meta: VaultMeta = parse_meta(data)?;
            meta.validate()?;
        }
        let rel = entry.path();
        let path = self.root.entry(&rel, true)?;
        let exists = {
            let _lock = self.root.lock_entry_shared(&rel)?;
            file_metadata(&path)?.is_some()
        };
        let tmp = self.root.directory(Path::new(".tmp"), true)?;
        let immutable = self.noclobber && matches!(entry, Entry::Object(..) | Entry::Ref(..));
        if exists && immutable {
            return self.check_existing(entry, data);
        }
        let mut staged = NamedTempFile::new_in(&tmp)?;
        self.root.directory(Path::new(".tmp"), false)?;
        #[cfg(unix)]
        private_file(staged.as_file())?;
        staged.write_all(data)?;
        staged.as_file().sync_all()?;

        let installed = {
            let _lock = self.root.lock_entry_exclusive(&rel)?;
            self.root.directory(Path::new(".tmp"), false)?;
            let temp_meta = file_metadata(staged.path())?
                .ok_or_else(|| VaultError::Backend("missing staged file".into()))?;
            check_identity(&temp_meta, staged.as_file())?;
            self.root.entry(&rel, false)?;
            file_metadata(&path)?;
            persist_file(staged, &path, matches!(entry, Entry::Meta) || immutable)
        };
        match installed {
            Ok(_) => self.sync_parent(&rel),
            Err(e) if e.error.kind() == ErrorKind::AlreadyExists => {
                self.check_existing(entry, data)
            }
            Err(e) => Err(VaultError::from(e.error)),
        }
    }
}

impl FsRoot {
    fn open_entry(&self, rel: &str) -> io::Result<(File, Metadata)> {
        let path = self.entry(rel, false)?;
        let meta = self.file_metadata(&path)?.ok_or(ErrorKind::NotFound)?;
        let file = open_regular_readonly(&path)?;
        check_identity(&meta, &file)?;
        let current = self
            .file_metadata(&self.entry(rel, false)?)?
            .ok_or(ErrorKind::NotFound)?;
        check_identity(&current, &file)?;
        #[cfg(unix)]
        self.secure_open_file(&file)?;
        Ok((file, current))
    }

    fn read_entry(&self, entry: Entry<'_>) -> io::Result<Bytes> {
        let rel = entry.path();
        let _lock = self.lock_entry_shared(&rel)?;
        let (file, meta) = self.open_entry(&rel)?;
        if meta.len() > entry.limit() {
            return Err(io::Error::other("vault entry exceeds read cap"));
        }
        let len = usize::try_from(meta.len()).map_err(io::Error::other)?;
        let mut bytes = Vec::with_capacity(len);
        (&file).take(meta.len() + 1).read_to_end(&mut bytes)?;
        check_identity(&meta, &file)?;
        if bytes.len() != len {
            return Err(io::Error::other("vault entry changed during read"));
        }
        if self.is_readonly() {
            let path = self.entry(&rel, false)?;
            let current = self.file_metadata(&path)?.ok_or(ErrorKind::NotFound)?;
            check_identity(&current, &file)?;
            if current.len() != meta.len() {
                return Err(io::Error::other("vault entry changed during read"));
            }
            #[cfg(unix)]
            self.secure_open_file(&file)?;
        }
        Ok(bytes.into())
    }

    fn head_entry(&self, path: &str) -> Result<Option<u64>, VaultError> {
        let _lock = match self.lock_entry_shared(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            result => result?,
        };
        match self.entry(path, false) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            result => Ok(self.file_metadata(&result?)?.map(|meta| meta.len())),
        }
    }

    fn list_case(&self, id: &CaseId, refs: &mut Vec<RefKey>) -> io::Result<()> {
        let case_dir = Path::new("refs").join(id.as_str());
        let _lock = self.lock_dir_shared(&case_dir)?;
        let dir = self.directory(&case_dir, false)?;
        for entry in fs::read_dir(dir)? {
            let file = entry?;
            if self.file_metadata(&file.path())?.is_none() {
                continue;
            }
            let name = file.file_name();
            let Some(number) = name
                .to_str()
                .and_then(|s| s.strip_prefix("rev-"))
                .and_then(|s| s.strip_suffix(".json.age"))
            else {
                continue;
            };
            let revision = RevisionNumber::new(number.parse().map_err(io::Error::other)?)
                .map_err(io::Error::other)?;
            if number != revision.get().to_string() {
                return Err(io::Error::other("non-canonical revision filename"));
            }
            refs.push(RefKey {
                case_id: id.clone(),
                revision,
            });
        }
        Ok(())
    }

    fn list_case_ids(&self, min_case: Option<&CaseId>) -> io::Result<Vec<CaseId>> {
        let _lock = self.lock_dir_shared(Path::new("refs"))?;
        let dir = self.directory(Path::new("refs"), false)?;
        let mut ids = Vec::new();
        for entry in fs::read_dir(dir)? {
            let file = entry?;
            if !file.file_type()?.is_dir() {
                return Err(io::Error::other("invalid case directory"));
            }
            let name = file
                .file_name()
                .into_string()
                .map_err(|_| io::Error::other("invalid case directory"))?;
            if min_case.is_some_and(|min| name.as_str() < min.as_str()) {
                continue;
            }
            let id =
                CaseId::parse(name).map_err(|_| io::Error::other("invalid case identifier"))?;
            ids.push(id);
        }
        Ok(ids)
    }

    fn list(&self, case: Option<&CaseId>) -> io::Result<Vec<RefKey>> {
        match self.collect_refs(case) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
            result => result,
        }
    }

    fn collect_refs(&self, case: Option<&CaseId>) -> io::Result<Vec<RefKey>> {
        let mut refs = Vec::new();
        if let Some(id) = case {
            self.list_case(id, &mut refs)?;
        } else {
            for id in self.list_case_ids(None)? {
                self.list_case(&id, &mut refs)?;
            }
        }
        Ok(refs)
    }

    fn list_page(
        &self,
        case: Option<&CaseId>,
        after: Option<&RefKey>,
        limit: usize,
    ) -> io::Result<RefPage> {
        if limit == 0 {
            return Ok(RefPage {
                refs: Vec::new(),
                next_cursor: None,
            });
        }
        if let Some(id) = case {
            let refs = match self.collect_refs(Some(id)) {
                Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
                result => result?,
            };
            return Ok(paginate_refs(refs, after, limit));
        }
        let mut ids = match self.list_case_ids(after.map(|cursor| &cursor.case_id)) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Ok(RefPage {
                    refs: Vec::new(),
                    next_cursor: None,
                });
            }
            result => result?,
        };
        ids.sort_unstable();
        let mut page = Vec::new();
        for id in ids {
            let mut case_refs = Vec::new();
            match self.list_case(&id, &mut case_refs) {
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                result => result?,
            }
            case_refs.sort_unstable();
            for key in case_refs {
                if after.is_some_and(|cursor| &key <= cursor) {
                    continue;
                }
                if page.len() == limit {
                    let next_cursor = page.last().cloned();
                    return Ok(RefPage {
                        refs: page,
                        next_cursor,
                    });
                }
                page.push(key);
            }
        }
        Ok(RefPage {
            refs: page,
            next_cursor: None,
        })
    }

    fn local_health(&self, backend_id: &str) -> Result<BackendHealth, VaultError> {
        let _lock = self.lock_dir_shared(Path::new(""))?;
        let path = self.entry(VAULT_META_PATH, false)?;
        let present = self.file_metadata(&path)?.is_some();
        Ok(if present {
            BackendHealth::ready(backend_id, "fs", "vault.meta.json present")
        } else {
            BackendHealth::uninitialized(backend_id, "fs", "reachable (uninitialized)")
        })
    }
}

impl SanitizedVaultReader for FsRoot {
    fn backend_id(&self) -> &'static str {
        "primary"
    }

    fn get_sanitized_object<'a>(
        &'a self,
        digest: &'a Blake3Digest,
    ) -> BoxFuture<'a, Result<Bytes, VaultError>> {
        Box::pin(async move { Ok(self.read_entry(Entry::Object(KeyDomain::Sanitized, digest))?) })
    }

    fn head_sanitized_object<'a>(
        &'a self,
        digest: &'a Blake3Digest,
    ) -> BoxFuture<'a, Result<Option<u64>, VaultError>> {
        Box::pin(async move { self.head_entry(&object_rel_path(KeyDomain::Sanitized, digest)) })
    }

    fn get_ref<'a>(
        &'a self,
        case_id: &'a CaseId,
        revision: RevisionNumber,
    ) -> BoxFuture<'a, Result<Bytes, VaultError>> {
        Box::pin(async move { Ok(self.read_entry(Entry::Ref(case_id, revision))?) })
    }

    fn get_proof<'a>(
        &'a self,
        case_id: &'a CaseId,
        revision: RevisionNumber,
    ) -> BoxFuture<'a, Result<Bytes, VaultError>> {
        Box::pin(async move { Ok(self.read_entry(Entry::Proof(case_id, revision))?) })
    }

    fn list_refs<'a>(
        &'a self,
        case_id: Option<&'a CaseId>,
    ) -> BoxFuture<'a, Result<Vec<RefKey>, VaultError>> {
        Box::pin(async move {
            let mut refs = self.list(case_id)?;
            refs.sort_unstable();
            Ok(refs)
        })
    }

    fn list_refs_page<'a>(
        &'a self,
        case_id: Option<&'a CaseId>,
        after: Option<&'a RefKey>,
        limit: usize,
    ) -> BoxFuture<'a, Result<RefPage, VaultError>> {
        Box::pin(async move { Ok(self.list_page(case_id, after, limit)?) })
    }

    fn get_vault_meta(&self) -> BoxFuture<'_, Result<VaultMeta, VaultError>> {
        Box::pin(async move { parse_meta(&self.read_entry(Entry::Meta)?) })
    }

    fn health_check(&self) -> BoxFuture<'_, Result<BackendHealth, VaultError>> {
        Box::pin(async move { self.local_health(self.backend_id()) })
    }
}

impl Store for LocalFsVault {
    fn id(&self) -> &str {
        &self.backend_id
    }

    fn root_path(&self) -> Option<&Path> {
        Some(self.root())
    }

    fn read(&self, entry: Entry<'_>) -> impl Future<Output = Result<Bytes, VaultError>> + Send {
        std::future::ready(self.root.read_entry(entry).map_err(VaultError::from))
    }

    fn write(
        &self,
        entry: Entry<'_>,
        data: Bytes,
    ) -> impl Future<Output = Result<(), VaultError>> + Send {
        std::future::ready(self.persist(entry, &data))
    }

    fn head(
        &self,
        domain: KeyDomain,
        digest: &Blake3Digest,
    ) -> impl Future<Output = Result<Option<u64>, VaultError>> + Send {
        std::future::ready(self.root.head_entry(&object_rel_path(domain, digest)))
    }

    fn refs(
        &self,
        case: Option<&CaseId>,
    ) -> impl Future<Output = Result<Vec<RefKey>, VaultError>> + Send {
        std::future::ready(self.root.list(case).map_err(VaultError::from))
    }

    fn refs_page(
        &self,
        case: Option<&CaseId>,
        after: Option<&RefKey>,
        limit: usize,
    ) -> impl Future<Output = Result<RefPage, VaultError>> + Send {
        std::future::ready(
            self.root
                .list_page(case, after, limit)
                .map_err(VaultError::from),
        )
    }

    fn health(&self) -> impl Future<Output = Result<BackendHealth, VaultError>> + Send {
        std::future::ready(self.root.local_health(&self.backend_id))
    }
}
