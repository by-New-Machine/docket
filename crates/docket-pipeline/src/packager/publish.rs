use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use docket_spec::{Blake3Digest, HexDigest64, RevisionNumber, SafeRelPath, join_rel_components};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use crate::hash::{blake3_digest, sha256_digest};
use crate::{AdapterError, SpoolArtifact};

static BACKUP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);
const COPY_BUF_BYTES: usize = 64 * 1024;

fn private_dir_builder(recursive: bool) -> DirBuilder {
    let mut builder = DirBuilder::new();
    builder.recursive(recursive);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
}

fn ensure_dir_0700_stepwise(base: &Path, rel: &Path) -> Result<PathBuf, AdapterError> {
    let mut cur = base.to_path_buf();
    if let Ok(meta) = fs::symlink_metadata(&cur) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(AdapterError::SourceIo(format!(
                "staging base is not a non-symlink directory: {}",
                cur.display()
            )));
        }
    } else {
        private_dir_builder(true)
            .create(&cur)
            .map_err(|e| AdapterError::SourceIo(format!("create staging root failed: {e}")))?;
    }

    for comp in rel.components() {
        let Component::Normal(part) = comp else {
            return Err(AdapterError::SourceIo(
                "invalid non-normal component in staging path".to_owned(),
            ));
        };
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return Err(AdapterError::SourceIo(format!(
                    "refusing symlink in staging path: {}",
                    cur.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                private_dir_builder(false).create(&cur).map_err(|err| {
                    AdapterError::SourceIo(format!("create staging dir failed: {err}"))
                })?;
            }
            Err(e) => {
                return Err(AdapterError::SourceIo(format!(
                    "stat staging dir failed: {e}"
                )));
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&cur, fs::Permissions::from_mode(0o700))
                .map_err(|e| AdapterError::SourceIo(format!("chmod dir 0700 failed: {e}")))?;
        }
    }
    Ok(cur)
}

fn create_file_0600(path: &Path) -> Result<File, AdapterError> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .map_err(|e| AdapterError::SourceIo(format!("create staged file failed: {e}")))
}

fn write_file_0600(path: &Path, bytes: &[u8]) -> Result<(), AdapterError> {
    let mut f = create_file_0600(path)?;
    f.write_all(bytes)
        .map_err(|e| AdapterError::SourceIo(format!("write staged file failed: {e}")))
}

fn finalize_sha256(hasher: Sha256) -> Result<HexDigest64, AdapterError> {
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(HexDigest64::parse("sha256", hex)?)
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<(), AdapterError> {
    fs::File::open(path)
        .and_then(|dir| dir.sync_all())
        .map_err(|e| AdapterError::SourceIo(format!("sync staging directory failed: {e}")))
}

pub(super) struct StagedDir {
    staging_root: PathBuf,
    case_id: String,
    tmp_guard: TempDir,
    refuse_existing: bool,
    rev: RevisionNumber,
    created_dirs: BTreeSet<String>,
    files_sha256: BTreeMap<SafeRelPath, HexDigest64>,
    files_blake3: BTreeMap<SafeRelPath, Blake3Digest>,
}

impl StagedDir {
    pub(super) fn create(
        staging_root: &Path,
        case_id: &str,
        rev: RevisionNumber,
        refuse_existing: bool,
    ) -> Result<Self, AdapterError> {
        let root = ensure_dir_0700_stepwise(staging_root, Path::new(""))?;
        let candidate_final = root
            .join("cases")
            .join(case_id)
            .join(format!("rev-{}", rev.get()));
        if refuse_existing && fs::symlink_metadata(&candidate_final).is_ok() {
            return Err(AdapterError::SourceIo(format!(
                "refusing to overwrite existing stage dir: {}",
                candidate_final.display()
            )));
        }

        let mut tmp_builder = tempfile::Builder::new();
        tmp_builder.prefix(".tmp-stage-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp_builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let tmp_guard = tmp_builder
            .tempdir_in(&root)
            .map_err(|e| AdapterError::SourceIo(format!("create temp stage dir failed: {e}")))?;

        Ok(Self {
            staging_root: root,
            case_id: case_id.to_owned(),
            tmp_guard,
            refuse_existing,
            rev,
            created_dirs: BTreeSet::new(),
            files_sha256: BTreeMap::new(),
            files_blake3: BTreeMap::new(),
        })
    }

    fn prepare_target(&mut self, rel: &SafeRelPath) -> Result<PathBuf, AdapterError> {
        if let Some((dir, _)) = rel.as_str().rsplit_once('/')
            && !dir.is_empty()
            && self.created_dirs.insert(dir.to_owned())
        {
            private_dir_builder(true)
                .create(join_rel_components(self.tmp_guard.path(), dir))
                .map_err(|e| {
                    AdapterError::SourceIo(format!("create staging subdirectory failed: {e}"))
                })?;
        }
        Ok(join_rel_components(self.tmp_guard.path(), rel.as_str()))
    }

    fn record_hashes(
        &mut self,
        rel: SafeRelPath,
        sha256: HexDigest64,
        blake3: Blake3Digest,
    ) -> Result<(), AdapterError> {
        if self.files_sha256.contains_key(&rel) {
            return Err(AdapterError::MalformedRecord(format!(
                "duplicate staged file path: {}",
                rel.as_str()
            )));
        }
        self.files_sha256.insert(rel.clone(), sha256);
        self.files_blake3.insert(rel, blake3);
        Ok(())
    }

    pub(super) fn write_bytes(
        &mut self,
        rel: &SafeRelPath,
        bytes: &[u8],
    ) -> Result<(), AdapterError> {
        let target = self.prepare_target(rel)?;
        write_file_0600(&target, bytes)?;
        let sha256 = sha256_digest(bytes)?;
        let blake3 = blake3_digest(bytes)?;
        self.record_hashes(rel.clone(), sha256, blake3)
    }

    pub(super) fn copy_spool_chunk(
        &mut self,
        rel: &SafeRelPath,
        spool: &SpoolArtifact,
        idx: usize,
    ) -> Result<(), AdapterError> {
        let meta = spool.chunks_meta().get(idx).ok_or_else(|| {
            AdapterError::MalformedRecord("spool chunk index out of range".to_owned())
        })?;
        let mut src = spool.open_chunk(idx)?;
        let target = self.prepare_target(rel)?;
        let mut dst = BufWriter::new(create_file_0600(&target)?);
        let mut buf = vec![0u8; COPY_BUF_BYTES];
        let mut sha256 = Sha256::new();
        let mut blake3 = blake3::Hasher::new();
        let mut copied = 0u64;
        loop {
            match src.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let slice = &buf[..n];
                    dst.write_all(slice).map_err(|e| {
                        AdapterError::SourceIo(format!("write staged chunk failed: {e}"))
                    })?;
                    sha256.update(slice);
                    blake3.update(slice);
                    copied = copied.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    return Err(AdapterError::SourceIo(format!(
                        "read spool chunk failed: {e}"
                    )));
                }
            }
        }
        dst.flush()
            .map_err(|e| AdapterError::SourceIo(format!("flush staged chunk failed: {e}")))?;
        let sha_digest = finalize_sha256(sha256)?;
        let b3_digest = Blake3Digest::parse(blake3.finalize().to_hex().to_string())?;
        if copied != meta.size_bytes || sha_digest != meta.sha256 || b3_digest != meta.blake3 {
            return Err(AdapterError::SourceIo(format!(
                "spool chunk integrity mismatch for {}",
                rel.as_str()
            )));
        }
        self.record_hashes(rel.clone(), sha_digest, b3_digest)
    }

    pub(super) fn open_hashing_writer(
        &mut self,
        rel: SafeRelPath,
        limit: u64,
    ) -> Result<StagedFileWriter<'_>, AdapterError> {
        let target = self.prepare_target(&rel)?;
        let file = create_file_0600(&target)?;
        Ok(StagedFileWriter {
            staged: self,
            rel,
            writer: BufWriter::new(file),
            sha256: Sha256::new(),
            blake3: blake3::Hasher::new(),
            written: 0,
            limit,
        })
    }

    pub(super) fn take_hashes(
        &mut self,
    ) -> (
        BTreeMap<SafeRelPath, HexDigest64>,
        BTreeMap<SafeRelPath, Blake3Digest>,
    ) {
        (
            std::mem::take(&mut self.files_sha256),
            std::mem::take(&mut self.files_blake3),
        )
    }

    pub(super) fn commit(self, manifest_bytes: &[u8]) -> Result<PathBuf, AdapterError> {
        write_file_0600(&self.tmp_guard.path().join("manifest.json"), manifest_bytes)?;
        #[cfg(unix)]
        sync_directory(self.tmp_guard.path())?;

        let parent = ensure_dir_0700_stepwise(
            &self.staging_root,
            &PathBuf::from("cases").join(&self.case_id),
        )?;
        let final_dir = parent.join(format!("rev-{}", self.rev.get()));

        let had_existing = fs::symlink_metadata(&final_dir).is_ok();
        if self.refuse_existing && had_existing {
            return Err(AdapterError::SourceIo(format!(
                "refusing to overwrite existing stage dir: {}",
                final_dir.display()
            )));
        }
        let backup_dir = if !self.refuse_existing && had_existing {
            let seq = BACKUP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let bak = parent.join(format!(
                ".bak-stage-rev-{}-{}-{seq}",
                self.rev.get(),
                std::process::id()
            ));
            fs::rename(&final_dir, &bak).map_err(|e| {
                AdapterError::SourceIo(format!("move existing stage dir failed: {e}"))
            })?;
            Some(bak)
        } else {
            None
        };

        if let Err(err) = fs::rename(self.tmp_guard.path(), &final_dir) {
            if let Some(bak) = backup_dir {
                let _ = fs::rename(&bak, &final_dir);
            }
            return Err(AdapterError::SourceIo(format!(
                "commit staged dir failed: {err}"
            )));
        }
        let _ = self.tmp_guard.keep();
        if let Some(bak) = backup_dir {
            let _ = fs::remove_dir_all(&bak);
        }
        #[cfg(unix)]
        sync_directory(&parent)?;
        Ok(final_dir)
    }
}

pub(super) struct StagedFileWriter<'a> {
    staged: &'a mut StagedDir,
    rel: SafeRelPath,
    writer: BufWriter<File>,
    sha256: Sha256,
    blake3: blake3::Hasher,
    written: u64,
    limit: u64,
}

impl StagedFileWriter<'_> {
    pub(super) fn finish(mut self) -> Result<(), AdapterError> {
        self.writer
            .flush()
            .map_err(|e| AdapterError::SourceIo(format!("flush staged file failed: {e}")))?;
        let sha256 = finalize_sha256(self.sha256)?;
        let blake3 = Blake3Digest::parse(self.blake3.finalize().to_hex().to_string())?;
        self.staged.record_hashes(self.rel, sha256, blake3)
    }
}

impl Write for StagedFileWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = self
            .written
            .saturating_add(u64::try_from(buf.len()).unwrap_or(u64::MAX));
        if next > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "serialized file exceeded the 128 MiB per-file staging limit",
            ));
        }
        self.writer.write_all(buf)?;
        self.sha256.update(buf);
        self.blake3.update(buf);
        self.written = next;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}
