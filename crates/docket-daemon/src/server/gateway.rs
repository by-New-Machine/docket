use std::{
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex},
    time::SystemTime,
};

use bytes::Bytes;
use docket_gateway::{AgentReadGateway, DocketMcpServer, GatewayDeps};
use docket_index::{
    DEFAULT_CACHE_MAX_BYTES, IndexError, IndexReader, IndexedCaseSummary, IndexedRevisionRecord,
    ReadOnlySqliteIndex, SearchHit, SearchQuery, SecureCache,
};
use docket_spec::{CaseId, RevisionNumber};
use docket_vault::{AgeSanitizedKeyRing, LocalFsVault, SanitizedKeyRing, VaultError};
use rmcp::{
    ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, ErrorData, ListToolsResult,
        PaginatedRequestParams, ServerConfig,
    },
    service::{RequestContext, RoleServer},
};
use tokio::runtime::Handle;

use crate::{DaemonError, OpaqueCasStore, paths::checked_file};

use super::BlockingPool;

fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut sidecar = path.as_os_str().to_owned();
    sidecar.push(suffix);
    PathBuf::from(sidecar)
}

fn checked_sidecar(path: &Path, suffix: &str) -> Result<Option<std::fs::Metadata>, IndexError> {
    checked_file(&sidecar_path(path, suffix))
        .map_err(|_| IndexError::Storage("invalid index journal".into()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SidecarStamp {
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    len: u64,
    modified: SystemTime,
}

fn sidecar_stamp(path: &Path, suffix: &str) -> Result<Option<SidecarStamp>, IndexError> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    let Some(meta) = checked_sidecar(path, suffix)? else {
        return Ok(None);
    };
    // An empty 0-byte journal has zero committed frames; SQLite creates and removes it on
    // read-only open/close without mutating the database.
    if meta.len() == 0 {
        return Ok(None);
    }
    Ok(Some(SidecarStamp {
        #[cfg(unix)]
        device: meta.dev(),
        #[cfg(unix)]
        inode: meta.ino(),
        len: meta.len(),
        modified: meta.modified()?,
    }))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    len: u64,
    modified: SystemTime,
    wal: Option<SidecarStamp>,
    journal: Option<SidecarStamp>,
}

impl FileStamp {
    fn read(path: &Path) -> Result<Self, IndexError> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        let meta = checked_file(path)
            .map_err(|_| IndexError::Storage("invalid index path".into()))?
            .ok_or_else(|| IndexError::Storage("index missing".into()))?;
        let _ = checked_sidecar(path, "-shm")?;
        let wal = sidecar_stamp(path, "-wal")?;
        let journal = sidecar_stamp(path, "-journal")?;
        Ok(Self {
            #[cfg(unix)]
            device: meta.dev(),
            #[cfg(unix)]
            inode: meta.ino(),
            len: meta.len(),
            modified: meta.modified()?,
            wal,
            journal,
        })
    }

    #[cfg(not(unix))]
    fn has_active_journal(&self) -> bool {
        self.wal.is_some() || self.journal.is_some()
    }

    #[cfg(unix)]
    fn dev_ino(&self) -> (u64, u64) {
        (self.device, self.inode)
    }

    fn verify(&self, path: &Path) -> Result<(), IndexError> {
        if *self != Self::read(path)? {
            return Err(IndexError::Storage("index changed during read".into()));
        }
        Ok(())
    }
}

const MAX_READER_CONNS: usize = 16;

#[cfg(unix)]
#[derive(Debug)]
struct PooledReader {
    generation: u64,
    stamp: FileStamp,
    index: ReadOnlySqliteIndex,
}

#[cfg(unix)]
impl PooledReader {
    fn open(path: &Path, stamp: &FileStamp, generation: u64) -> Result<Self, IndexError> {
        let index = ReadOnlySqliteIndex::open(path)?;
        let opened = FileStamp::read(path)?;
        if opened != *stamp {
            return Err(IndexError::Storage("index changed during read".into()));
        }
        Ok(Self {
            generation,
            stamp: opened,
            index,
        })
    }
}

#[cfg(unix)]
#[derive(Debug)]
struct PoolState {
    generation: u64,
    last_dev_ino: (u64, u64),
    swept_stamp: Option<FileStamp>,
    in_use: usize,
    idle: Vec<PooledReader>,
}

#[cfg(not(unix))]
#[derive(Debug)]
struct PoolState {
    swept_stamp: Option<FileStamp>,
    in_use: usize,
}

#[derive(Debug)]
struct ReloadingIndex {
    path: PathBuf,
    cache: SecureCache,
    pool: Mutex<PoolState>,
    available: Condvar,
}

fn sweep_vault_only_cache(
    cache: &SecureCache,
    index: &ReadOnlySqliteIndex,
) -> Result<(), IndexError> {
    for case_id in cache.cached_case_ids()? {
        let should_purge = match index.get_case(&case_id)? {
            None => true,
            Some(case) => case.classification.is_vault_only(),
        };
        if should_purge {
            cache.purge_case(&case_id)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
struct ReaderLease<'a> {
    owner: &'a ReloadingIndex,
    reader: Option<PooledReader>,
}

#[cfg(unix)]
impl Drop for ReaderLease<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.owner.pool.lock() {
            state.in_use = state.in_use.saturating_sub(1);
            if let Some(reader) = self.reader.take()
                && reader.generation == state.generation
                && state.idle.len() < MAX_READER_CONNS
            {
                state.idle.push(reader);
            }
            self.owner.available.notify_one();
        }
    }
}

#[cfg(not(unix))]
struct SlotLease<'a> {
    owner: &'a ReloadingIndex,
}

#[cfg(not(unix))]
impl Drop for SlotLease<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.owner.pool.lock() {
            state.in_use = state.in_use.saturating_sub(1);
            self.owner.available.notify_one();
        }
    }
}

#[cfg(unix)]
struct CheckedOutReader<'a> {
    lease: ReaderLease<'a>,
    generation: u64,
    last_dev_ino: (u64, u64),
    swept_stamp: Option<FileStamp>,
}

impl ReloadingIndex {
    fn new(path: &Path, cache: SecureCache) -> Result<Self, IndexError> {
        let stamp = FileStamp::read(path)?;
        #[cfg(unix)]
        {
            let initial = PooledReader::open(path, &stamp, 0)?;
            sweep_vault_only_cache(&cache, &initial.index)?;
            let last_dev_ino = initial.stamp.dev_ino();
            let swept_stamp = Some(initial.stamp.clone());
            Ok(Self {
                path: path.into(),
                cache,
                pool: Mutex::new(PoolState {
                    generation: 0,
                    last_dev_ino,
                    swept_stamp,
                    in_use: 0,
                    idle: vec![initial],
                }),
                available: Condvar::new(),
            })
        }
        #[cfg(not(unix))]
        {
            let index = ReadOnlySqliteIndex::open(path)?;
            stamp.verify(path)?;
            sweep_vault_only_cache(&cache, &index)?;
            drop(index);
            Ok(Self {
                path: path.into(),
                cache,
                pool: Mutex::new(PoolState {
                    swept_stamp: Some(stamp),
                    in_use: 0,
                }),
                available: Condvar::new(),
            })
        }
    }

    #[cfg(unix)]
    fn checkout(&self) -> Result<CheckedOutReader<'_>, IndexError> {
        let mut state = self
            .pool
            .lock()
            .map_err(|_| IndexError::Storage("index lock unavailable".into()))?;
        while state.in_use >= MAX_READER_CONNS {
            state = self
                .available
                .wait(state)
                .map_err(|_| IndexError::Storage("index lock unavailable".into()))?;
        }
        state.in_use += 1;
        let reader = state.idle.pop();
        let generation = state.generation;
        let last_dev_ino = state.last_dev_ino;
        let swept_stamp = state.swept_stamp.clone();
        drop(state);
        Ok(CheckedOutReader {
            lease: ReaderLease {
                owner: self,
                reader,
            },
            generation,
            last_dev_ino,
            swept_stamp,
        })
    }

    #[cfg(unix)]
    fn invalidate_pool(
        &self,
        expected_gen: u64,
        new_dev_ino: (u64, u64),
    ) -> Result<u64, IndexError> {
        let mut state = self
            .pool
            .lock()
            .map_err(|_| IndexError::Storage("index lock unavailable".into()))?;
        if state.generation == expected_gen || state.last_dev_ino != new_dev_ino {
            state.generation = state.generation.wrapping_add(1);
            state.last_dev_ino = new_dev_ino;
            state.swept_stamp = None;
            state.idle.clear();
        }
        Ok(state.generation)
    }

    #[cfg(unix)]
    fn mark_swept(&self, generation: u64, stamp: FileStamp) -> Result<(), IndexError> {
        let mut state = self
            .pool
            .lock()
            .map_err(|_| IndexError::Storage("index lock unavailable".into()))?;
        if state.generation == generation {
            state.swept_stamp = Some(stamp);
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn acquire_slot(&self) -> Result<(SlotLease<'_>, Option<FileStamp>), IndexError> {
        let mut state = self
            .pool
            .lock()
            .map_err(|_| IndexError::Storage("index lock unavailable".into()))?;
        while state.in_use >= MAX_READER_CONNS {
            state = self
                .available
                .wait(state)
                .map_err(|_| IndexError::Storage("index lock unavailable".into()))?;
        }
        state.in_use += 1;
        let swept_stamp = state.swept_stamp.clone();
        Ok((SlotLease { owner: self }, swept_stamp))
    }

    #[cfg(not(unix))]
    fn mark_swept(&self, stamp: FileStamp) -> Result<(), IndexError> {
        let mut state = self
            .pool
            .lock()
            .map_err(|_| IndexError::Storage("index lock unavailable".into()))?;
        state.swept_stamp = Some(stamp);
        Ok(())
    }

    fn sweep_current(&self) -> Result<(), IndexError> {
        let stamp = FileStamp::read(&self.path)?;
        #[cfg(not(unix))]
        let _ = stamp;
        #[cfg(unix)]
        {
            let last_dev_ino = self
                .pool
                .lock()
                .map_err(|_| IndexError::Storage("index lock unavailable".into()))?
                .last_dev_ino;
            if stamp.dev_ino() != last_dev_ino {
                self.reject_old_journals()?;
            }
        }
        let index = ReadOnlySqliteIndex::open(&self.path)?;
        sweep_vault_only_cache(&self.cache, &index)
    }

    #[cfg(unix)]
    fn open_with_swap_retry(
        &self,
        stamp: &FileStamp,
        generation: u64,
        should_sweep: bool,
    ) -> Result<PooledReader, IndexError> {
        let mut generation = generation;
        let mut should_sweep = should_sweep;
        let fresh = match PooledReader::open(&self.path, stamp, generation) {
            Ok(reader) => reader,
            Err(err) => {
                let next = FileStamp::read(&self.path)?;
                if next.dev_ino() == stamp.dev_ino() {
                    let _ = self.invalidate_pool(generation, stamp.dev_ino());
                    let _ = self.sweep_current();
                    return Err(err);
                }
                self.reject_old_journals()?;
                generation = self.invalidate_pool(generation, next.dev_ino())?;
                should_sweep = true;
                PooledReader::open(&self.path, &next, generation)?
            }
        };
        if should_sweep {
            sweep_vault_only_cache(&self.cache, &fresh.index)?;
            self.mark_swept(generation, fresh.stamp.clone())?;
        }
        Ok(fresh)
    }

    fn read<T>(
        &self,
        query: impl Fn(&ReadOnlySqliteIndex) -> Result<T, IndexError>,
    ) -> Result<T, IndexError> {
        #[cfg(unix)]
        {
            let CheckedOutReader {
                mut lease,
                mut generation,
                last_dev_ino,
                swept_stamp,
            } = self.checkout()?;
            let stamp = FileStamp::read(&self.path)?;
            let needs_reopen = lease
                .reader
                .as_ref()
                .is_none_or(|reader| reader.stamp != stamp);
            if needs_reopen {
                let had_stale_reader = lease.reader.is_some();
                let prev_dev_ino = lease
                    .reader
                    .as_ref()
                    .map_or(last_dev_ino, |r| r.stamp.dev_ino());
                if stamp.dev_ino() != prev_dev_ino {
                    self.reject_old_journals()?;
                }
                lease.reader = None;
                let should_sweep = had_stale_reader || swept_stamp.as_ref() != Some(&stamp);
                if had_stale_reader || stamp.dev_ino() != last_dev_ino {
                    generation = self.invalidate_pool(generation, stamp.dev_ino())?;
                }
                let fresh = self.open_with_swap_retry(&stamp, generation, should_sweep)?;
                lease.reader = Some(fresh);
            } else if swept_stamp.as_ref() != Some(&stamp)
                && let Some(reader) = lease.reader.as_ref()
            {
                sweep_vault_only_cache(&self.cache, &reader.index)?;
                self.mark_swept(reader.generation, reader.stamp.clone())?;
            }
            let Some(reader) = lease.reader.as_ref() else {
                return Err(IndexError::Storage("index reader missing".into()));
            };
            let value = query(&reader.index)?;
            if reader.stamp.verify(&self.path).is_ok() {
                return Ok(value);
            }
            // Retry once only if the index was cleanly replaced by a standalone snapshot
            // (new inode with zero non-empty WAL/journal sidecars).
            let current_dev_ino = reader.stamp.dev_ino();
            let current_gen = reader.generation;
            let next = FileStamp::read(&self.path)?;
            lease.reader = None;
            if next.dev_ino() == current_dev_ino {
                let _ = self.invalidate_pool(current_gen, current_dev_ino);
                let _ = self.sweep_current();
                return Err(IndexError::Storage("index changed during read".into()));
            }
            self.reject_old_journals()?;
            let next_gen = self.invalidate_pool(current_gen, next.dev_ino())?;
            let fresh = PooledReader::open(&self.path, &next, next_gen)?;
            sweep_vault_only_cache(&self.cache, &fresh.index)?;
            self.mark_swept(next_gen, fresh.stamp.clone())?;
            let retried = query(&fresh.index)?;
            fresh.stamp.verify(&self.path)?;
            lease.reader = Some(fresh);
            Ok(retried)
        }
        #[cfg(not(unix))]
        {
            let (_slot, mut swept_stamp) = self.acquire_slot()?;
            for attempt in 0..2 {
                let stamp = FileStamp::read(&self.path)?;
                let index = ReadOnlySqliteIndex::open(&self.path)?;
                if stamp.verify(&self.path).is_err() {
                    let _ = self.sweep_current();
                    if attempt == 0 && !FileStamp::read(&self.path)?.has_active_journal() {
                        swept_stamp = None;
                        continue;
                    }
                    return Err(IndexError::Storage("index changed during read".into()));
                }
                if swept_stamp.as_ref() != Some(&stamp) {
                    sweep_vault_only_cache(&self.cache, &index)?;
                    self.mark_swept(stamp.clone())?;
                    swept_stamp = Some(stamp.clone());
                }
                let value = query(&index)?;
                drop(index);
                if stamp.verify(&self.path).is_ok() {
                    return Ok(value);
                }
                let _ = self.sweep_current();
                if attempt == 0 && !FileStamp::read(&self.path)?.has_active_journal() {
                    swept_stamp = None;
                    continue;
                }
                return Err(IndexError::Storage("index changed during read".into()));
            }
            Err(IndexError::Storage("index changed during read".into()))
        }
    }

    #[cfg(unix)]
    fn reject_old_journals(&self) -> Result<(), IndexError> {
        // SQLite locates journals by name. An old WAL must never overlay a new inode.
        for suffix in ["-wal", "-journal"] {
            let path = sidecar_path(&self.path, suffix);
            let meta = checked_file(&path)
                .map_err(|_| IndexError::Storage("invalid index journal".into()))?;
            if meta.is_some_and(|meta| meta.len() != 0) {
                return Err(IndexError::Storage(
                    "index replacement requires a standalone snapshot".into(),
                ));
            }
        }
        Ok(())
    }
}

impl IndexReader for ReloadingIndex {
    fn search_fts(&self, query: &SearchQuery) -> Result<Vec<SearchHit>, IndexError> {
        self.read(|index| index.search_fts(query))
    }

    fn search_events(
        &self,
        query: &docket_index::EventSearchQuery,
    ) -> Result<Vec<docket_index::EventSearchHit>, IndexError> {
        self.read(|index| index.search_events(query))
    }

    fn get_case(&self, id: &CaseId) -> Result<Option<IndexedCaseSummary>, IndexError> {
        self.read(|index| index.get_case(id))
    }

    fn get_revision(
        &self,
        id: &CaseId,
        rev: Option<RevisionNumber>,
    ) -> Result<Option<IndexedRevisionRecord>, IndexError> {
        self.read(|index| index.get_revision(id, rev))
    }
}

#[derive(Debug)]
struct SharedKeys(Arc<AgeSanitizedKeyRing>);

impl SanitizedKeyRing for SharedKeys {
    fn recipient_string(&self) -> String {
        self.0.recipient_string()
    }

    fn encrypt_sanitized(&self, plaintext: &[u8]) -> Result<Bytes, VaultError> {
        self.0.encrypt_sanitized(plaintext)
    }

    fn decrypt_sanitized(&self, ciphertext: &[u8]) -> Result<Bytes, VaultError> {
        self.0.decrypt_sanitized(ciphertext)
    }

    fn encrypt_sanitized_zstd(&self, plaintext: &[u8]) -> Result<Bytes, VaultError> {
        self.0.encrypt_sanitized_zstd(plaintext)
    }

    fn decrypt_sanitized_zstd(&self, ciphertext: &[u8], limit: u64) -> Result<Bytes, VaultError> {
        self.0.decrypt_sanitized_zstd(ciphertext, limit)
    }
}

type Reader = AgentReadGateway<ReloadingIndex, LocalFsVault, SharedKeys>;

#[derive(Debug, Clone)]
pub(super) struct Gateway {
    reader: Arc<Reader>,
    jobs: BlockingPool,
}

impl Gateway {
    pub(super) fn open(
        store: &OpaqueCasStore,
        keys: Arc<AgeSanitizedKeyRing>,
        index: &Path,
        cache: PathBuf,
        jobs: BlockingPool,
    ) -> Result<Self, DaemonError> {
        let cache = SecureCache::new(cache, DEFAULT_CACHE_MAX_BYTES)?;
        let deps = GatewayDeps {
            index: ReloadingIndex::new(index, cache.clone())?,
            vault: store.vault.clone(),
            key_ring: SharedKeys(keys),
        };
        Ok(Self {
            reader: Arc::new(AgentReadGateway::new(deps, cache)),
            jobs,
        })
    }

    fn server(&self) -> DocketMcpServer<Reader> {
        DocketMcpServer::new(Arc::clone(&self.reader))
    }
}

fn read_error() -> ErrorData {
    ErrorData::internal_error("gateway read failed", None)
}

impl ServerHandler for Gateway {
    fn get_info(&self) -> ServerConfig {
        self.server().get_info()
    }

    async fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        self.server().list_tools(request, context).await
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        // MCP can return an SSE response before the synchronous search or decryption finishes.
        let gateway = self.clone();
        let runtime = Handle::current();
        self.jobs
            .run(move || {
                let index = gateway.reader.index();
                let path = &index.path;
                let stamp = FileStamp::read(path).map_err(|_| read_error())?;
                let result = match runtime
                    .block_on(gateway.server().call_tool(request.clone(), context.clone()))
                {
                    Ok(result) => result,
                    Err(err) => {
                        if stamp.verify(path).is_err() {
                            let _ = index.sweep_current();
                        }
                        return Err(err);
                    }
                };
                if stamp.verify(path).is_ok() {
                    return Ok(result);
                }
                let sweep_res = index.sweep_current();
                let next = FileStamp::read(path).map_err(|_| read_error())?;
                #[cfg(unix)]
                {
                    if next.dev_ino() == stamp.dev_ino() || index.reject_old_journals().is_err() {
                        return Err(read_error());
                    }
                }
                #[cfg(not(unix))]
                {
                    if next.has_active_journal() {
                        return Err(read_error());
                    }
                }
                sweep_res.map_err(|_| read_error())?;
                let retried = match runtime.block_on(gateway.server().call_tool(request, context)) {
                    Ok(retried) => retried,
                    Err(err) => {
                        if next.verify(path).is_err() {
                            let _ = index.sweep_current();
                        }
                        return Err(err);
                    }
                };
                if next.verify(path).is_err() {
                    let _ = index.sweep_current();
                    return Err(read_error());
                }
                Ok(retried)
            })
            .await
            .map_err(|_| read_error())?
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::{FileStamp, sidecar_path};

    #[test]
    fn file_stamp_tracks_wal_sidecar_changes() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let index = dir.path().join("index.sqlite");
        fs::write(&index, b"main")?;
        let wal = sidecar_path(&index, "-wal");

        let without_wal = FileStamp::read(&index)?;
        assert_eq!(without_wal.wal, None);
        without_wal.verify(&index)?;

        fs::write(&wal, b"")?;
        let empty_wal = FileStamp::read(&index)?;
        assert_eq!(empty_wal.wal, None);
        assert_eq!(without_wal, empty_wal);
        without_wal.verify(&index)?;

        fs::write(&wal, b"frame1")?;
        let with_wal = FileStamp::read(&index)?;
        #[cfg(unix)]
        assert_eq!(with_wal.dev_ino(), without_wal.dev_ino());
        assert_eq!(with_wal.wal.as_ref().map(|w| w.len), Some(6));
        assert_ne!(without_wal, with_wal);
        assert!(without_wal.verify(&index).is_err());

        fs::write(&wal, b"frame1frame2")?;
        let grown_wal = FileStamp::read(&index)?;
        assert_eq!(grown_wal.wal.as_ref().map(|w| w.len), Some(12));
        assert_ne!(with_wal, grown_wal);

        fs::write(&wal, b"")?;
        let truncated_wal = FileStamp::read(&index)?;
        assert_eq!(truncated_wal.wal, None);
        assert_ne!(grown_wal, truncated_wal);

        fs::remove_file(&wal)?;
        let cleared_wal = FileStamp::read(&index)?;
        assert_eq!(cleared_wal.wal, None);
        assert_ne!(grown_wal, cleared_wal);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn file_stamp_rejects_symlinked_wal_and_shm_sidecars() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = TempDir::new()?;
        let index = dir.path().join("index.sqlite");
        let target = dir.path().join("outside");
        fs::write(&index, b"main")?;
        fs::write(&target, b"")?;

        let shm = sidecar_path(&index, "-shm");
        std::os::unix::fs::symlink(&target, &shm)?;
        assert!(FileStamp::read(&index).is_err());
        fs::remove_file(&shm)?;

        let wal = sidecar_path(&index, "-wal");
        std::os::unix::fs::symlink(&target, &wal)?;
        assert!(FileStamp::read(&index).is_err());
        fs::remove_file(&wal)?;

        let journal = sidecar_path(&index, "-journal");
        std::os::unix::fs::symlink(&target, &journal)?;
        assert!(FileStamp::read(&index).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn reloading_index_retries_once_on_clean_standalone_inode_swap()
    -> Result<(), Box<dyn std::error::Error>> {
        use super::ReloadingIndex;
        use docket_index::SqliteIndex;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = TempDir::new()?;
        let index_path = dir.path().join("index.sqlite");
        let replacement = dir.path().join("replacement.sqlite");
        SqliteIndex::open(&index_path)?.finalize_standalone()?;
        SqliteIndex::open(&replacement)?.finalize_standalone()?;

        let cache =
            super::SecureCache::new(dir.path().join("cache"), super::DEFAULT_CACHE_MAX_BYTES)?;
        let reloading = ReloadingIndex::new(&index_path, cache)?;
        let calls = AtomicUsize::new(0);
        let stats = reloading.read(|idx| {
            let n = calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                fs::rename(&replacement, &index_path)?;
            }
            idx.stats()
        })?;
        assert_eq!(stats.total_cases, 0);
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // A dirty non-empty WAL sidecar accompanying an inode swap must still fail closed.
        let replacement2 = dir.path().join("replacement2.sqlite");
        SqliteIndex::open(&replacement2)?.finalize_standalone()?;
        let calls2 = AtomicUsize::new(0);
        let err = reloading.read(|idx| {
            let n = calls2.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                fs::rename(&replacement2, &index_path)?;
                fs::write(sidecar_path(&index_path, "-wal"), b"dirty-wal-frame")?;
            }
            idx.stats()
        });
        assert!(err.is_err());
        assert_eq!(calls2.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[cfg(unix)]
    fn seed_test_case(
        db: &docket_index::SqliteIndex,
        case_id: &docket_spec::CaseId,
        rights: docket_spec::DataRights,
        sensitivity: docket_spec::Sensitivity,
    ) -> Result<(), Box<dyn std::error::Error>> {
        use std::collections::BTreeMap;

        use docket_index::{DistilledRevisionWrite, IndexWriter};
        use docket_spec::{
            Blake3Digest, CaseCard, CaseManifest, CaseManifestInit, CaseMetrics, CaseSignals,
            Classification, HexDigest64, LinkConfidence, ProjectMetadata, ProvenanceMetadata,
            RevisionNumber, SafeRelPath,
        };

        let rev = RevisionNumber::new(1)?;
        let rel = SafeRelPath::parse("distilled/card.json")?;
        let sha = HexDigest64::parse("sha256", "a".repeat(64))?;
        let b3 = Blake3Digest::parse(blake3::hash(b"{}").to_hex().to_string())?;
        let card = CaseCard {
            evidence: None,
            case_id: case_id.clone(),
            title: "cache sweep test".to_owned(),
            repo_id: None,
            parent_session_id: None,
            stack: Vec::new(),
            goal: "goal".to_owned(),
            outcome: "success".to_owned(),
            what_worked: Vec::new(),
            dead_ends: Vec::new(),
            error_tags: Vec::new(),
            verification_commands: Vec::new(),
            metrics: CaseMetrics {
                event_count: 1,
                tool_calls: 0,
                duration_sec: 1,
                models: Vec::new(),
                total_tokens: None,
                canonical_models: Vec::new(),
                estimated_cost_micros: None,
            },
        };
        let manifest = CaseManifest::new(CaseManifestInit {
            schema_version: "0.2".to_owned(),
            case_id: case_id.clone(),
            revision: rev,
            data_rights: rights,
            sensitivity: Classification::new(rights, sensitivity).sensitivity(),
            allow_export: true,
            link_confidence: LinkConfidence::Exact,
            project: ProjectMetadata {
                repo_id: None,
                cwd_hash: None,
                branch: None,
                base_commit: None,
                final_commit: None,
            },
            provenance: ProvenanceMetadata {
                clients: vec!["t3".to_owned()],
                models: None,
                home_rules_sha: None,
                dotfiles_sha: None,
                parent_session_id: None,
            },
            signals: CaseSignals {
                outcome: "success".to_owned(),
                verification_ran: false,
                tests_passed: false,
                human_corrections: 0,
                benchmark_candidate: false,
            },
            artifacts: Vec::new(),
            files_sha256: BTreeMap::from([(rel.clone(), sha.clone())]),
            files_blake3: BTreeMap::from([(rel, b3)]),
        })?;
        db.record_distilled_revision(&DistilledRevisionWrite {
            manifest,
            manifest_sha256: sha,
            card,
            sanitized_excerpt: "excerpt".to_owned(),
            created_at: "2026-12-03T09:00:00Z".to_owned(),
            updated_at: "2026-12-03T09:05:00Z".to_owned(),
        })?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn hot_swap_to_vault_only_purges_cached_case_on_next_read_and_startup()
    -> Result<(), Box<dyn std::error::Error>> {
        use docket_index::{IndexReader, ReadOnlySqliteIndex, SqliteIndex};
        use docket_spec::{
            Blake3Digest, CaseId, DataRights, RevisionNumber, SafeRelPath, Sensitivity,
        };

        use super::{DEFAULT_CACHE_MAX_BYTES, ReloadingIndex, SecureCache};

        let dir = TempDir::new()?;
        let index_path = dir.path().join("index.sqlite");
        let replacement = dir.path().join("replacement.sqlite");
        let cache = SecureCache::new(dir.path().join("cache"), DEFAULT_CACHE_MAX_BYTES)?;

        let case_open = CaseId::parse("2026-12-03_t3_11111111")?;
        let case_ratchet = CaseId::parse("2026-12-03_t3_22222222")?;
        let case_gone = CaseId::parse("2026-12-03_t3_99999999")?;
        let rev = RevisionNumber::new(1)?;
        let rel = SafeRelPath::parse("distilled/card.json")?;
        let payload = b"{}";
        let b3 = Blake3Digest::parse(blake3::hash(payload).to_hex().to_string())?;

        {
            let db = SqliteIndex::open(&index_path)?;
            seed_test_case(&db, &case_open, DataRights::OwnOpen, Sensitivity::Normal)?;
            seed_test_case(&db, &case_ratchet, DataRights::OwnOpen, Sensitivity::Normal)?;
            db.finalize_standalone()?;
        }

        cache.write_verified_atomic(&case_open, rev, &rel, payload, Some(&b3), None)?;
        cache.write_verified_atomic(&case_ratchet, rev, &rel, payload, Some(&b3), None)?;
        cache.write_verified_atomic(&case_gone, rev, &rel, payload, Some(&b3), None)?;

        // Startup sweep must immediately purge `case_gone` (not present in index) while retaining
        // authorized open cases.
        let reloading = ReloadingIndex::new(&index_path, cache.clone())?;
        assert!(!cache.root().join(case_gone.as_str()).exists());
        assert!(cache.root().join(case_open.as_str()).exists());
        assert!(cache.root().join(case_ratchet.as_str()).exists());

        // Hot-swap `index.sqlite` with a standalone snapshot where `case_ratchet` is now
        // `client_nda` (`vault_only`).
        {
            let db = SqliteIndex::open(&replacement)?;
            seed_test_case(&db, &case_open, DataRights::OwnOpen, Sensitivity::Normal)?;
            seed_test_case(
                &db,
                &case_ratchet,
                DataRights::ClientNda,
                Sensitivity::Normal,
            )?;
            db.finalize_standalone()?;
        }
        fs::rename(&replacement, &index_path)?;

        // Querying `stats()` (not `case_ratchet`) must still sweep and purge `case_ratchet`.
        let stats = reloading.read(ReadOnlySqliteIndex::stats)?;
        assert_eq!(stats.total_cases, 2);
        assert!(
            !cache.root().join(case_ratchet.as_str()).exists(),
            "vault_only case must be purged from SecureCache on next read after hot-swap"
        );
        assert!(cache.root().join(case_open.as_str()).exists());

        // Querying an unrelated case after a second hot-swap where `case_open` becomes `secret`
        // must also purge `case_open`.
        let replacement2 = dir.path().join("replacement2.sqlite");
        {
            let db = SqliteIndex::open(&replacement2)?;
            seed_test_case(&db, &case_open, DataRights::OwnOpen, Sensitivity::Secret)?;
            seed_test_case(
                &db,
                &case_ratchet,
                DataRights::ClientNda,
                Sensitivity::Normal,
            )?;
            db.finalize_standalone()?;
        }
        fs::rename(&replacement2, &index_path)?;

        let summary = reloading.get_case(&case_ratchet)?;
        assert!(summary.is_some());
        assert!(!cache.root().join(case_open.as_str()).exists());
        Ok(())
    }
}
