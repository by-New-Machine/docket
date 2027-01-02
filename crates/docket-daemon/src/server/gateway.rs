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

#[derive(Debug, PartialEq, Eq)]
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

#[derive(Debug, PartialEq, Eq)]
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
    in_use: usize,
    idle: Vec<PooledReader>,
}

#[cfg(not(unix))]
#[derive(Debug)]
struct PoolState {
    in_use: usize,
}

#[derive(Debug)]
struct ReloadingIndex {
    path: PathBuf,
    pool: Mutex<PoolState>,
    available: Condvar,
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

impl ReloadingIndex {
    fn new(path: &Path) -> Result<Self, IndexError> {
        let stamp = FileStamp::read(path)?;
        #[cfg(unix)]
        {
            let initial = PooledReader::open(path, &stamp, 0)?;
            let last_dev_ino = initial.stamp.dev_ino();
            Ok(Self {
                path: path.into(),
                pool: Mutex::new(PoolState {
                    generation: 0,
                    last_dev_ino,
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
            drop(index);
            Ok(Self {
                path: path.into(),
                pool: Mutex::new(PoolState { in_use: 0 }),
                available: Condvar::new(),
            })
        }
    }

    #[cfg(unix)]
    fn checkout(&self) -> Result<(ReaderLease<'_>, u64, (u64, u64)), IndexError> {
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
        drop(state);
        Ok((
            ReaderLease {
                owner: self,
                reader,
            },
            generation,
            last_dev_ino,
        ))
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
            state.idle.clear();
        }
        Ok(state.generation)
    }

    #[cfg(not(unix))]
    fn acquire_slot(&self) -> Result<SlotLease<'_>, IndexError> {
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
        Ok(SlotLease { owner: self })
    }

    fn read<T>(
        &self,
        query: impl Fn(&ReadOnlySqliteIndex) -> Result<T, IndexError>,
    ) -> Result<T, IndexError> {
        #[cfg(unix)]
        {
            let (mut lease, mut generation, last_dev_ino) = self.checkout()?;
            let stamp = FileStamp::read(&self.path)?;
            let needs_reopen = match lease.reader.as_ref() {
                Some(reader) => reader.stamp != stamp,
                None => true,
            };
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
                if had_stale_reader || stamp.dev_ino() != last_dev_ino {
                    generation = self.invalidate_pool(generation, stamp.dev_ino())?;
                }
                lease.reader = Some(PooledReader::open(&self.path, &stamp, generation)?);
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
                return Err(IndexError::Storage("index changed during read".into()));
            }
            self.reject_old_journals()?;
            let next_gen = self.invalidate_pool(current_gen, next.dev_ino())?;
            let fresh = PooledReader::open(&self.path, &next, next_gen)?;
            let retried = query(&fresh.index)?;
            fresh.stamp.verify(&self.path)?;
            lease.reader = Some(fresh);
            Ok(retried)
        }
        #[cfg(not(unix))]
        {
            let _slot = self.acquire_slot()?;
            for attempt in 0..2 {
                let stamp = FileStamp::read(&self.path)?;
                let index = ReadOnlySqliteIndex::open(&self.path)?;
                if stamp.verify(&self.path).is_err() {
                    if attempt == 0 && !FileStamp::read(&self.path)?.has_active_journal() {
                        continue;
                    }
                    return Err(IndexError::Storage("index changed during read".into()));
                }
                let value = query(&index)?;
                drop(index);
                if stamp.verify(&self.path).is_ok() {
                    return Ok(value);
                }
                if attempt == 0 && !FileStamp::read(&self.path)?.has_active_journal() {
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
        let deps = GatewayDeps {
            index: ReloadingIndex::new(index)?,
            vault: store.vault.clone(),
            key_ring: SharedKeys(keys),
        };
        let cache = SecureCache::new(cache, DEFAULT_CACHE_MAX_BYTES)?;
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
                let result = runtime
                    .block_on(gateway.server().call_tool(request.clone(), context.clone()))?;
                if stamp.verify(path).is_ok() {
                    return Ok(result);
                }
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
                let retried = runtime.block_on(gateway.server().call_tool(request, context))?;
                next.verify(path).map_err(|_| read_error())?;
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

        let reloading = ReloadingIndex::new(&index_path)?;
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
}
