//! Coordinate the final authorization check and atomic publish with local index writers.
//! Readers and staging never take this lock. It must survive a destination rename.
use std::fs::{File, TryLockError};
use std::path::Path;
use std::time::{Duration, Instant};

use crate::IndexError;
use crate::directory::{MissingDirectory, checked_directory};

const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const LOCK_BACKOFF_MS: &[u64] = &[5, 10, 25, 50, 100];

pub struct PublicationLock {
    _handle: File,
}

impl PublicationLock {
    /// Take the exclusive lock for a short recheck and publication, retrying with bounded
    /// backoff on contention. Never hold it over an await.
    pub fn acquire(directory: &Path) -> Result<Self, IndexError> {
        Self::open(directory, true, DEFAULT_LOCK_TIMEOUT)
    }

    /// Non-blocking exclusive lock acquisition that fails immediately on contention.
    pub fn try_acquire(directory: &Path) -> Result<Self, IndexError> {
        Self::open(directory, true, Duration::ZERO)
    }

    /// Exclusive lock acquisition with an explicit retry budget.
    pub fn acquire_with_timeout(directory: &Path, timeout: Duration) -> Result<Self, IndexError> {
        Self::open(directory, true, timeout)
    }

    pub(crate) fn for_writer(index: &Path) -> Result<Self, IndexError> {
        let directory = index
            .parent()
            .ok_or_else(|| IndexError::Storage("missing index directory".into()))?;
        Self::open(directory, false, DEFAULT_LOCK_TIMEOUT)
    }

    fn open(directory: &Path, exclusive: bool, timeout: Duration) -> Result<Self, IndexError> {
        let invalid = || IndexError::Storage("cannot open the index publication lock".into());
        let directory =
            checked_directory(directory, MissingDirectory::Reject).map_err(|_| invalid())?;
        let file = handle(&directory).map_err(|_| invalid())?;
        let deadline = Instant::now() + timeout;
        let mut attempt = 0usize;
        loop {
            let result = if exclusive {
                file.try_lock()
            } else {
                file.try_lock_shared()
            };
            match result {
                Ok(()) => return Ok(Self { _handle: file }),
                Err(TryLockError::WouldBlock) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(IndexError::Storage(
                            "index publication or update in progress, retry".into(),
                        ));
                    }
                    let delay_ms = LOCK_BACKOFF_MS
                        .get(attempt)
                        .copied()
                        .unwrap_or_else(|| LOCK_BACKOFF_MS.last().copied().unwrap_or(100));
                    let sleep_for = Duration::from_millis(delay_ms)
                        .min(deadline.saturating_duration_since(now));
                    std::thread::sleep(sleep_for);
                    attempt = attempt.saturating_add(1);
                }
                Err(TryLockError::Error(_)) => {
                    return Err(IndexError::Storage(
                        "index publication or update in progress, retry".into(),
                    ));
                }
            }
        }
    }
}

#[cfg(unix)]
fn handle(directory: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::MetadataExt;
    let file = File::open(directory)?;
    let actual = file.metadata()?;
    let named = directory.symlink_metadata()?;
    if !named.is_dir() || (actual.dev(), actual.ino()) != (named.dev(), named.ino()) {
        return Err(std::io::Error::other("index directory changed"));
    }
    Ok(file)
}

// A Windows directory cannot serve as a byte-range lock. Keep one stable file next to the index.
#[cfg(not(unix))]
fn handle(directory: &Path) -> std::io::Result<File> {
    let path = directory.join(".index-publication.lock");
    let mut options = File::options();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT, sharing read and write but never delete.
        options.custom_flags(0x0020_0000).share_mode(3);
    }
    let file = options.open(&path)?;
    if !file.metadata()?.is_file() || !path.symlink_metadata()?.is_file() {
        return Err(std::io::Error::other("invalid index publication lock"));
    }
    Ok(file)
}

impl std::fmt::Debug for PublicationLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublicationLock").finish_non_exhaustive()
    }
}
