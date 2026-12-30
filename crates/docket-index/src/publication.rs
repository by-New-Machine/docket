//! Coordinate the final authorization check and atomic publish with local index writers.
//! Readers and staging never take this lock. It must survive a destination rename.
use std::fs::File;
use std::path::Path;

use crate::IndexError;
use crate::directory::{MissingDirectory, checked_directory};

pub struct PublicationLock {
    _handle: File,
}

impl PublicationLock {
    /// Take the exclusive lock for a short recheck and publication. Never hold it over an await.
    pub fn acquire(directory: &Path) -> Result<Self, IndexError> {
        Self::open(directory, true)
    }

    pub(crate) fn for_writer(index: &Path) -> Result<Self, IndexError> {
        let directory = index
            .parent()
            .ok_or_else(|| IndexError::Storage("missing index directory".into()))?;
        Self::open(directory, false)
    }

    fn open(directory: &Path, exclusive: bool) -> Result<Self, IndexError> {
        let invalid = || IndexError::Storage("cannot open the index publication lock".into());
        let directory =
            checked_directory(directory, MissingDirectory::Reject).map_err(|_| invalid())?;
        let file = handle(&directory).map_err(|_| invalid())?;
        let lock = if exclusive {
            file.try_lock()
        } else {
            file.try_lock_shared()
        };
        lock.map_err(|_| {
            IndexError::Storage("index publication or update in progress, retry".into())
        })?;
        Ok(Self { _handle: file })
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
