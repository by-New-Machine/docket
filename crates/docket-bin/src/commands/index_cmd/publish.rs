use std::collections::{BTreeMap, BTreeSet};
use std::fs;
#[cfg(unix)]
use std::fs::File;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use docket_index::directory::{MissingDirectory, checked_directory};
use docket_index::{
    DEFAULT_CACHE_MAX_BYTES, PublicationLock, RebuiltCasePolicy, SecureCache, SqliteIndex,
};
use docket_spec::CaseId;
use tempfile::NamedTempFile;

use super::super::{CommandResult, failure, invalid_argument};
use crate::paths::{VaultPaths, open_regular_file};

#[derive(Debug, PartialEq, Eq)]
pub(super) struct SidecarStamp {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    len: u64,
    modified: SystemTime,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct IndexFileStamp {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    len: u64,
    modified: SystemTime,
    wal: Option<SidecarStamp>,
    journal: Option<SidecarStamp>,
}

pub(super) struct WatchedIndex {
    pub(super) path: PathBuf,
    pub(super) stamp: Option<IndexFileStamp>,
}

fn sidecar_path(target: &Path, suffix: &str) -> PathBuf {
    let mut raw = target.as_os_str().to_owned();
    raw.push(suffix);
    PathBuf::from(raw)
}

fn capture_sidecar_stamp(target: &Path, suffix: &str) -> CommandResult<Option<SidecarStamp>> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    let sidecar = sidecar_path(target, suffix);
    let meta = match fs::symlink_metadata(&sidecar) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(failure(format!(
                "refusing non-regular SQLite sidecar: {}",
                sidecar.display()
            )));
        }
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(failure(err)),
    };
    if meta.len() == 0 {
        return Ok(None);
    }
    Ok(Some(SidecarStamp {
        #[cfg(unix)]
        dev: meta.dev(),
        #[cfg(unix)]
        ino: meta.ino(),
        len: meta.len(),
        modified: meta.modified().map_err(failure)?,
    }))
}

fn capture_index_stamp(path: &Path) -> CommandResult<Option<IndexFileStamp>> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    let _ = capture_sidecar_stamp(path, "-shm")?;
    let wal = capture_sidecar_stamp(path, "-wal")?;
    let journal = capture_sidecar_stamp(path, "-journal")?;
    let meta = match path.symlink_metadata() {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if wal.is_some() || journal.is_some() {
                return Err(failure(format!(
                    "unexpected SQLite journal sidecar without database: {}",
                    path.display()
                )));
            }
            return Ok(None);
        }
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(failure(format!(
                "existing index must be a regular non-symlink file: {}",
                path.display()
            )));
        }
        Err(err) => return Err(failure(err)),
        Ok(meta) => meta,
    };
    Ok(Some(IndexFileStamp {
        #[cfg(unix)]
        dev: meta.dev(),
        #[cfg(unix)]
        ino: meta.ino(),
        len: meta.len(),
        modified: meta.modified().map_err(failure)?,
        wal,
        journal,
    }))
}

const POLICY_MERGE_PAGE_SIZE: usize = 1_000;

fn merge_policies_from_file(
    path: &Path,
    policies: &mut BTreeMap<CaseId, RebuiltCasePolicy>,
) -> CommandResult<()> {
    let existing = SqliteIndex::open_readonly(path).map_err(|err| {
        failure(format!(
            "failed to read existing index policies at {} (pass --fresh to discard local ratchets): {err}",
            path.display()
        ))
    })?;
    let mut cursor: Option<CaseId> = None;
    loop {
        let loaded = existing
            .list_case_policies_after(cursor.as_ref(), POLICY_MERGE_PAGE_SIZE)
            .map_err(|err| {
                failure(format!(
                    "failed to load existing index policies at {} (pass --fresh to discard local ratchets): {err}",
                    path.display()
                ))
            })?;
        if loaded.is_empty() {
            break;
        }
        let page_len = loaded.len();
        cursor = loaded.keys().next_back().cloned();
        for (case_id, policy) in loaded {
            policies
                .entry(case_id)
                .and_modify(|curr| *curr = curr.ratchet(policy))
                .or_insert(policy);
        }
        if page_len < POLICY_MERGE_PAGE_SIZE {
            break;
        }
    }
    Ok(())
}

pub(super) fn load_existing_policies(
    paths: &VaultPaths,
    resolved_target: &Path,
    fresh: bool,
) -> CommandResult<(BTreeMap<CaseId, RebuiltCasePolicy>, Vec<WatchedIndex>)> {
    let target_stamp = capture_index_stamp(resolved_target)?;
    if target_stamp.as_ref().is_some_and(|s| s.journal.is_some()) {
        return Err(failure(
            "refusing rebuild over target index with active rollback journal",
        ));
    }
    let mut watched = vec![WatchedIndex {
        path: resolved_target.to_path_buf(),
        stamp: target_stamp,
    }];
    if fresh {
        return Ok((BTreeMap::new(), watched));
    }

    let mut policies = BTreeMap::new();
    let home_same_as_target = paths
        .index_db
        .parent()
        .and_then(|p| checked_directory(p, MissingDirectory::Allow).ok())
        .zip(paths.index_db.file_name())
        .map(|(dir, name)| dir.join(name))
        .is_some_and(|canonical_home| canonical_home == resolved_target);

    if !home_same_as_target {
        let home_stamp = capture_index_stamp(&paths.index_db)?;
        if home_stamp.as_ref().is_some_and(|s| s.journal.is_some()) {
            return Err(failure(
                "refusing rebuild while vault home index has an active rollback journal",
            ));
        }
        if home_stamp.is_some() {
            merge_policies_from_file(&paths.index_db, &mut policies)?;
        }
        watched.push(WatchedIndex {
            path: paths.index_db.clone(),
            stamp: home_stamp,
        });
    }
    if watched[0].stamp.is_some() {
        merge_policies_from_file(resolved_target, &mut policies)?;
    }
    Ok((policies, watched))
}

pub(super) fn validate_target(
    target: &Path,
    require_private_parent: bool,
) -> CommandResult<(PathBuf, PathBuf)> {
    let parent_raw = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent = checked_directory(parent_raw, MissingDirectory::Reject).map_err(failure)?;
    let name = target
        .file_name()
        .ok_or_else(|| invalid_argument("rebuild target must include a filename"))?;
    #[cfg(unix)]
    if require_private_parent {
        use std::os::unix::fs::PermissionsExt;
        if parent
            .symlink_metadata()
            .map_err(failure)?
            .permissions()
            .mode()
            & 0o077
            != 0
        {
            return Err(failure(
                "index rebuild --apply requires a private vault home (0700)",
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = require_private_parent;
    let resolved = parent.join(name);
    match resolved.symlink_metadata() {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(failure("refusing symlink or non-regular rebuild target"));
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(failure(err)),
    }
    Ok((parent, resolved))
}

fn remove_stale_sidecar(target: &Path, suffix: &str) -> CommandResult<()> {
    let sidecar = sidecar_path(target, suffix);
    match fs::symlink_metadata(&sidecar) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => Err(failure(format!(
            "refusing non-regular SQLite sidecar: {}",
            sidecar.display()
        ))),
        Ok(_) => match fs::remove_file(&sidecar) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(failure(err)),
        },
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(failure(err)),
    }
}

#[cfg(unix)]
fn same_entry(opened: &File, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (opened.metadata(), path.symlink_metadata()) {
        (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
        _ => false,
    }
}

fn acquire_publication_locks(
    parent: &Path,
    watched: &[WatchedIndex],
) -> CommandResult<Vec<PublicationLock>> {
    let mut dirs = BTreeSet::new();
    dirs.insert(parent.to_path_buf());
    for entry in watched {
        if let Some(dir) = entry.path.parent().filter(|p| !p.as_os_str().is_empty())
            && dir.try_exists().map_err(failure)?
        {
            dirs.insert(checked_directory(dir, MissingDirectory::Reject).map_err(failure)?);
        }
    }
    let mut locks = Vec::with_capacity(dirs.len());
    for dir in dirs {
        locks.push(PublicationLock::acquire(&dir).map_err(failure)?);
    }
    Ok(locks)
}

pub(super) fn publish_rebuilt_snapshot(
    parent: &Path,
    target: &Path,
    temp: NamedTempFile,
    watched: &[WatchedIndex],
    apply: bool,
) -> CommandResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(failure)?;
    }
    temp.as_file().sync_all().map_err(failure)?;
    #[cfg(unix)]
    let directory = File::open(parent).map_err(failure)?;
    let _locks = acquire_publication_locks(parent, watched)?;
    let label = if apply {
        "index.sqlite"
    } else {
        "rebuild target"
    };
    let existing = open_regular_file(target, label, apply).map_err(failure)?;
    if let Some(ref file) = existing {
        file.try_lock()
            .map_err(|_| failure("target index is in use; retry after active operations finish"))?;
    }
    for entry in watched {
        if capture_index_stamp(&entry.path)? != entry.stamp {
            return Err(failure("index changed during rebuild; retry"));
        }
    }
    if capture_sidecar_stamp(target, "-journal")?.is_some() {
        return Err(failure(
            "refusing rebuild over target index with active rollback journal",
        ));
    }
    #[cfg(unix)]
    if !same_entry(&directory, parent) || !same_entry(temp.as_file(), temp.path()) {
        let mut temp = temp;
        temp.disable_cleanup(true);
        return Err(failure("rebuilt snapshot changed before publication"));
    }
    let replace = existing.is_some();
    #[cfg(windows)]
    drop(existing);
    if replace {
        temp.persist(target).map_err(|e| failure(e.error))?;
    } else {
        temp.persist_noclobber(target)
            .map_err(|e| failure(e.error))?;
    }
    // Clean up stale sidecars only after the standalone DELETE-mode snapshot is in place so a
    // crash or persist error can never strip live WAL frames from the prior database.
    for suffix in ["-wal", "-shm", "-journal"] {
        remove_stale_sidecar(target, suffix)?;
    }
    #[cfg(unix)]
    directory.sync_all().map_err(failure)?;
    #[cfg(not(windows))]
    drop(existing);
    Ok(())
}

pub(super) fn purge_vault_only_cache_entries(
    paths: &VaultPaths,
    resolved_target: &Path,
    page_size: usize,
) -> CommandResult<()> {
    if !paths.cache_dir.try_exists().map_err(failure)? {
        return Ok(());
    }
    let cache =
        SecureCache::new(paths.cache_dir.clone(), DEFAULT_CACHE_MAX_BYTES).map_err(failure)?;
    let index = SqliteIndex::open_readonly(resolved_target).map_err(failure)?;
    let mut cursor: Option<CaseId> = None;
    loop {
        let page = index
            .list_cases_after(cursor.as_ref(), page_size)
            .map_err(failure)?;
        if page.is_empty() {
            break;
        }
        let page_len = page.len();
        cursor = page.last().map(|row| row.case_id.clone());
        for row in page {
            if row.classification.is_vault_only() {
                cache.purge_case(&row.case_id).map_err(failure)?;
            }
        }
        if page_len < page_size {
            break;
        }
    }
    Ok(())
}
