use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use super::{CACHE_TMP_PREFIX, checked_file};
use crate::directory::{MissingDirectory, checked_directory};

const ORPHAN_AGE: Duration = Duration::from_secs(3600);

#[derive(Debug)]
pub(super) struct LruState {
    max_bytes: u64,
    total_bytes: u64,
    next_tick: u64,
    /// Ordered oldest-first: `(tick, path) -> size_bytes`.
    order: BTreeMap<(u64, PathBuf), u64>,
    /// Fast path lookup: `path -> (tick, size_bytes)`.
    entries: HashMap<PathBuf, (u64, u64)>,
}

impl LruState {
    fn from_initial(max_bytes: u64, mut files: Vec<(SystemTime, PathBuf, u64)>) -> Self {
        files.sort_unstable();
        let mut order = BTreeMap::new();
        let mut entries = HashMap::with_capacity(files.len());
        let mut total_bytes = 0u64;
        let mut next_tick = 1u64;
        for (_, path, size) in files {
            let tick = next_tick;
            next_tick = next_tick.saturating_add(1);
            order.insert((tick, path.clone()), size);
            entries.insert(path, (tick, size));
            total_bytes = total_bytes.saturating_add(size);
        }
        Self {
            max_bytes,
            total_bytes,
            next_tick,
            order,
            entries,
        }
    }

    fn alloc_tick(&mut self) -> u64 {
        let tick = self.next_tick;
        self.next_tick = self.next_tick.saturating_add(1);
        tick
    }

    pub(super) fn record_put(&mut self, root: &Path, path: PathBuf, size: u64) -> io::Result<()> {
        if let Some((old_tick, old_size)) = self.entries.remove(&path) {
            self.order.remove(&(old_tick, path.clone()));
            self.total_bytes = self.total_bytes.saturating_sub(old_size);
        }
        let tick = self.alloc_tick();
        self.order.insert((tick, path.clone()), size);
        self.entries.insert(path, (tick, size));
        self.total_bytes = self.total_bytes.saturating_add(size);
        if self.total_bytes > self.max_bytes {
            self.evict_lru(root)?;
        }
        Ok(())
    }

    pub(super) fn record_remove(&mut self, path: &Path) {
        if let Some((old_tick, old_size)) = self.entries.remove(path) {
            self.order.remove(&(old_tick, path.to_path_buf()));
            self.total_bytes = self.total_bytes.saturating_sub(old_size);
        }
    }

    fn touch(&mut self, path: &Path) {
        let Some((old_tick, size)) = self.entries.remove(path) else {
            return;
        };
        self.order.remove(&(old_tick, path.to_path_buf()));
        let tick = self.alloc_tick();
        let owned = path.to_path_buf();
        self.order.insert((tick, owned.clone()), size);
        self.entries.insert(owned, (tick, size));
    }

    pub(super) fn forget_dir(&mut self, dir: &Path) {
        let matching: Vec<PathBuf> = self
            .entries
            .keys()
            .filter(|path| path.starts_with(dir))
            .cloned()
            .collect();
        for path in matching {
            self.record_remove(&path);
        }
    }

    pub(super) fn purge(&mut self, root: &Path, dir: &Path) -> io::Result<()> {
        if let Err(e) = fs::remove_dir_all(dir)
            && e.kind() != io::ErrorKind::NotFound
        {
            return Err(e);
        }
        self.forget_dir(dir);
        if self.total_bytes > self.max_bytes {
            self.evict_lru(root)?;
        }
        Ok(())
    }

    fn evict_lru(&mut self, root: &Path) -> io::Result<()> {
        let now = SystemTime::now();
        let mut cleaned_case_dirs = HashSet::new();
        while self.total_bytes > self.max_bytes {
            let Some(((_, path), size)) = self.order.pop_first() else {
                self.total_bytes = 0;
                break;
            };
            self.entries.remove(&path);
            self.total_bytes = self.total_bytes.saturating_sub(size);
            if let Some(case_dir) = case_dir_for(root, &path)
                && cleaned_case_dirs.insert(case_dir.clone())
            {
                cleanup_orphaned_temps(root, &case_dir, now)?;
            }
            remove(root, &path)?;
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(super) struct Budget {
    state: Mutex<LruState>,
}

impl Budget {
    pub(super) fn new(root: &Path, max_bytes: u64) -> io::Result<Self> {
        let files = scan_initial(root)?;
        Ok(Self {
            state: Mutex::new(LruState::from_initial(max_bytes, files)),
        })
    }

    pub(super) fn lock(&self) -> io::Result<MutexGuard<'_, LruState>> {
        self.state
            .lock()
            .map_err(|_| io::Error::other("cache lock poisoned"))
    }

    pub(super) fn touch(&self, path: &Path) {
        if let Ok(mut state) = self.state.lock() {
            state.touch(path);
        }
    }
}

fn case_dir_for(root: &Path, path: &Path) -> Option<PathBuf> {
    let rel = path.strip_prefix(root).ok()?;
    let first = rel.components().next()?;
    Some(root.join(first))
}

fn cleanup_orphaned_temps(root: &Path, case_dir: &Path, now: SystemTime) -> io::Result<()> {
    let entries = match fs::read_dir(case_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        result => result?,
    };
    for entry in entries {
        let entry = entry?;
        if !entry
            .file_name()
            .as_encoded_bytes()
            .starts_with(CACHE_TMP_PREFIX.as_bytes())
        {
            continue;
        }
        let meta = match entry.metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            result => result?,
        };
        if meta.is_file() && orphaned(&meta, now) {
            remove(root, &entry.path())?;
        }
    }
    Ok(())
}

fn scan_initial(root: &Path) -> io::Result<Vec<(SystemTime, PathBuf, u64)>> {
    let now = SystemTime::now();
    let mut files = Vec::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        let entries = match fs::read_dir(&dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            result => result?,
        };
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            let meta = match fs::symlink_metadata(&path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                result => result?,
            };
            if meta.is_dir() {
                dirs.push(path);
            } else if meta.is_file() {
                if (dir == root || dir.parent() == Some(root))
                    && entry
                        .file_name()
                        .as_encoded_bytes()
                        .starts_with(CACHE_TMP_PREFIX.as_bytes())
                {
                    if orphaned(&meta, now) {
                        remove(root, &path)?;
                    }
                    continue;
                }
                let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                files.push((modified, path, meta.len()));
            }
        }
    }
    Ok(files)
}

fn orphaned(meta: &Metadata, now: SystemTime) -> bool {
    meta.modified()
        .is_ok_and(|mtime| now.duration_since(mtime).is_ok_and(|age| age > ORPHAN_AGE))
}

fn remove(root: &Path, path: &Path) -> io::Result<()> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    checked_directory(parent, MissingDirectory::Allow)?;
    if !parent.exists() {
        return Ok(());
    }
    if checked_file(path)?.is_some()
        && let Err(e) = fs::remove_file(path)
        && e.kind() != io::ErrorKind::NotFound
    {
        return Err(e);
    }
    for dir in parent.ancestors() {
        if dir == root || fs::remove_dir(dir).is_err() {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn touch_does_not_resurrect_evicted_or_purged_paths() {
        let mut lru = LruState::from_initial(100, Vec::new());
        let p = PathBuf::from("/tmp/nonexistent-case/rev-1/distilled/card.json");
        lru.touch(&p);
        assert_eq!(lru.total_bytes, 0);
        assert!(lru.entries.is_empty());
        assert!(lru.order.is_empty());

        lru.order.insert((1, p.clone()), 40);
        lru.entries.insert(p.clone(), (1, 40));
        lru.total_bytes = 40;
        lru.next_tick = 2;

        lru.touch(&p);
        assert_eq!(lru.total_bytes, 40);
        assert_eq!(lru.entries.get(&p), Some(&(2, 40)));
        assert_eq!(lru.order.get(&(2, p.clone())), Some(&40));

        lru.forget_dir(Path::new("/tmp/nonexistent-case"));
        assert_eq!(lru.total_bytes, 0);
        assert!(lru.entries.is_empty());

        lru.touch(&p);
        assert_eq!(lru.total_bytes, 0);
        assert!(lru.entries.is_empty());
        assert!(lru.order.is_empty());
    }
}
