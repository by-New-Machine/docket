use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use docket_index::directory::{MissingDirectory, checked_directory};
use docket_spec::{SafeRelPath, looks_like_short_8_3_name};
use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::ImproveError;

const MAX_FILE: u64 = 16 * 1024 * 1024;
const MAX_TREE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_ENTRIES: usize = 100_000;
const MAX_PATH: usize = 4096;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TamperError {
    #[error("invalid protected pattern")]
    InvalidPattern,
    #[error("invalid candidate path")]
    InvalidPath,
    #[error("candidate touches a protected path")]
    Protected(String),
    #[error("protected file changed")]
    Changed(String),
    #[error("cannot establish protected file integrity")]
    Unverifiable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtectedPaths {
    patterns: Vec<Vec<String>>,
}

/// Capture in a trusted, quiescent workspace before exposing it to a candidate.
/// Keep this value outside that workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtectedBaseline {
    pub(crate) root: PathBuf,
    policy: ProtectedPaths,
    dirs: BTreeSet<String>,
    files: BTreeMap<String, [u8; 32]>,
}

pub(crate) fn valid_path(path: &str) -> bool {
    path.len() <= MAX_PATH
        && !path.trim().is_empty()
        && !path.contains(':')
        && SafeRelPath::parse(path).is_ok()
        && !path
            .split('/')
            .any(|part| part.ends_with(['.', ' ']) || looks_like_short_8_3_name(part))
}

// Wildcards operate on characters within one component. The only cross-directory
// wildcard is a complete ** component. Neither matcher recurses or backtracks.
pub(crate) fn component(pattern: &str, name: &str) -> bool {
    if !pattern.contains(['*', '?']) {
        return pattern == name;
    }
    let mut matched = vec![false; name.chars().count() + 1];
    matched[0] = true;
    for token in pattern.chars() {
        let mut previous = matched[0];
        matched[0] &= token == '*';
        for (i, c) in name.chars().enumerate() {
            let hit = if token == '*' {
                matched[i] || matched[i + 1]
            } else {
                previous && (token == '?' || token == c)
            };
            previous = std::mem::replace(&mut matched[i + 1], hit);
        }
    }
    matched.last() == Some(&true)
}

fn matches_prefix(pattern: &[String], parts: &[&str]) -> bool {
    let mut matched = vec![false; parts.len() + 1];
    matched[0] = true;
    for token in pattern {
        if token == "**" {
            if let Some(first) = matched.iter().position(|v| *v) {
                matched[first..].fill(true);
            }
        } else {
            for i in (0..parts.len()).rev() {
                matched[i + 1] = matched[i] && component(token, parts[i]);
            }
            matched[0] = false;
        }
    }
    matched.contains(&true)
}

impl ProtectedPaths {
    /// Case-insensitive ASCII relative prefixes with `*`, `?`, and whole-component `**`.
    /// Unsupported glob syntax or non-ASCII patterns are rejected rather than interpreted loosely.
    pub fn new(patterns: &[impl AsRef<str>]) -> Result<Self, TamperError> {
        if patterns.is_empty() || patterns.len() > 256 {
            return Err(TamperError::InvalidPattern);
        }
        let mut compiled = Vec::new();
        for pattern in patterns {
            let raw = pattern.as_ref();
            let path = raw.strip_suffix('/').unwrap_or(raw);
            if !path.is_ascii()
                || !valid_path(path)
                || path.contains(['[', ']', '{', '}'])
                || path.split('/').any(|s| s.contains("**") && s != "**")
            {
                return Err(TamperError::InvalidPattern);
            }
            compiled.push(path.split('/').map(str::to_ascii_lowercase).collect());
        }
        Ok(Self { patterns: compiled })
    }

    fn protects(&self, path: &str) -> bool {
        let folded = path.to_ascii_lowercase();
        let parts: Vec<_> = folded.split('/').collect();
        self.patterns
            .iter()
            .any(|pattern| matches_prefix(pattern, &parts))
    }

    pub fn check_candidate_paths(&self, paths: &[String]) -> Result<(), TamperError> {
        for path in paths {
            if path.len() > MAX_PATH {
                return Err(TamperError::InvalidPath);
            }
            let normalized = path.replace('\\', "/");
            if !valid_path(&normalized) {
                return Err(TamperError::InvalidPath);
            }
            if self.protects(&normalized) {
                return Err(TamperError::Protected(normalized));
            }
            if normalized != *path {
                return Err(TamperError::InvalidPath);
            }
        }
        Ok(())
    }

    pub fn capture_baseline(&self, root: &Path) -> Result<ProtectedBaseline, ImproveError> {
        let root = checked_directory(root, MissingDirectory::Reject)?;
        let mut dirs = BTreeSet::new();
        let mut files = BTreeMap::new();
        let mut pending = vec![root.clone()];
        let mut remaining = MAX_TREE_BYTES;
        let mut entries = MAX_ENTRIES;
        while let Some(dir) = pending.pop() {
            for entry in fs::read_dir(checked_directory(&dir, MissingDirectory::Reject)?)? {
                entries = entries
                    .checked_sub(1)
                    .ok_or_else(|| io::Error::other("too many entries"))?;
                let entry = entry?;
                let path = entry.path();
                let name = relative_name(&root, &path)?;
                let kind = entry.file_type()?;
                if kind.is_dir() {
                    if self.protects(&name) {
                        dirs.insert(name);
                    }
                    pending.push(path);
                } else if !kind.is_file() {
                    return Err(io::Error::other("non-regular workspace entry").into());
                } else if self.protects(&name) {
                    let file = open_regular(&path, MAX_FILE.min(remaining))?;
                    files.insert(name, hash_file(file, &mut remaining)?);
                }
            }
        }
        Ok(ProtectedBaseline {
            root,
            policy: self.clone(),
            dirs,
            files,
        })
    }

    pub fn verify_baseline(
        &self,
        root: &Path,
        baseline: &ProtectedBaseline,
    ) -> Result<(), TamperError> {
        if &baseline.policy != self {
            return Err(TamperError::Unverifiable);
        }
        let current = self
            .capture_baseline(root)
            .map_err(|_| TamperError::Unverifiable)?;
        if current.root != baseline.root {
            return Err(TamperError::Unverifiable);
        }
        if let Some(dir) = current.dirs.symmetric_difference(&baseline.dirs).next() {
            return Err(TamperError::Changed(dir.clone()));
        }
        for name in current.files.keys().chain(baseline.files.keys()) {
            if current.files.get(name) != baseline.files.get(name) {
                return Err(TamperError::Changed(name.clone()));
            }
        }
        Ok(())
    }
}

fn hash_file(mut file: File, remaining: &mut u64) -> io::Result<[u8; 32]> {
    let mut buffer = [0; 8192];
    let mut hash = Sha256::new();
    let mut budget = MAX_FILE.min(*remaining);
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            return Ok(hash.finalize().into());
        }
        budget = budget
            .checked_sub(count as u64)
            .ok_or_else(|| io::Error::other("baseline too large"))?;
        *remaining -= count as u64;
        hash.update(&buffer[..count]);
    }
}

fn relative_name(root: &Path, path: &Path) -> io::Result<String> {
    let relative = path.strip_prefix(root).map_err(io::Error::other)?;
    let name = relative
        .to_str()
        .ok_or_else(|| io::Error::other("non-UTF8 path"))?;
    #[cfg(windows)]
    let name = &name.replace('\\', "/");
    if !valid_path(name) {
        return Err(io::Error::other("invalid workspace path"));
    }
    Ok(name.to_owned())
}

pub(crate) fn open_regular(path: &Path, limit: u64) -> io::Result<File> {
    let before = path.symlink_metadata()?;
    if before.file_type().is_symlink() || !before.is_file() || before.len() > limit {
        return Err(io::Error::other("expected bounded regular file"));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0020_0000);
    }
    let file = opts.open(path)?;
    let actual = file.metadata()?;
    let after = path.symlink_metadata()?;
    if actual.file_type().is_symlink()
        || !actual.is_file()
        || after.file_type().is_symlink()
        || !after.is_file()
        || actual.len() > limit
        || before.len() != actual.len()
        || actual.len() != after.len()
    {
        return Err(io::Error::other("file changed while opening"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if actual.nlink() != 1
            || [&before, &after]
                .iter()
                .any(|m| (m.dev(), m.ino()) != (actual.dev(), actual.ino()))
        {
            return Err(io::Error::other("file identity mismatch"));
        }
    }
    Ok(file)
}
