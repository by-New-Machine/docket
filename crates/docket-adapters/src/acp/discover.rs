use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use chrono::{DateTime, SecondsFormat, Utc};
use docket_spec::SafeFilename;
use serde_json::Value;

use docket_pipeline::AdapterError;
use docket_pipeline::RolloutLimits;
use docket_pipeline::hash::{safe_id_part, sha256_hex_string};

use super::stream::peek_acp_stream;

const MAX_NATIVE_ID_BYTES: usize = 256;

#[derive(Debug, Clone)]
pub(super) struct AcpCandidate {
    pub(super) native_id: String,
    pub(super) path: PathBuf,
    pub(super) title: String,
    pub(super) cwd: Option<PathBuf>,
    pub(super) invalid_cwd: bool,
    pub(super) updated_at: String,
}

/// Validates a session `native_id`, rejecting path traversal, slashes, NUL, and control chars.
#[must_use]
pub(crate) fn is_valid_native_id(id: &str) -> bool {
    let trimmed = id.trim();
    !trimmed.is_empty()
        && trimmed == id
        && id.len() <= MAX_NATIVE_ID_BYTES
        && id != "."
        && id != ".."
        && !id.contains("..")
        && !id.contains(['/', '\\', '\0'])
        && !id.chars().any(char::is_control)
        && SafeFilename::parse(id).is_ok()
}

fn is_valid_windows_drive_path(raw: &str) -> bool {
    if let Some(after) = raw.strip_prefix(r"\\?\") {
        if after.contains('/') {
            return false;
        }
        let bytes = after.as_bytes();
        return bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
            && !after.split('\\').any(|seg| seg == "." || seg == "..")
            && !docket_spec::has_ntfs_ads(raw);
    }
    let bytes = raw.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
        && !docket_spec::has_ntfs_ads(raw)
}

/// Validates a session `cwd`, preserving local Unix and Windows paths while failing closed on
/// control characters, parent-dir traversal (`..`), NTFS ADS, relative paths, and UNC/device paths.
pub(crate) fn validate_cwd(raw: Option<&str>) -> Result<Option<PathBuf>, AdapterError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if trimmed.chars().any(char::is_control)
        || trimmed.contains("::$")
        || (cfg!(windows) && docket_spec::has_ntfs_ads(trimmed))
        || trimmed.split(['/', '\\']).any(|seg| seg == "..")
    {
        return Err(AdapterError::MalformedRecord(
            "invalid session cwd".to_owned(),
        ));
    }
    let path = PathBuf::from(trimmed);
    if docket_spec::has_parent_dir_segment(&path) {
        return Err(AdapterError::MalformedRecord(
            "invalid session cwd".to_owned(),
        ));
    }
    let allowed =
        docket_spec::is_allowed_local_disk_path(&path) || is_valid_windows_drive_path(trimmed);
    if !allowed {
        return Err(AdapterError::MalformedRecord(
            "invalid session cwd".to_owned(),
        ));
    }
    Ok(Some(path))
}

/// Validates every present non-null `cwd` candidate (fail-closed) and returns the first valid path.
pub(crate) fn validate_cwd_values<const N: usize>(
    candidates: [Option<&Value>; N],
) -> Result<Option<PathBuf>, AdapterError> {
    let mut chosen = None;
    for candidate in candidates {
        let Some(val) = candidate.filter(|v| !v.is_null()) else {
            continue;
        };
        let Some(raw) = val.as_str() else {
            return Err(AdapterError::MalformedRecord(
                "invalid session cwd".to_owned(),
            ));
        };
        if let Some(valid) = validate_cwd(Some(raw))?
            && chosen.is_none()
        {
            chosen = Some(valid);
        }
    }
    Ok(chosen)
}

/// Formats an opened regular file's modification time as whole-second UTC RFC 3339.
#[must_use]
pub(crate) fn file_mtime_iso(file: &File) -> String {
    file.metadata()
        .ok()
        .and_then(|meta| meta.modified().ok())
        .map_or_default(|modified| {
            DateTime::<Utc>::from(modified).to_rfc3339_opts(SecondsFormat::Secs, true)
        })
}

/// Parses an RFC 3339 string or Unix epoch integer (seconds or milliseconds) into UTC RFC 3339.
#[must_use]
pub(crate) fn parse_timestamp_value(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return None;
            }
            DateTime::parse_from_rfc3339(trimmed)
                .ok()
                .map(|_| trimmed.to_owned())
        }
        Value::Number(num) => {
            let ts = num.as_i64()?;
            if ts <= 0 {
                return None;
            }
            let dt = if ts > 1_000_000_000_000 {
                DateTime::<Utc>::from_timestamp_millis(ts)
            } else {
                DateTime::<Utc>::from_timestamp(ts, 0)
            }?;
            Some(dt.to_rfc3339_opts(SecondsFormat::Secs, true))
        }
        _ => None,
    }
}

/// Verifies a root directory without following symlinks (including trailing slashes).
/// Returns `Ok(None)` when the root does not exist, `Ok(Some(normalized))` when it is a
/// regular directory, or `Err(SourceIo)` when it is a symlink or non-directory.
pub(crate) fn check_source_root(root: &Path, label: &str) -> Result<Option<PathBuf>, AdapterError> {
    let normalized = root.components().as_path();
    let meta = match fs::symlink_metadata(normalized) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(AdapterError::SourceIo(format!(
                "stat {label} root failed: {err}"
            )));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(AdapterError::SourceIo(format!(
            "refusing symlink {label} root directory"
        )));
    }
    if !meta.is_dir() {
        return Err(AdapterError::SourceIo(format!(
            "{label} root is not a directory"
        )));
    }
    Ok(Some(normalized.to_path_buf()))
}

struct RawCandidate {
    path: PathBuf,
    rel_key: String,
    fallback_id: String,
}

fn read_dir_sorted(dir: &Path, label: &str) -> Result<Vec<PathBuf>, AdapterError> {
    let entries = fs::read_dir(dir)
        .map_err(|err| AdapterError::SourceIo(format!("read {label} dir failed: {err}")))?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry
            .map_err(|err| AdapterError::SourceIo(format!("read {label} entry failed: {err}")))?;
        paths.push(entry.path());
    }
    paths.sort();
    Ok(paths)
}

fn fallback_from_name(raw: Option<&str>) -> Option<String> {
    let name = raw?.trim();
    if name.is_empty() {
        return None;
    }
    if is_valid_native_id(name) {
        Some(name.to_owned())
    } else {
        let safe = safe_id_part(name);
        is_valid_native_id(&safe).then_some(safe)
    }
}

fn check_updates_candidate(root: &Path, dir: &Path, out: &mut Vec<RawCandidate>) -> bool {
    let updates = dir.join("updates.jsonl");
    let Ok(meta) = fs::symlink_metadata(&updates) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return true;
    }
    let Some(fallback_id) = fallback_from_name(dir.file_name().and_then(|n| n.to_str())) else {
        return true;
    };
    let rel_key = updates
        .strip_prefix(root)
        .unwrap_or(&updates)
        .to_string_lossy()
        .into_owned();
    out.push(RawCandidate {
        path: updates,
        rel_key,
        fallback_id,
    });
    true
}

fn collect_candidates(root: &Path) -> Result<Vec<RawCandidate>, AdapterError> {
    let mut out = Vec::new();
    for entry0 in read_dir_sorted(root, "ACP")? {
        let Ok(meta0) = fs::symlink_metadata(&entry0) else {
            continue;
        };
        if meta0.file_type().is_symlink() {
            continue;
        }
        if meta0.is_file() {
            if entry0
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("jsonl"))
                && let Some(fallback_id) =
                    fallback_from_name(entry0.file_stem().and_then(|n| n.to_str()))
            {
                let rel_key = entry0
                    .strip_prefix(root)
                    .unwrap_or(&entry0)
                    .to_string_lossy()
                    .into_owned();
                out.push(RawCandidate {
                    path: entry0,
                    rel_key,
                    fallback_id,
                });
            }
            continue;
        }
        if !meta0.is_dir() {
            continue;
        }
        // Depth 1: `<session-id>/updates.jsonl`
        if check_updates_candidate(root, &entry0, &mut out) {
            continue;
        }
        // Depth 2: `<subdir>/<session-id>/updates.jsonl`
        let Ok(entries1) = read_dir_sorted(&entry0, "ACP") else {
            continue;
        };
        for entry1 in entries1 {
            let Ok(meta1) = fs::symlink_metadata(&entry1) else {
                continue;
            };
            if meta1.file_type().is_symlink() || !meta1.is_dir() {
                continue;
            }
            let _ = check_updates_candidate(root, &entry1, &mut out);
        }
    }
    Ok(out)
}

/// Scans `root` for ACP sessions with deterministic collision handling.
pub(super) fn scan_acp_sessions(
    root: &Path,
    limits: RolloutLimits,
) -> Result<Vec<AcpCandidate>, AdapterError> {
    let Some(checked_root) = check_source_root(root, "ACP")? else {
        return Ok(Vec::new());
    };
    let raw = collect_candidates(&checked_root)?;
    let mut grouped: BTreeMap<String, Vec<(RawCandidate, super::stream::AcpPeek)>> =
        BTreeMap::new();
    for cand in raw {
        let Ok(peek) = peek_acp_stream(&cand.path, limits) else {
            continue;
        };
        let base_id = match peek.session_id.as_deref() {
            Some(id) if is_valid_native_id(id) => id.to_owned(),
            _ => cand.fallback_id.clone(),
        };
        grouped.entry(base_id).or_default().push((cand, peek));
    }

    let mut sessions = Vec::new();
    for (base_id, mut items) in grouped {
        items.sort_by(|a, b| a.0.rel_key.cmp(&b.0.rel_key));
        let collide = items.len() > 1;
        for (cand, peek) in items {
            let native_id = if collide {
                let hash = sha256_hex_string(cand.rel_key.as_bytes());
                let suffix = &hash[..8];
                let prefix = safe_id_part(&base_id);
                format!("{prefix}_{suffix}")
            } else {
                base_id.clone()
            };
            let title = peek.title.unwrap_or_else(|| native_id.clone());
            sessions.push(AcpCandidate {
                native_id,
                path: cand.path,
                title,
                cwd: peek.cwd,
                invalid_cwd: peek.invalid_cwd,
                updated_at: peek.updated_at,
            });
        }
    }
    sessions.sort_by(|a, b| {
        b.updated_at
            .cmp(&a.updated_at)
            .then_with(|| a.native_id.cmp(&b.native_id))
    });
    Ok(sessions)
}

/// Checks whether a candidate file exists under `root` for `native_id` (flat, depth-1, or depth-2)
/// even if it is a symlink or FIFO, so `load_session` can surface `SourceIo` rather than hiding it.
pub(super) fn find_direct_nonregular_target(root: &Path, native_id: &str) -> Option<PathBuf> {
    let flat = root.join(format!("{native_id}.jsonl"));
    if let Ok(meta) = fs::symlink_metadata(&flat)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Some(flat);
    }
    if let Some(found) = check_dir_nonregular_target(&root.join(native_id)) {
        return Some(found);
    }
    let Ok(entries0) = read_dir_sorted(root, "ACP") else {
        return None;
    };
    for entry0 in entries0 {
        let Ok(meta0) = fs::symlink_metadata(&entry0) else {
            continue;
        };
        if meta0.file_type().is_symlink() || !meta0.is_dir() {
            continue;
        }
        if fs::symlink_metadata(entry0.join("updates.jsonl")).is_ok() {
            continue;
        }
        if let Some(found) = check_dir_nonregular_target(&entry0.join(native_id)) {
            return Some(found);
        }
    }
    None
}

fn check_dir_nonregular_target(dir: &Path) -> Option<PathBuf> {
    let dir_meta = fs::symlink_metadata(dir).ok()?;
    if dir_meta.file_type().is_symlink() {
        return Some(dir.to_path_buf());
    }
    if !dir_meta.is_dir() {
        return None;
    }
    let updates = dir.join("updates.jsonl");
    let meta = fs::symlink_metadata(&updates).ok()?;
    (meta.file_type().is_symlink() || !meta.is_file()).then_some(updates)
}
