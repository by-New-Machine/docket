use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::types::ValueRef;
use serde_json::Value;
use url::Url;

use crate::sqlite_snapshot::{TableColumns, with_readonly_sqlite_snapshot};
use crate::{AdapterError, has_unsafe_repo_path};

#[derive(Debug, Clone, Default)]
pub(super) struct ConversationSummary {
    pub(super) conversation_id: String,
    pub(super) title: String,
    pub(super) last_modified_time: String,
    pub(super) cwd: Option<PathBuf>,
    pub(super) status: Option<String>,
    pub(super) parent_conversation_id: Option<String>,
    pub(super) killed: bool,
}

/// Verifies `path` is either absent (`Ok(false)`) or a regular non-symlink file (`Ok(true)`).
pub(super) fn ensure_regular_db_path(path: &Path) -> Result<bool, AdapterError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(AdapterError::SourceIo(
                    "refusing symlink or non-regular Antigravity database".to_owned(),
                ));
            }
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(AdapterError::SourceIo(format!(
            "stat Antigravity database failed: {e}"
        ))),
    }
}

fn epoch_auto_to_iso(ts: i64) -> String {
    if ts <= 0 {
        return String::new();
    }
    let dt = if ts > 1_000_000_000_000_000_000 {
        DateTime::<Utc>::from_timestamp_nanos(ts)
    } else if ts > 1_000_000_000_000_000 {
        DateTime::<Utc>::from_timestamp_micros(ts).unwrap_or_default()
    } else if ts > 1_000_000_000_000 {
        DateTime::<Utc>::from_timestamp_millis(ts).unwrap_or_default()
    } else {
        DateTime::<Utc>::from_timestamp(ts, 0).unwrap_or_default()
    };
    if dt.timestamp() == 0 {
        return String::new();
    }
    dt.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn timestamp_from_cell(val: ValueRef<'_>) -> String {
    match val {
        ValueRef::Text(bytes) => std::str::from_utf8(bytes)
            .map(str::trim)
            .unwrap_or_default()
            .to_owned(),
        ValueRef::Integer(n) => epoch_auto_to_iso(n),
        ValueRef::Real(f) => {
            if f.is_finite() && f > 0.0 {
                format!("{:.0}", f.trunc())
                    .parse::<i64>()
                    .ok()
                    .map(epoch_auto_to_iso)
                    .unwrap_or_default()
            } else {
                String::new()
            }
        }
        ValueRef::Null | ValueRef::Blob(_) => String::new(),
    }
}

fn bool_from_cell(val: ValueRef<'_>) -> bool {
    match val {
        ValueRef::Integer(n) => n != 0,
        ValueRef::Text(bytes) => std::str::from_utf8(bytes).is_ok_and(|s| {
            let trimmed = s.trim();
            trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
        }),
        _ => false,
    }
}

pub(super) fn parse_safe_file_uri(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\\') || trimmed.chars().any(char::is_control) {
        return None;
    }
    let after_scheme = trimmed.strip_prefix("file://")?;
    let raw_path = after_scheme
        .split_once('/')
        .map_or("", |(_, rest)| rest)
        .split(['?', '#'])
        .next()
        .unwrap_or("");
    let raw_lower = raw_path.to_ascii_lowercase();
    if raw_path.contains("//")
        || raw_path.split('/').any(|seg| matches!(seg, "." | ".."))
        || raw_lower.contains("%2e")
        || raw_lower.contains("%2f")
        || raw_lower.contains("%5c")
        || raw_lower.contains("%25")
        || raw_lower.contains("%00")
    {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    if parsed.scheme() != "file" {
        return None;
    }
    if !matches!(parsed.host_str(), None | Some("" | "localhost")) {
        return None;
    }
    let path = parsed.to_file_path().ok()?;
    if !docket_spec::is_allowed_local_disk_path(&path) {
        return None;
    }
    let text = path.to_str()?;
    let normalized = if cfg!(windows) {
        text.replace('\\', "/")
    } else {
        text.to_owned()
    };
    if has_unsafe_repo_path(&normalized) {
        return None;
    }
    Some(path)
}

pub(super) fn extract_first_safe_cwd(raw_uris: &str) -> Option<PathBuf> {
    let trimmed = raw_uris.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('[')
        && let Ok(Value::Array(items)) = serde_json::from_str::<Value>(trimmed)
    {
        for item in items {
            let candidate = item
                .as_str()
                .or_else(|| item.get("uri").and_then(Value::as_str));
            if let Some(uri) = candidate
                && let Some(path) = parse_safe_file_uri(uri)
            {
                return Some(path);
            }
        }
        return None;
    }
    for part in trimmed.split(['\n', ',']) {
        if let Some(path) = parse_safe_file_uri(part) {
            return Some(path);
        }
    }
    None
}

pub(super) fn load_summaries(
    root: &Path,
    backup_max_bytes: u64,
) -> Result<BTreeMap<String, ConversationSummary>, AdapterError> {
    let db_path = root.join("conversation_summaries.db");
    if !ensure_regular_db_path(&db_path)? {
        return Ok(BTreeMap::new());
    }
    with_readonly_sqlite_snapshot(&db_path, backup_max_bytes, |conn| {
        let columns = TableColumns::inspect(conn, "conversation_summaries")?;
        if columns.is_empty() || !columns.has("conversation_id") {
            return Ok(BTreeMap::new());
        }
        let fields = columns.projection(&[
            "title",
            "step_count",
            "last_modified_time",
            "workspace_uris",
            "status",
            "parent_conversation_id",
            "nesting_depth",
            "killed",
        ]);
        let mut stmt = conn.prepare(&format!(
            "SELECT conversation_id, {fields} FROM conversation_summaries"
        ))?;
        let rows = stmt
            .query_map([], |r| {
                let conversation_id: String = r.get(0)?;
                let title = r.get::<_, Option<String>>(1)?.unwrap_or_default();
                let last_modified_time = timestamp_from_cell(r.get_ref(3)?);
                let workspace_uris = r.get::<_, Option<String>>(4)?.unwrap_or_default();
                let status = r
                    .get::<_, Option<String>>(5)?
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty());
                let parent_conversation_id = r
                    .get::<_, Option<String>>(6)?
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty());
                let killed = bool_from_cell(r.get_ref(8)?);
                Ok(ConversationSummary {
                    conversation_id,
                    title,
                    last_modified_time,
                    cwd: extract_first_safe_cwd(&workspace_uris),
                    status,
                    parent_conversation_id,
                    killed,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut map = BTreeMap::new();
        for row in rows {
            if !row.conversation_id.trim().is_empty() {
                map.insert(row.conversation_id.clone(), row);
            }
        }
        Ok(map)
    })
}
