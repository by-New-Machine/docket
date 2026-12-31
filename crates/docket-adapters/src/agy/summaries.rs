use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::Row;
use rusqlite::types::ValueRef;
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use url::Url;

use crate::hash::truncate_chars;
use crate::jsonl_stream::valid_native_id;
use crate::sqlite_snapshot::{TableColumns, with_readonly_sqlite_snapshot};
use crate::{AdapterError, has_unsafe_repo_path};

const MAX_ID_BYTES: usize = 1024;
const MAX_TITLE_BYTES: usize = 4096;
const MAX_TIMESTAMP_BYTES: usize = 128;
const MAX_WORKSPACE_URIS_BYTES: usize = 64 * 1024;
const MAX_STATUS_BYTES: usize = 128;
const MAX_KILLED_TEXT_BYTES: usize = 16;
const MAX_WORKSPACE_URI_ITEMS: usize = 256;
const MAX_SUMMARY_ROWS: usize = 100_000;
const MAX_SUMMARIES_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
const SUMMARY_ROW_OVERHEAD_BYTES: u64 = 256;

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

fn opt_text_from_cell(val: ValueRef<'_>) -> Option<String> {
    match val {
        ValueRef::Text(bytes) => std::str::from_utf8(bytes).ok().map(str::to_owned),
        _ => None,
    }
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
    if !docket_spec::is_allowed_local_disk_path(&path) || docket_spec::has_parent_dir_segment(&path)
    {
        return None;
    }
    let text = path.to_str()?;
    if text.chars().any(char::is_control) {
        return None;
    }
    if cfg!(windows) && docket_spec::has_ntfs_ads(text) {
        return None;
    }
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

struct UriItemSeed;

impl<'de> DeserializeSeed<'de> for UriItemSeed {
    type Value = Option<PathBuf>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for UriItemSeed {
    type Value = Option<PathBuf>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a file URI string or object with uri field")
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(parse_safe_file_uri(v))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut found = None;
        while let Some(key) = map.next_key::<String>()? {
            if found.is_none() && key == "uri" {
                found = map.next_value_seed(UriFieldSeed)?;
            } else {
                let _ = map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(found)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(None)
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
}

struct UriFieldSeed;

impl<'de> DeserializeSeed<'de> for UriFieldSeed {
    type Value = Option<PathBuf>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for UriFieldSeed {
    type Value = Option<PathBuf>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("optional URI string")
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(parse_safe_file_uri(v))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(None)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(None)
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
}

struct FirstSafeUriArraySeed;

impl<'de> DeserializeSeed<'de> for FirstSafeUriArraySeed {
    type Value = Option<PathBuf>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for FirstSafeUriArraySeed {
    type Value = Option<PathBuf>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON array of workspace URIs")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut found = None;
        let mut inspected = 0usize;
        while inspected < MAX_WORKSPACE_URI_ITEMS {
            let next = if found.is_none() {
                seq.next_element_seed(UriItemSeed)?
            } else {
                seq.next_element::<IgnoredAny>()?.map(|_| None)
            };
            let Some(item) = next else {
                break;
            };
            inspected += 1;
            if found.is_none() && item.is_some() {
                found = item;
            }
        }
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(found)
    }
}

pub(super) fn extract_first_safe_cwd(raw_uris: &str) -> Option<PathBuf> {
    let trimmed = raw_uris.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_WORKSPACE_URIS_BYTES {
        return None;
    }
    if trimmed.starts_with('[') {
        let mut de = serde_json::Deserializer::from_str(trimmed);
        if let Ok(found) = FirstSafeUriArraySeed.deserialize(&mut de)
            && de.end().is_ok()
        {
            return found;
        }
        return None;
    }
    for part in trimmed.split(['\n', ',']).take(MAX_WORKSPACE_URI_ITEMS) {
        if let Some(path) = parse_safe_file_uri(part) {
            return Some(path);
        }
    }
    None
}

fn bounded_text_col(columns: &TableColumns, name: &'static str, max_bytes: usize) -> String {
    if columns.has(name) {
        format!(
            "CASE WHEN typeof({name}) = 'text' AND octet_length({name}) <= {max_bytes} \
             THEN {name} ELSE NULL END"
        )
    } else {
        "NULL".to_owned()
    }
}

fn bounded_timestamp_col(columns: &TableColumns) -> String {
    if columns.has("last_modified_time") {
        format!(
            "CASE WHEN typeof(last_modified_time) IN ('integer', 'real') \
             OR (typeof(last_modified_time) = 'text' \
                 AND octet_length(last_modified_time) <= {MAX_TIMESTAMP_BYTES}) \
             THEN last_modified_time ELSE NULL END"
        )
    } else {
        "NULL".to_owned()
    }
}

fn bounded_killed_col(columns: &TableColumns) -> String {
    if columns.has("killed") {
        format!(
            "CASE WHEN typeof(killed) = 'integer' \
             OR (typeof(killed) = 'text' AND octet_length(killed) <= {MAX_KILLED_TEXT_BYTES}) \
             THEN killed ELSE NULL END"
        )
    } else {
        "NULL".to_owned()
    }
}

fn bounded_octet_expr(columns: &TableColumns, name: &'static str, max_bytes: usize) -> String {
    if columns.has(name) {
        format!(
            "CASE WHEN typeof({name}) = 'text' AND octet_length({name}) <= {max_bytes} \
             THEN octet_length({name}) ELSE 0 END"
        )
    } else {
        "0".to_owned()
    }
}

fn select_projection(columns: &TableColumns) -> String {
    let title = bounded_text_col(columns, "title", MAX_TITLE_BYTES);
    let last_modified = bounded_timestamp_col(columns);
    let workspace_uris = bounded_text_col(columns, "workspace_uris", MAX_WORKSPACE_URIS_BYTES);
    let status = bounded_text_col(columns, "status", MAX_STATUS_BYTES);
    let parent_id = bounded_text_col(columns, "parent_conversation_id", MAX_ID_BYTES);
    let killed = bounded_killed_col(columns);
    format!(
        "conversation_id, {title}, {last_modified}, {workspace_uris}, {status}, {parent_id}, {killed}"
    )
}

fn row_to_summary(row: &Row<'_>) -> Option<ConversationSummary> {
    let conversation_id = opt_text_from_cell(row.get_ref(0).ok()?)?;
    if !valid_native_id(&conversation_id) {
        return None;
    }
    let title = opt_text_from_cell(row.get_ref(1).ok()?)
        .map(|s| truncate_chars(s.trim(), 160))
        .unwrap_or_default();
    let last_modified_time = row
        .get_ref(2)
        .ok()
        .map(timestamp_from_cell)
        .unwrap_or_default();
    let cwd = row
        .get_ref(3)
        .ok()
        .and_then(opt_text_from_cell)
        .as_deref()
        .and_then(extract_first_safe_cwd);
    let status = row
        .get_ref(4)
        .ok()
        .and_then(opt_text_from_cell)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let parent_conversation_id = row
        .get_ref(5)
        .ok()
        .and_then(opt_text_from_cell)
        .map(|s| s.trim().to_owned())
        .filter(|s| valid_native_id(s) && s != &conversation_id);
    let killed = row.get_ref(6).is_ok_and(bool_from_cell);
    Some(ConversationSummary {
        conversation_id,
        title,
        last_modified_time,
        cwd,
        status,
        parent_conversation_id,
        killed,
    })
}

fn summary_memory_bytes(summary: &ConversationSummary) -> u64 {
    let heap = summary
        .conversation_id
        .len()
        .saturating_mul(2)
        .saturating_add(summary.title.len())
        .saturating_add(summary.last_modified_time.len())
        .saturating_add(summary.cwd.as_ref().map_or(0, |p| p.as_os_str().len()))
        .saturating_add(summary.status.as_deref().map_or(0, str::len))
        .saturating_add(
            summary
                .parent_conversation_id
                .as_deref()
                .map_or(0, str::len),
        );
    SUMMARY_ROW_OVERHEAD_BYTES.saturating_add(heap as u64)
}

fn check_summaries_budget(
    conn: &rusqlite::Connection,
    columns: &TableColumns,
) -> Result<(), AdapterError> {
    let title_len = bounded_octet_expr(columns, "title", MAX_TITLE_BYTES);
    let ts_len = bounded_octet_expr(columns, "last_modified_time", MAX_TIMESTAMP_BYTES);
    let status_len = bounded_octet_expr(columns, "status", MAX_STATUS_BYTES);
    let parent_len = bounded_octet_expr(columns, "parent_conversation_id", MAX_ID_BYTES);
    let sql = format!(
        "SELECT COUNT(*), COALESCE(SUM(\
            octet_length(conversation_id) + {title_len} + {ts_len} + {status_len} + {parent_len} \
            + {SUMMARY_ROW_OVERHEAD_BYTES}\
         ), 0) \
         FROM conversation_summaries \
         WHERE typeof(conversation_id) = 'text' \
           AND octet_length(conversation_id) BETWEEN 1 AND {MAX_ID_BYTES}"
    );
    let (row_count, est_bytes): (i64, i64) =
        conn.query_row(&sql, [], |r| Ok((r.get(0)?, r.get(1)?)))?;
    if usize::try_from(row_count).unwrap_or(usize::MAX) > MAX_SUMMARY_ROWS
        || u64::try_from(est_bytes).unwrap_or(u64::MAX) > MAX_SUMMARIES_TOTAL_BYTES
    {
        return Err(AdapterError::OversizedRecord(format!(
            "Antigravity conversation_summaries exceeds {MAX_SUMMARIES_TOTAL_BYTES} byte / {MAX_SUMMARY_ROWS} row limit"
        )));
    }
    Ok(())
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
        check_summaries_budget(conn, &columns)?;
        let projection = select_projection(&columns);
        let mut stmt = conn.prepare(&format!(
            "SELECT {projection} FROM conversation_summaries \
             WHERE typeof(conversation_id) = 'text' \
               AND octet_length(conversation_id) BETWEEN 1 AND {MAX_ID_BYTES} \
             LIMIT {MAX_SUMMARY_ROWS}"
        ))?;
        let mut rows = stmt.query([])?;
        let mut map = BTreeMap::new();
        let mut total_bytes = 0u64;
        while let Some(row) = rows.next()? {
            let Some(summary) = row_to_summary(row) else {
                continue;
            };
            total_bytes = total_bytes.saturating_add(summary_memory_bytes(&summary));
            if total_bytes > MAX_SUMMARIES_TOTAL_BYTES {
                return Err(AdapterError::OversizedRecord(format!(
                    "Antigravity conversation_summaries exceeds {MAX_SUMMARIES_TOTAL_BYTES} byte limit"
                )));
            }
            map.insert(summary.conversation_id.clone(), summary);
        }
        Ok(map)
    })
}

pub(super) fn load_summary_for_id(
    root: &Path,
    native_id: &str,
    backup_max_bytes: u64,
) -> Result<Option<ConversationSummary>, AdapterError> {
    let db_path = root.join("conversation_summaries.db");
    if !ensure_regular_db_path(&db_path)? {
        return Ok(None);
    }
    with_readonly_sqlite_snapshot(&db_path, backup_max_bytes, |conn| {
        let columns = TableColumns::inspect(conn, "conversation_summaries")?;
        if columns.is_empty() || !columns.has("conversation_id") {
            return Ok(None);
        }
        let projection = select_projection(&columns);
        let mut stmt = conn.prepare(&format!(
            "SELECT {projection} FROM conversation_summaries \
             WHERE conversation_id = ?1 \
               AND typeof(conversation_id) = 'text' \
               AND octet_length(conversation_id) BETWEEN 1 AND {MAX_ID_BYTES} \
             LIMIT 1"
        ))?;
        let mut rows = stmt.query([native_id])?;
        if let Some(row) = rows.next()? {
            return Ok(row_to_summary(row));
        }
        Ok(None)
    })
}
