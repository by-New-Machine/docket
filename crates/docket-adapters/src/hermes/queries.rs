use std::path::{Path, PathBuf};

use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension, Row, params};

use super::{HermesMessageRow, HermesSessionRow, LoadedHermes, SOURCE, non_empty};
use docket_pipeline::AdapterError;
use docket_pipeline::DiscoveredSession;
use docket_pipeline::hash::truncate_chars;
use docket_pipeline::sqlite_snapshot::TableColumns;

const SESSION_FRAMING_OVERHEAD_BYTES: u64 = 512;
const MESSAGE_ROW_FRAMING_OVERHEAD_BYTES: u64 = 512;

const SESSION_OCTET_COLUMNS: &[&str] = &[
    "id",
    "source",
    "title",
    "display_name",
    "cwd",
    "git_repo_root",
    "model",
    "parent_session_id",
    "started_at",
    "ended_at",
    "end_reason",
    "last_activity_at",
];

const MESSAGE_OCTET_COLUMNS: &[&str] = &[
    "session_id",
    "role",
    "content",
    "tool_call_id",
    "tool_calls",
    "tool_name",
    "timestamp",
    "finish_reason",
    "reasoning",
    "reasoning_content",
];

fn opt_str_len(value: Option<&str>) -> usize {
    value.map_or(0, str::len)
}

fn octet_length_sum_expr(columns: &TableColumns, names: &[&'static str]) -> String {
    let mut parts = Vec::new();
    for name in names {
        if columns.has(name) {
            parts.push(format!("COALESCE(octet_length({name}), 0)"));
        }
    }
    if parts.is_empty() {
        "0".to_owned()
    } else {
        parts.join(" + ")
    }
}

fn session_row_bytes(session: &HermesSessionRow) -> u64 {
    let bytes = session
        .id
        .len()
        .saturating_add(opt_str_len(session.source.as_deref()))
        .saturating_add(opt_str_len(session.title.as_deref()))
        .saturating_add(opt_str_len(session.display_name.as_deref()))
        .saturating_add(opt_str_len(session.cwd.as_deref()))
        .saturating_add(opt_str_len(session.git_repo_root.as_deref()))
        .saturating_add(opt_str_len(session.model.as_deref()))
        .saturating_add(opt_str_len(session.parent_session_id.as_deref()))
        .saturating_add(session.started_at.len())
        .saturating_add(session.ended_at.len())
        .saturating_add(opt_str_len(session.end_reason.as_deref()))
        .saturating_add(session.last_activity_at.len());
    u64::try_from(bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(SESSION_FRAMING_OVERHEAD_BYTES)
}

fn message_row_bytes(msg: &HermesMessageRow) -> u64 {
    let bytes = msg
        .session_id
        .len()
        .saturating_add(msg.role.len())
        .saturating_add(msg.content.len())
        .saturating_add(opt_str_len(msg.tool_call_id.as_deref()))
        .saturating_add(opt_str_len(msg.tool_calls.as_deref()))
        .saturating_add(opt_str_len(msg.tool_name.as_deref()))
        .saturating_add(msg.timestamp.len())
        .saturating_add(opt_str_len(msg.finish_reason.as_deref()))
        .saturating_add(opt_str_len(msg.reasoning.as_deref()))
        .saturating_add(opt_str_len(msg.reasoning_content.as_deref()));
    u64::try_from(bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(MESSAGE_ROW_FRAMING_OVERHEAD_BYTES)
}

fn epoch_f64_to_iso(raw: f64) -> String {
    if !raw.is_finite() || raw <= 0.0 {
        return String::new();
    }
    let secs = if raw > 1e12 { raw / 1000.0 } else { raw };
    let whole = format!("{:.0}", secs.floor());
    let Ok(timestamp) = whole.parse::<i64>() else {
        return String::new();
    };
    DateTime::<Utc>::from_timestamp(timestamp, 0).map_or_else(String::new, |dt| {
        dt.to_rfc3339_opts(SecondsFormat::Secs, true)
    })
}

fn epoch_i64_to_iso(raw: i64) -> String {
    if raw <= 0 {
        return String::new();
    }
    let dt = if raw > 1_000_000_000_000 {
        DateTime::<Utc>::from_timestamp_millis(raw)
    } else {
        DateTime::<Utc>::from_timestamp(raw, 0)
    };
    dt.map_or_else(String::new, |d| {
        d.to_rfc3339_opts(SecondsFormat::Secs, true)
    })
}

fn read_timestamp(row: &Row<'_>, idx: usize) -> rusqlite::Result<String> {
    match row.get_ref(idx)? {
        ValueRef::Null | ValueRef::Blob(_) => Ok(String::new()),
        ValueRef::Real(secs) => Ok(epoch_f64_to_iso(secs)),
        ValueRef::Integer(secs) => Ok(epoch_i64_to_iso(secs)),
        ValueRef::Text(bytes) => {
            let Ok(text) = std::str::from_utf8(bytes) else {
                return Ok(String::new());
            };
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Ok(String::new());
            }
            if let Ok(parsed) = trimmed.parse::<f64>() {
                return Ok(epoch_f64_to_iso(parsed));
            }
            Ok(trimmed.to_owned())
        }
    }
}

fn read_optional_u64(row: &Row<'_>, idx: usize) -> rusqlite::Result<Option<u64>> {
    Ok(row
        .get::<_, Option<i64>>(idx)?
        .and_then(|v| u64::try_from(v).ok()))
}

fn session_columns(conn: &Connection) -> Result<TableColumns, AdapterError> {
    let columns = TableColumns::inspect(conn, "sessions")?;
    if !columns.has("id") {
        return Err(AdapterError::SourceIo("missing Hermes sessions.id".into()));
    }
    Ok(columns)
}

fn message_columns(conn: &Connection) -> Result<TableColumns, AdapterError> {
    let columns = TableColumns::inspect(conn, "messages")?;
    for required in ["id", "session_id", "role"] {
        if !columns.has(required) {
            return Err(AdapterError::SourceIo(format!(
                "missing Hermes messages.{required}"
            )));
        }
    }
    Ok(columns)
}

fn read_session_row(row: &Row<'_>) -> rusqlite::Result<HermesSessionRow> {
    Ok(HermesSessionRow {
        id: row.get(0)?,
        source: row.get(1)?,
        title: row.get(2)?,
        display_name: row.get(3)?,
        cwd: row.get(4)?,
        git_repo_root: row.get(5)?,
        model: row.get(6)?,
        parent_session_id: row.get(7)?,
        started_at: read_timestamp(row, 8)?,
        ended_at: read_timestamp(row, 9)?,
        end_reason: row.get(10)?,
        last_activity_at: read_timestamp(row, 11)?,
        input_tokens: read_optional_u64(row, 12)?,
        output_tokens: read_optional_u64(row, 13)?,
        cache_read_tokens: read_optional_u64(row, 14)?,
        cache_write_tokens: read_optional_u64(row, 15)?,
        reasoning_tokens: read_optional_u64(row, 16)?,
    })
}

fn session_projection(columns: &TableColumns) -> String {
    columns.projection(&[
        "source",
        "title",
        "display_name",
        "cwd",
        "git_repo_root",
        "model",
        "parent_session_id",
        "started_at",
        "ended_at",
        "end_reason",
        "last_activity_at",
        "input_tokens",
        "output_tokens",
        "cache_read_tokens",
        "cache_write_tokens",
        "reasoning_tokens",
    ])
}

fn first_user_snippet(
    conn: &Connection,
    msg_cols: &TableColumns,
    session_id: &str,
) -> Option<String> {
    if !msg_cols.has("content") {
        return None;
    }
    let active_filter = if msg_cols.has("active") {
        "AND COALESCE(active, 1) != 0"
    } else {
        ""
    };
    let sql = format!(
        "SELECT substr(content, 1, 640) FROM messages \
         WHERE session_id = ?1 AND role = 'user' AND content IS NOT NULL \
         AND trim(substr(content, 1, 640)) != '' \
         {active_filter} ORDER BY id ASC LIMIT 1"
    );
    conn.query_row(&sql, [session_id], |r| r.get::<_, String>(0))
        .optional()
        .ok()
        .flatten()
        .map(|s| truncate_chars(s.trim(), 160))
}

fn last_message_timestamp(
    conn: &Connection,
    msg_cols: &TableColumns,
    session_id: &str,
) -> Option<String> {
    if !msg_cols.has("timestamp") {
        return None;
    }
    let active_filter = if msg_cols.has("active") {
        "AND COALESCE(active, 1) != 0"
    } else {
        ""
    };
    let sql = format!(
        "SELECT timestamp FROM messages \
         WHERE session_id = ?1 AND timestamp IS NOT NULL \
         AND COALESCE(octet_length(timestamp), 0) <= 128 \
         {active_filter} ORDER BY id DESC LIMIT 1"
    );
    conn.query_row(&sql, [session_id], |r| read_timestamp(r, 0))
        .optional()
        .ok()
        .flatten()
        .filter(|s| !s.is_empty())
}

pub(super) fn resolve_cwd(session: &HermesSessionRow) -> Option<PathBuf> {
    non_empty(session.cwd.as_deref())
        .or_else(|| non_empty(session.git_repo_root.as_deref()))
        .map(PathBuf::from)
}

pub(super) fn resolve_repo_id(session: &HermesSessionRow) -> Option<String> {
    let from_path = |raw: Option<&str>| {
        non_empty(raw)
            .map(Path::new)
            .and_then(docket_pipeline::infer_repo_id_from_cwd)
            .filter(|id| !docket_pipeline::has_unsafe_repo_path(id))
    };
    from_path(session.cwd.as_deref()).or_else(|| from_path(session.git_repo_root.as_deref()))
}

pub(super) fn resolve_title(session: &HermesSessionRow, first_user: Option<&str>) -> String {
    let candidate = non_empty(session.title.as_deref())
        .or_else(|| non_empty(session.display_name.as_deref()))
        .or_else(|| non_empty(first_user))
        .unwrap_or(&session.id);
    truncate_chars(candidate.trim(), 200)
}

pub(super) fn discover_sessions(
    conn: &Connection,
    max_export_bytes: u64,
) -> Result<Vec<DiscoveredSession>, AdapterError> {
    let sess_cols = session_columns(conn)?;
    let msg_cols = TableColumns::inspect(conn, "messages")?;
    let has_messages = !msg_cols.is_empty() && msg_cols.has("session_id") && msg_cols.has("role");
    let fields = session_projection(&sess_cols);
    let session_octets_expr = octet_length_sum_expr(&sess_cols, SESSION_OCTET_COLUMNS);
    let max_i64 = i64::try_from(max_export_bytes).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare(&format!(
        "SELECT id, {fields} FROM sessions \
         WHERE ({session_octets_expr}) <= ?1 ORDER BY id ASC"
    ))?;
    let rows = stmt
        .query_map([max_i64], read_session_row)?
        .collect::<Result<Vec<_>, _>>()?;

    let mut discovered = Vec::with_capacity(rows.len());
    for row in rows {
        let needs_title = non_empty(row.title.as_deref()).is_none()
            && non_empty(row.display_name.as_deref()).is_none();
        let snippet = if needs_title && has_messages {
            first_user_snippet(conn, &msg_cols, &row.id)
        } else {
            None
        };
        let mut updated_at = non_empty(Some(&row.last_activity_at))
            .or_else(|| non_empty(Some(&row.ended_at)))
            .unwrap_or_default()
            .to_owned();
        if updated_at.is_empty() && has_messages {
            updated_at = last_message_timestamp(conn, &msg_cols, &row.id).unwrap_or_default();
        }
        if updated_at.is_empty() {
            updated_at.clone_from(&row.started_at);
        }
        discovered.push(DiscoveredSession {
            source: SOURCE.to_owned(),
            title: resolve_title(&row, snippet.as_deref()),
            cwd: resolve_cwd(&row),
            repo_id: resolve_repo_id(&row),
            native_id: row.id,
            updated_at,
        });
    }
    discovered.sort_by(|a, b| {
        b.updated_at
            .cmp(&a.updated_at)
            .then_with(|| a.native_id.cmp(&b.native_id))
    });
    Ok(discovered)
}

fn load_bounded_session_row(
    conn: &Connection,
    sess_cols: &TableColumns,
    session_id: &str,
    max_export_bytes: u64,
) -> Result<(HermesSessionRow, u64), AdapterError> {
    let session_octets_expr = octet_length_sum_expr(sess_cols, SESSION_OCTET_COLUMNS);
    let session_octets: i64 = conn
        .query_row(
            &format!("SELECT ({session_octets_expr}) FROM sessions WHERE id = ?1"),
            [session_id],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| AdapterError::NotFound(format!("Hermes session not found: {session_id}")))?;
    if session_octets < 0
        || u64::try_from(session_octets)
            .unwrap_or(u64::MAX)
            .saturating_add(SESSION_FRAMING_OVERHEAD_BYTES)
            > max_export_bytes
    {
        return Err(AdapterError::OversizedRecord(format!(
            "Hermes session metadata exceeds {max_export_bytes} byte limit"
        )));
    }

    let fields = session_projection(sess_cols);
    let session = conn
        .query_row(
            &format!("SELECT id, {fields} FROM sessions WHERE id = ?1"),
            [session_id],
            read_session_row,
        )
        .optional()?
        .ok_or_else(|| AdapterError::NotFound(format!("Hermes session not found: {session_id}")))?;

    let estimate = session_row_bytes(&session);
    if estimate > max_export_bytes {
        return Err(AdapterError::OversizedRecord(format!(
            "Hermes session exceeds {max_export_bytes} byte limit"
        )));
    }
    Ok((session, estimate))
}

fn check_message_bounds_in_sql(
    conn: &Connection,
    session_id: &str,
    active_clause: &str,
    msg_octets_expr: &str,
    base_bytes: u64,
    max_export_bytes: u64,
) -> Result<(), AdapterError> {
    let max_i64 = i64::try_from(max_export_bytes).unwrap_or(i64::MAX);
    // Reject oversized single rows or excessive row-count framing overhead in SQL
    // before allocating message strings in Rust.
    let (row_count, has_oversized_row): (i64, i64) = conn.query_row(
        &format!(
            "SELECT COUNT(*), \
             EXISTS(SELECT 1 FROM messages WHERE session_id = ?1 {active_clause} \
                    AND ({msg_octets_expr}) > ?2) \
             FROM messages WHERE session_id = ?1 {active_clause}"
        ),
        params![session_id, max_i64],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let framing_total = u64::try_from(row_count.max(0))
        .unwrap_or(u64::MAX)
        .saturating_mul(MESSAGE_ROW_FRAMING_OVERHEAD_BYTES);
    let used_without_body = base_bytes.saturating_add(framing_total);
    if has_oversized_row != 0 || used_without_body > max_export_bytes {
        return Err(AdapterError::OversizedRecord(format!(
            "Hermes session exceeds {max_export_bytes} byte limit"
        )));
    }
    let total_octets: i64 = conn.query_row(
        &format!(
            "SELECT COALESCE(SUM({msg_octets_expr}), 0) \
             FROM messages WHERE session_id = ?1 {active_clause}"
        ),
        [session_id],
        |r| r.get(0),
    )?;
    if total_octets < 0
        || used_without_body.saturating_add(u64::try_from(total_octets).unwrap_or(u64::MAX))
            > max_export_bytes
    {
        return Err(AdapterError::OversizedRecord(format!(
            "Hermes session exceeds {max_export_bytes} byte limit"
        )));
    }
    Ok(())
}

pub(super) fn load_session_rows(
    conn: &Connection,
    session_id: &str,
    max_export_bytes: u64,
) -> Result<LoadedHermes, AdapterError> {
    let sess_cols = session_columns(conn)?;
    let msg_cols = message_columns(conn)?;
    let (session, mut raw_bytes_estimate) =
        load_bounded_session_row(conn, &sess_cols, session_id, max_export_bytes)?;

    let active_clause = if msg_cols.has("active") {
        "AND COALESCE(active, 1) != 0"
    } else {
        ""
    };
    let msg_octets_expr = octet_length_sum_expr(&msg_cols, MESSAGE_OCTET_COLUMNS);
    check_message_bounds_in_sql(
        conn,
        session_id,
        active_clause,
        &msg_octets_expr,
        raw_bytes_estimate,
        max_export_bytes,
    )?;

    let msg_fields = msg_cols.projection(&[
        "content",
        "tool_call_id",
        "tool_calls",
        "tool_name",
        "timestamp",
        "token_count",
        "finish_reason",
        "reasoning",
        "reasoning_content",
        "active",
        "_compressed_summary",
    ]);
    let mut stmt = conn.prepare(&format!(
        "SELECT ({msg_octets_expr}), id, session_id, role, {msg_fields} FROM messages \
         WHERE session_id = ?1 {active_clause} ORDER BY id ASC"
    ))?;
    let mut rows = stmt.query([session_id])?;
    let mut messages = Vec::new();
    while let Some(row) = rows.next()? {
        let row_octets: i64 = row.get(0)?;
        let row_octets_u64 = u64::try_from(row_octets).unwrap_or(u64::MAX);
        if row_octets < 0
            || raw_bytes_estimate
                .saturating_add(row_octets_u64)
                .saturating_add(MESSAGE_ROW_FRAMING_OVERHEAD_BYTES)
                > max_export_bytes
        {
            return Err(AdapterError::OversizedRecord(format!(
                "Hermes session exceeds {max_export_bytes} byte limit"
            )));
        }

        let msg = HermesMessageRow {
            id: row.get(1)?,
            session_id: row.get(2)?,
            role: row.get::<_, Option<String>>(3)?.unwrap_or_default(),
            content: row.get::<_, Option<String>>(4)?.unwrap_or_default(),
            tool_call_id: row.get(5)?,
            tool_calls: row.get(6)?,
            tool_name: row.get(7)?,
            timestamp: read_timestamp(row, 8)?,
            token_count: read_optional_u64(row, 9)?,
            finish_reason: row.get(10)?,
            reasoning: row.get(11)?,
            reasoning_content: row.get(12)?,
            active: row.get(13)?,
            compressed_summary: row.get(14)?,
        };
        raw_bytes_estimate = raw_bytes_estimate.saturating_add(message_row_bytes(&msg));
        if raw_bytes_estimate > max_export_bytes {
            return Err(AdapterError::OversizedRecord(format!(
                "Hermes session exceeds {max_export_bytes} byte limit"
            )));
        }
        messages.push(msg);
    }

    Ok(LoadedHermes { session, messages })
}
