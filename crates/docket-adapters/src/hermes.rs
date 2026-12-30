use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use chrono::{DateTime, SecondsFormat, Utc};
use docket_spec::{Actor, CheckBasis, EventType, OutcomeOrigin, SafeFilename};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension, Row};
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::hash::{sha256_digest, sort_json_keys, truncate_chars};
use crate::sqlite_snapshot::{
    DEFAULT_BACKUP_MAX_BYTES, TableColumns, with_readonly_sqlite_snapshot,
};
use crate::{
    AdapterError, DEFAULT_MAX_DECOMPRESSED_BYTES, DEFAULT_MAX_EXTRACTED_EVENTS_BYTES,
    DiscoveredSession, RawAdapterEvent, RawArtifactData, RawArtifactPayload, SourceAdapter,
    SourceSession, numeric_exit_code, outcome_from_events,
};

const SOURCE: &str = "hermes";

#[derive(Debug, Clone)]
pub struct HermesAdapter {
    db_path: PathBuf,
    backup_max_bytes: u64,
}

impl HermesAdapter {
    #[must_use]
    pub fn new(db_path: PathBuf) -> Self {
        Self {
            db_path,
            backup_max_bytes: DEFAULT_BACKUP_MAX_BYTES,
        }
    }

    #[must_use]
    pub const fn with_backup_max_bytes(mut self, max_bytes: u64) -> Self {
        self.backup_max_bytes = max_bytes;
        self
    }

    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn ensure_regular_db_path(&self) -> Result<(), AdapterError> {
        let meta = std::fs::symlink_metadata(&self.db_path)
            .map_err(|e| AdapterError::SourceIo(format!("Hermes database unreadable: {e}")))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(AdapterError::SourceIo(
                "refusing symlink or non-regular Hermes database".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Serialize)]
struct HermesSessionRow {
    id: String,
    source: Option<String>,
    title: Option<String>,
    display_name: Option<String>,
    cwd: Option<String>,
    git_repo_root: Option<String>,
    model: Option<String>,
    parent_session_id: Option<String>,
    started_at: String,
    ended_at: String,
    end_reason: Option<String>,
    last_activity_at: String,
    input_tokens: Option<u64>,
    output_tokens: Option<u64>,
    cache_read_tokens: Option<u64>,
    cache_write_tokens: Option<u64>,
    reasoning_tokens: Option<u64>,
}

#[derive(Debug, Serialize)]
struct HermesMessageRow {
    id: i64,
    session_id: String,
    role: String,
    content: String,
    tool_call_id: Option<String>,
    tool_calls: Option<String>,
    tool_name: Option<String>,
    timestamp: String,
    token_count: Option<u64>,
    finish_reason: Option<String>,
    reasoning: Option<String>,
    reasoning_content: Option<String>,
    active: Option<i64>,
    compressed_summary: Option<i64>,
}

struct LoadedHermes {
    session: HermesSessionRow,
    messages: Vec<HermesMessageRow>,
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.filter(|s| !s.trim().is_empty())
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
        "SELECT content FROM messages \
         WHERE session_id = ?1 AND role = 'user' AND content IS NOT NULL AND trim(content) != '' \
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
         {active_filter} ORDER BY id DESC LIMIT 1"
    );
    conn.query_row(&sql, [session_id], |r| read_timestamp(r, 0))
        .optional()
        .ok()
        .flatten()
        .filter(|s| !s.is_empty())
}

fn resolve_cwd(session: &HermesSessionRow) -> Option<PathBuf> {
    non_empty(session.cwd.as_deref())
        .or_else(|| non_empty(session.git_repo_root.as_deref()))
        .map(PathBuf::from)
}

fn resolve_repo_id(session: &HermesSessionRow) -> Option<String> {
    let from_path = |raw: Option<&str>| {
        non_empty(raw)
            .map(Path::new)
            .and_then(crate::infer_repo_id_from_cwd)
            .filter(|id| !crate::has_unsafe_repo_path(id))
    };
    from_path(session.cwd.as_deref()).or_else(|| from_path(session.git_repo_root.as_deref()))
}

fn resolve_title(session: &HermesSessionRow, first_user: Option<&str>) -> String {
    let candidate = non_empty(session.title.as_deref())
        .or_else(|| non_empty(session.display_name.as_deref()))
        .or_else(|| non_empty(first_user))
        .unwrap_or(&session.id);
    truncate_chars(candidate.trim(), 200)
}

fn discover_sessions(conn: &Connection) -> Result<Vec<DiscoveredSession>, AdapterError> {
    let sess_cols = session_columns(conn)?;
    let msg_cols = TableColumns::inspect(conn, "messages")?;
    let has_messages = !msg_cols.is_empty() && msg_cols.has("session_id") && msg_cols.has("role");
    let fields = session_projection(&sess_cols);
    let mut stmt = conn.prepare(&format!(
        "SELECT id, {fields} FROM sessions ORDER BY id ASC"
    ))?;
    let rows = stmt
        .query_map([], read_session_row)?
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

fn load_session_rows(conn: &Connection, session_id: &str) -> Result<LoadedHermes, AdapterError> {
    let sess_cols = session_columns(conn)?;
    let msg_cols = message_columns(conn)?;
    let fields = session_projection(&sess_cols);
    let session = conn
        .query_row(
            &format!("SELECT id, {fields} FROM sessions WHERE id = ?1"),
            [session_id],
            read_session_row,
        )
        .optional()?
        .ok_or_else(|| AdapterError::NotFound(format!("Hermes session not found: {session_id}")))?;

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
    let active_clause = if msg_cols.has("active") {
        "AND COALESCE(active, 1) != 0"
    } else {
        ""
    };
    let mut stmt = conn.prepare(&format!(
        "SELECT id, session_id, role, {msg_fields} FROM messages \
         WHERE session_id = ?1 {active_clause} ORDER BY id ASC"
    ))?;
    let mut rows = stmt.query([session_id])?;
    let mut messages = Vec::new();
    let mut raw_bytes_estimate = 0u64;
    while let Some(row) = rows.next()? {
        let msg = HermesMessageRow {
            id: row.get(0)?,
            session_id: row.get(1)?,
            role: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
            content: row.get::<_, Option<String>>(3)?.unwrap_or_default(),
            tool_call_id: row.get(4)?,
            tool_calls: row.get(5)?,
            tool_name: row.get(6)?,
            timestamp: read_timestamp(row, 7)?,
            token_count: read_optional_u64(row, 8)?,
            finish_reason: row.get(9)?,
            reasoning: row.get(10)?,
            reasoning_content: row.get(11)?,
            active: row.get(12)?,
            compressed_summary: row.get(13)?,
        };
        raw_bytes_estimate = raw_bytes_estimate.saturating_add(message_row_bytes(&msg));
        if raw_bytes_estimate > DEFAULT_MAX_DECOMPRESSED_BYTES {
            return Err(AdapterError::OversizedRecord(
                "Hermes session exceeds 128 MiB limit".to_owned(),
            ));
        }
        messages.push(msg);
    }

    Ok(LoadedHermes { session, messages })
}

fn message_row_bytes(msg: &HermesMessageRow) -> u64 {
    let bytes = msg
        .content
        .len()
        .saturating_add(msg.tool_calls.as_deref().map_or(0, str::len))
        .saturating_add(msg.reasoning.as_deref().map_or(0, str::len))
        .saturating_add(msg.reasoning_content.as_deref().map_or(0, str::len));
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

fn event_memory_bytes(event: &RawAdapterEvent) -> u64 {
    let heap = event
        .span_id
        .len()
        .saturating_add(event.parent_span_id.as_deref().map_or(0, str::len))
        .saturating_add(event.ts.len())
        .saturating_add(event.source.len())
        .saturating_add(event.tool_name.as_deref().map_or(0, str::len))
        .saturating_add(event.raw_content.len())
        .saturating_add(event.reasoning.as_deref().map_or(0, str::len));
    u64::try_from(std::mem::size_of::<RawAdapterEvent>().saturating_add(heap)).unwrap_or(u64::MAX)
}

fn base_event(
    span_id: String,
    ts: &str,
    actor: Actor,
    event_type: EventType,
    raw_content: String,
) -> RawAdapterEvent {
    RawAdapterEvent {
        check_basis: CheckBasis::Unknown,
        span_id,
        parent_span_id: None,
        ts: ts.to_owned(),
        source: SOURCE.to_owned(),
        actor,
        event_type,
        tool_name: None,
        exit_code: None,
        tokens: None,
        duration_ms: None,
        raw_content,
        reasoning: None,
    }
}

fn stringify_value(val: Option<&Value>) -> String {
    match val {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => serde_json::to_string(other).unwrap_or_default(),
    }
}

struct ParsedToolCall {
    call_id: String,
    tool_name: String,
    arguments: String,
}

fn parse_tool_calls(raw: &str, msg_id: i64) -> Vec<ParsedToolCall> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(trimmed) else {
        return Vec::new();
    };
    let mut parsed = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let call_id = non_empty(obj.get("id").and_then(Value::as_str))
            .map_or_else(|| format!("msg-{msg_id}-tc-{idx}"), str::to_owned);
        let (tool_name, arguments) =
            if let Some(func) = obj.get("function").and_then(Value::as_object) {
                let name = non_empty(func.get("name").and_then(Value::as_str))
                    .or_else(|| non_empty(obj.get("name").and_then(Value::as_str)))
                    .unwrap_or("tool")
                    .to_owned();
                let args = stringify_value(func.get("arguments").or_else(|| obj.get("arguments")));
                (name, args)
            } else {
                let name = non_empty(obj.get("name").and_then(Value::as_str))
                    .unwrap_or("tool")
                    .to_owned();
                let args = stringify_value(obj.get("arguments").or_else(|| obj.get("input")));
                (name, args)
            };
        parsed.push(ParsedToolCall {
            call_id,
            tool_name,
            arguments,
        });
    }
    parsed
}

fn inspect_tool_result_error(content: &str) -> (EventType, Option<i32>, CheckBasis) {
    let trimmed = content.trim();
    if trimmed.starts_with('{')
        && let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed)
    {
        return inspect_tool_result_obj(&obj);
    }
    (EventType::ToolResult, None, CheckBasis::Unknown)
}

fn inspect_tool_result_obj(obj: &Map<String, Value>) -> (EventType, Option<i32>, CheckBasis) {
    let exit_code = obj
        .get("exit_code")
        .or_else(|| obj.get("exitCode"))
        .and_then(numeric_exit_code);
    let flagged_error = obj.get("is_error").and_then(Value::as_bool) == Some(true)
        || obj.get("isError").and_then(Value::as_bool) == Some(true)
        || obj.get("error").is_some_and(|v| {
            v.as_bool() == Some(true)
                || v.as_str().is_some_and(|s| !s.trim().is_empty())
                || v.is_object()
        });
    if let Some(code) = exit_code {
        let kind = if code != 0 || flagged_error {
            EventType::Error
        } else {
            EventType::ToolResult
        };
        return (kind, Some(code), CheckBasis::ExitCode);
    }
    if flagged_error {
        return (EventType::Error, Some(1), CheckBasis::ToolStatus);
    }
    (EventType::ToolResult, None, CheckBasis::Unknown)
}

fn session_total_tokens(session: &HermesSessionRow) -> Option<u64> {
    let mut sum: Option<u64> = None;
    for count in [
        session.input_tokens,
        session.output_tokens,
        session.cache_read_tokens,
        session.cache_write_tokens,
        session.reasoning_tokens,
    ]
    .into_iter()
    .flatten()
    {
        sum = Some(sum.unwrap_or(0).saturating_add(count));
    }
    sum
}

#[derive(Default)]
struct EventBuilder {
    events: Vec<RawAdapterEvent>,
    extracted_bytes: u64,
    call_spans: BTreeMap<String, String>,
    call_tools: BTreeMap<String, String>,
}

impl EventBuilder {
    fn push(&mut self, event: RawAdapterEvent) -> Result<(), AdapterError> {
        self.extracted_bytes = self
            .extracted_bytes
            .saturating_add(event_memory_bytes(&event));
        if self.extracted_bytes > DEFAULT_MAX_EXTRACTED_EVENTS_BYTES {
            return Err(AdapterError::OversizedRecord(
                "Hermes extracted events exceed 512 MiB limit".to_owned(),
            ));
        }
        self.events.push(event);
        Ok(())
    }

    fn push_assistant(&mut self, msg: &HermesMessageRow) -> Result<(), AdapterError> {
        let ts = msg.timestamp.as_str();
        let mut remaining_tokens = msg.token_count;
        let mut pending_reasoning = non_empty(msg.reasoning_content.as_deref())
            .or_else(|| non_empty(msg.reasoning.as_deref()))
            .map(str::to_owned);
        let tool_calls = msg
            .tool_calls
            .as_deref()
            .map_or_else(Vec::new, |raw| parse_tool_calls(raw, msg.id));

        if !msg.content.is_empty() || (pending_reasoning.is_some() && tool_calls.is_empty()) {
            let mut ev = base_event(
                format!("hermes:msg:{}", msg.id),
                ts,
                Actor::Assistant,
                EventType::Message,
                msg.content.clone(),
            );
            ev.tokens = remaining_tokens.take();
            ev.reasoning = pending_reasoning.take();
            self.push(ev)?;
        } else if let Some(reasoning) = pending_reasoning.take() {
            let mut ev = base_event(
                format!("hermes:msg:{}:thinking", msg.id),
                ts,
                Actor::Assistant,
                EventType::Message,
                String::new(),
            );
            ev.tokens = remaining_tokens.take();
            ev.reasoning = Some(reasoning);
            self.push(ev)?;
        }

        for call in tool_calls {
            let span_id = format!("hermes:tool:{}", call.call_id);
            self.call_spans
                .insert(call.call_id.clone(), span_id.clone());
            self.call_tools.insert(call.call_id, call.tool_name.clone());
            let mut ev = base_event(
                span_id,
                ts,
                Actor::Assistant,
                EventType::ToolCall,
                call.arguments,
            );
            ev.tool_name = Some(call.tool_name);
            ev.tokens = remaining_tokens.take();
            self.push(ev)?;
        }

        if msg
            .finish_reason
            .as_deref()
            .is_some_and(|r| r.eq_ignore_ascii_case("error"))
        {
            let mut ev = base_event(
                format!("hermes:error:{}", msg.id),
                ts,
                Actor::System,
                EventType::Error,
                "assistant finish_reason: error".to_owned(),
            );
            ev.tokens = remaining_tokens.take();
            self.push(ev)?;
        }
        Ok(())
    }

    fn push_tool(&mut self, msg: &HermesMessageRow) -> Result<(), AdapterError> {
        let (event_type, exit_code, check_basis) = inspect_tool_result_error(&msg.content);
        let tool_call_id = non_empty(msg.tool_call_id.as_deref());
        let parent_span_id = tool_call_id.map(|id| {
            self.call_spans
                .get(id)
                .cloned()
                .unwrap_or_else(|| format!("hermes:tool:{id}"))
        });
        let tool_name = non_empty(msg.tool_name.as_deref())
            .map(str::to_owned)
            .or_else(|| tool_call_id.and_then(|id| self.call_tools.get(id).cloned()));
        let mut ev = base_event(
            format!("hermes:msg:{}", msg.id),
            &msg.timestamp,
            Actor::Tool,
            event_type,
            msg.content.clone(),
        );
        ev.parent_span_id = parent_span_id;
        ev.tool_name = tool_name;
        ev.exit_code = exit_code;
        ev.check_basis = check_basis;
        ev.tokens = msg.token_count;
        self.push(ev)
    }

    fn push_system(&mut self, msg: &HermesMessageRow) -> Result<(), AdapterError> {
        if msg.compressed_summary.is_some_and(|flag| flag != 0) {
            let content = if msg.content.is_empty() {
                "compressed_summary".to_owned()
            } else {
                msg.content.clone()
            };
            self.push(base_event(
                format!("hermes:msg:{}", msg.id),
                &msg.timestamp,
                Actor::System,
                EventType::Compaction,
                content,
            ))
        } else if !msg.content.is_empty() {
            self.push(base_event(
                format!("hermes:msg:{}", msg.id),
                &msg.timestamp,
                Actor::System,
                EventType::Message,
                msg.content.clone(),
            ))
        } else {
            Ok(())
        }
    }
}

fn build_events(loaded: &LoadedHermes) -> Result<Vec<RawAdapterEvent>, AdapterError> {
    let mut builder = EventBuilder::default();
    for msg in &loaded.messages {
        match msg.role.as_str() {
            "user" if !msg.content.is_empty() => {
                let mut ev = base_event(
                    format!("hermes:msg:{}", msg.id),
                    &msg.timestamp,
                    Actor::User,
                    EventType::Message,
                    msg.content.clone(),
                );
                ev.tokens = msg.token_count;
                builder.push(ev)?;
            }
            "assistant" => builder.push_assistant(msg)?,
            "tool" => builder.push_tool(msg)?,
            "system" => builder.push_system(msg)?,
            _ if !msg.content.is_empty() => builder.push(base_event(
                format!("hermes:msg:{}", msg.id),
                &msg.timestamp,
                Actor::System,
                EventType::Message,
                msg.content.clone(),
            ))?,
            _ => {}
        }
    }

    if builder.events.iter().all(|e| e.tokens.is_none())
        && let Some(total) = session_total_tokens(&loaded.session)
        && let Some(last_assistant) = builder
            .events
            .iter_mut()
            .rfind(|e| e.actor == Actor::Assistant)
    {
        last_assistant.tokens = Some(total);
    }

    Ok(builder.events)
}

fn derive_outcome(end_reason: Option<&str>, events: &[RawAdapterEvent]) -> (String, OutcomeOrigin) {
    if let Some(reason) = non_empty(end_reason) {
        let lower = reason.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "error" | "failed" | "aborted" | "cancelled" | "canceled" | "timeout"
        ) {
            return ("failed".to_owned(), OutcomeOrigin::SessionStatus);
        }
        if matches!(
            lower.as_str(),
            "completed" | "complete" | "success" | "done" | "user_exit" | "normal"
        ) {
            return ("success".to_owned(), OutcomeOrigin::SessionStatus);
        }
    }
    (outcome_from_events(events), OutcomeOrigin::AdapterInferred)
}

fn build_raw_artifact(
    db_path: &Path,
    loaded: &LoadedHermes,
) -> Result<RawArtifactPayload, AdapterError> {
    let export = json!({
        "schema": "hermes_export_v0.1",
        "session": &loaded.session,
        "messages": &loaded.messages,
    });
    let mut bytes = serde_json::to_vec_pretty(&sort_json_keys(export))
        .map_err(|_| AdapterError::MalformedRecord("cannot encode Hermes export".to_owned()))?;
    bytes.push(b'\n');
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > DEFAULT_MAX_DECOMPRESSED_BYTES {
        return Err(AdapterError::OversizedRecord(
            "Hermes session export exceeds 128 MiB limit".to_owned(),
        ));
    }
    let raw_bytes = Bytes::from(bytes);
    let raw_sha256 = sha256_digest(&raw_bytes)?;
    Ok(RawArtifactPayload {
        artifact_id: format!("{SOURCE}:{}", loaded.session.id),
        source: SOURCE.to_owned(),
        storage_kind: "sqlite_export".to_owned(),
        source_path: db_path.to_path_buf(),
        raw_filename: SafeFilename::parse("hermes-session.json")?,
        raw_data: RawArtifactData::Single(raw_bytes),
        raw_sha256,
    })
}

impl SourceAdapter for HermesAdapter {
    fn source_name(&self) -> &'static str {
        SOURCE
    }

    fn discover(&self) -> Result<Vec<DiscoveredSession>, AdapterError> {
        self.ensure_regular_db_path()?;
        with_readonly_sqlite_snapshot(&self.db_path, self.backup_max_bytes, discover_sessions)
    }

    fn load_session(&self, native_id: &str) -> Result<SourceSession, AdapterError> {
        self.ensure_regular_db_path()?;
        let loaded = with_readonly_sqlite_snapshot(&self.db_path, self.backup_max_bytes, |conn| {
            load_session_rows(conn, native_id)
        })?;
        let events = build_events(&loaded)?;
        let raw_artifact = build_raw_artifact(&self.db_path, &loaded)?;

        let first_user_text = events
            .iter()
            .find(|e| e.actor == Actor::User && !e.raw_content.is_empty())
            .map_or_else(String::new, |e| e.raw_content.clone());
        let first_user_snippet = (!first_user_text.trim().is_empty())
            .then(|| truncate_chars(first_user_text.trim(), 160));
        let title = resolve_title(&loaded.session, first_user_snippet.as_deref());

        let created_at = non_empty(Some(&loaded.session.started_at))
            .or_else(|| events.iter().find_map(|e| non_empty(Some(e.ts.as_str()))))
            .unwrap_or_default()
            .to_owned();
        let updated_at = non_empty(Some(&loaded.session.last_activity_at))
            .or_else(|| non_empty(Some(&loaded.session.ended_at)))
            .or_else(|| {
                events
                    .iter()
                    .rev()
                    .find_map(|e| non_empty(Some(e.ts.as_str())))
            })
            .or_else(|| non_empty(Some(&created_at)))
            .unwrap_or_default()
            .to_owned();

        let cwd = resolve_cwd(&loaded.session);
        let repo_id = resolve_repo_id(&loaded.session);
        let models = non_empty(loaded.session.model.as_deref())
            .map(str::to_owned)
            .into_iter()
            .collect();
        let parent_raw = non_empty(loaded.session.parent_session_id.as_deref());
        let parent_session_id = parent_raw.map(|id| format!("{SOURCE}:{id}"));
        let linked_native_ids = parent_raw
            .map(|id| (SOURCE.to_owned(), id.to_owned()))
            .into_iter()
            .collect();
        let (outcome, outcome_origin) =
            derive_outcome(loaded.session.end_reason.as_deref(), &events);

        Ok(SourceSession {
            source: SOURCE.to_owned(),
            native_id: loaded.session.id,
            title,
            cwd,
            repo_id,
            branch: None,
            base_commit: None,
            final_commit: None,
            created_at,
            updated_at,
            models,
            linked_native_ids,
            parent_session_id,
            first_user_text,
            outcome,
            outcome_origin,
            raw_artifact,
            events,
        })
    }
}
