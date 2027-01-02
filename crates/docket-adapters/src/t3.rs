mod origin;
mod queries;

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::DateTime;
use docket_spec::{Actor, CheckBasis, EventType, SafeFilename};
use serde::Serialize;
use serde_json::{Map, Value};

use docket_pipeline::hash::safe_id_part;
use docket_pipeline::spool::SpoolWriter;
use docket_pipeline::sqlite_snapshot::{
    DEFAULT_BACKUP_MAX_BYTES, SharedSqliteSnapshot, with_readonly_sqlite_snapshot,
};
use docket_pipeline::{
    AdapterError, DiscoveredSession, RawAdapterEvent, RawArtifactPayload, RolloutLimits,
    SourceAdapter, SourceSession,
};

#[derive(Debug, Clone)]
pub struct T3Adapter {
    db_path: PathBuf,
    backup_max_bytes: u64,
    rollout_limits: RolloutLimits,
}

impl T3Adapter {
    #[must_use]
    pub fn new(db_path: PathBuf) -> Self {
        Self {
            db_path,
            backup_max_bytes: DEFAULT_BACKUP_MAX_BYTES,
            rollout_limits: RolloutLimits::default(),
        }
    }

    #[must_use]
    pub fn with_backup_max_bytes(mut self, max_bytes: u64) -> Self {
        self.backup_max_bytes = max_bytes;
        self
    }

    #[must_use]
    pub const fn with_rollout_limits(mut self, limits: RolloutLimits) -> Self {
        self.rollout_limits = limits;
        self
    }

    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }
}

// Fields are kept in strict alphabetical order for canonical streaming JSON export
// without cloning the entire tree via `sort_json_keys`.
#[derive(Debug, Serialize)]
struct T3ThreadRow {
    active_provider_thread_id: Option<String>,
    archived_at: Option<String>,
    created_at: String,
    default_provider: String,
    deleted_at: Option<String>,
    interaction_mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_thread_id: Option<String>,
    payload_json: String,
    project_id: String,
    runtime_mode: String,
    thread_id: String,
    title: String,
    updated_at: String,
}

#[derive(Debug, Serialize)]
struct T3ProjectRow {
    project_id: String,
    title: String,
    workspace_root: String,
}

#[derive(Debug, Serialize)]
struct T3ProviderThreadRow {
    payload_json: String,
    provider: String,
    provider_thread_id: String,
    status: String,
}

#[derive(Debug, Serialize)]
struct T3RunRow {
    completed_at: Option<String>,
    ordinal: i64,
    payload_json: String,
    provider: String,
    provider_thread_id: Option<String>,
    requested_at: String,
    run_id: String,
    status: String,
}

#[derive(Debug, Serialize)]
struct T3MessageRow {
    created_at: String,
    message_id: String,
    payload_json: String,
    role: String,
    run_id: Option<String>,
    updated_at: String,
}

#[derive(Debug, Serialize)]
struct T3TurnItemRow {
    ordinal: i64,
    parent_item_id: Option<String>,
    payload_json: String,
    run_id: Option<String>,
    turn_item_id: String,
    r#type: String,
}

#[derive(Serialize)]
struct T3Export<'a> {
    messages: &'a [T3MessageRow],
    project: &'a Option<T3ProjectRow>,
    provider_threads: &'a [T3ProviderThreadRow],
    runs: &'a [T3RunRow],
    schema: &'static str,
    thread: &'a T3ThreadRow,
    turn_items: &'a [T3TurnItemRow],
}

struct LoadedT3 {
    thread: T3ThreadRow,
    project: Option<T3ProjectRow>,
    provider_threads: Vec<T3ProviderThreadRow>,
    runs: Vec<T3RunRow>,
    messages: Vec<T3MessageRow>,
    turn_items: Vec<T3TurnItemRow>,
}

fn parse_json_obj(raw: &str) -> Map<String, Value> {
    if raw.is_empty() {
        return Map::new();
    }
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Object(map)) => map,
        _ => Map::new(),
    }
}

fn stringify_val(val: Option<&Value>) -> String {
    match val {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => serde_json::to_string(other).unwrap_or_default(),
    }
}

struct EventParts {
    actor: Actor,
    event_type: EventType,
    tool_name: Option<String>,
    exit_code: Option<i32>,
    content: String,
    reasoning: Option<String>,
}

fn item_to_parts(row: &T3TurnItemRow, payload: &Map<String, Value>) -> EventParts {
    match row.r#type.as_str() {
        "user_message" | "assistant_message" => EventParts {
            actor: if row.r#type == "user_message" {
                Actor::User
            } else {
                Actor::Assistant
            },
            event_type: EventType::Message,
            tool_name: None,
            exit_code: None,
            content: stringify_val(payload.get("text")),
            reasoning: None,
        },
        "command_execution" => {
            let cmd = stringify_val(payload.get("input").or_else(|| payload.get("title")));
            let out = stringify_val(payload.get("output"));
            let exit_code = payload
                .get("exitCode")
                .and_then(Value::as_i64)
                .and_then(|v| i32::try_from(v).ok());
            let body = if cmd.is_empty() {
                out
            } else {
                format!("$ {cmd}\n{out}").trim().to_owned()
            };
            let event_type = if exit_code.is_some_and(|c| c != 0) {
                EventType::Error
            } else {
                EventType::ToolResult
            };
            EventParts {
                actor: Actor::Tool,
                event_type,
                tool_name: Some("command_execution".to_owned()),
                exit_code,
                content: body,
                reasoning: None,
            }
        }
        "file_change" | "dynamic_tool" | "web_search" | "file_search" | "subagent" => EventParts {
            actor: Actor::Tool,
            event_type: EventType::ToolCall,
            tool_name: Some(row.r#type.clone()),
            exit_code: None,
            content: row.payload_json.clone(),
            reasoning: None,
        },
        "error" => {
            let content = payload.get("message").map_or_else(
                || serde_json::to_string(payload).unwrap_or_default(),
                |v| stringify_val(Some(v)),
            );
            EventParts {
                actor: Actor::System,
                event_type: EventType::Error,
                tool_name: None,
                exit_code: None,
                content,
                reasoning: None,
            }
        }
        "reasoning" => {
            let text = stringify_val(payload.get("text").or_else(|| payload.get("summary")));
            EventParts {
                actor: Actor::Assistant,
                event_type: EventType::Message,
                tool_name: None,
                exit_code: None,
                content: String::new(),
                reasoning: (!text.is_empty()).then_some(text),
            }
        }
        other => {
            let content = payload
                .get("message")
                .or_else(|| payload.get("text"))
                .or_else(|| payload.get("title"))
                .map_or_else(|| other.to_owned(), |v| stringify_val(Some(v)));
            EventParts {
                actor: Actor::System,
                event_type: EventType::Message,
                tool_name: None,
                exit_code: None,
                content,
                reasoning: None,
            }
        }
    }
}

fn extract_linked_ids(provider_rows: &[T3ProviderThreadRow]) -> Vec<(String, String)> {
    let mut links = Vec::new();
    for row in provider_rows {
        let payload = parse_json_obj(&row.payload_json);
        let Some(ref_obj) = payload.get("nativeThreadRef").and_then(Value::as_object) else {
            continue;
        };
        let strength = ref_obj.get("strength").and_then(Value::as_str);
        let native_id = ref_obj.get("nativeId").and_then(Value::as_str);
        if strength == Some("strong")
            && let Some(id) = native_id.filter(|s| !s.is_empty())
        {
            let pair = (row.provider.clone(), id.to_owned());
            if !links.contains(&pair) {
                links.push(pair);
            }
        }
    }
    links
}

fn extract_models(thread_payload: &Map<String, Value>, runs: &[T3RunRow]) -> Vec<String> {
    let mut models = Vec::new();
    if let Some(m) = thread_payload
        .get("modelSelection")
        .and_then(Value::as_object)
        .and_then(|ms| ms.get("model"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        models.push(m.to_owned());
    }
    for run in runs {
        let rp = parse_json_obj(&run.payload_json);
        let candidate = rp
            .get("model")
            .and_then(Value::as_str)
            .or_else(|| {
                rp.get("modelSelection")
                    .and_then(Value::as_object)
                    .and_then(|ms| ms.get("model"))
                    .and_then(Value::as_str)
            })
            .filter(|s| !s.is_empty());
        if let Some(model) = candidate
            && !models.iter().any(|existing| existing == model)
        {
            models.push(model.to_owned());
        }
    }
    models
}

fn derive_outcome(runs: &[T3RunRow], thread_payload: &Map<String, Value>) -> String {
    let last_status = runs.last().map(|r| r.status.as_str());
    if last_status == Some("failed") {
        return "failed".to_owned();
    }
    if thread_payload
        .get("settledAt")
        .is_some_and(|v| !v.is_null() && v.as_str().is_none_or(|s| !s.is_empty()))
        || last_status == Some("completed")
    {
        return "success".to_owned();
    }
    "in_progress".to_owned()
}

fn build_t3_events(items: &[T3TurnItemRow], messages: &[T3MessageRow]) -> Vec<RawAdapterEvent> {
    if !items.is_empty() {
        return items
            .iter()
            .map(|row| {
                let payload = parse_json_obj(&row.payload_json);
                let parts = item_to_parts(row, &payload);
                let ts = payload
                    .get("startedAt")
                    .or_else(|| payload.get("completedAt"))
                    .or_else(|| payload.get("updatedAt"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let timestamp = |key| {
                    payload
                        .get(key)
                        .and_then(Value::as_str)
                        .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
                };
                let started = timestamp("startedAt");
                let completed = timestamp("completedAt")
                    .filter(|end| started.is_none_or(|start| start <= *end));
                let dur = started.zip(completed).and_then(|(start, end)| {
                    u64::try_from(end.timestamp_millis() - start.timestamp_millis()).ok()
                });
                RawAdapterEvent {
                    check_basis: if row.r#type == "command_execution"
                        && payload
                            .get("input")
                            .and_then(Value::as_str)
                            .is_some_and(|s| !s.trim().is_empty() && !s.contains(['\n', '\r']))
                    {
                        if !docket_pipeline::unique_keys::unambiguous(row.payload_json.as_bytes()) {
                            CheckBasis::Ambiguous
                        } else if parts.exit_code.is_none() && completed.is_some() {
                            CheckBasis::ToolStatus
                        } else {
                            CheckBasis::ExitCode
                        }
                    } else {
                        CheckBasis::Unknown
                    },
                    span_id: format!("t3:{}", row.turn_item_id),
                    parent_span_id: row.parent_item_id.as_ref().map(|p| format!("t3:{p}")),
                    ts,
                    source: "t3".to_owned(),
                    actor: parts.actor,
                    event_type: parts.event_type,
                    tool_name: parts.tool_name,
                    exit_code: parts.exit_code,
                    tokens: None,
                    duration_ms: dur,
                    raw_content: parts.content,
                    reasoning: parts.reasoning,
                }
            })
            .collect();
    }

    messages
        .iter()
        .map(|row| {
            let payload = parse_json_obj(&row.payload_json);
            let actor = match row.role.as_str() {
                "user" => Actor::User,
                "assistant" => Actor::Assistant,
                _ => Actor::System,
            };
            RawAdapterEvent {
                check_basis: docket_spec::CheckBasis::Unknown,
                span_id: format!("t3:{}", row.message_id),
                parent_span_id: None,
                ts: row.created_at.clone(),
                source: "t3".to_owned(),
                actor,
                event_type: EventType::Message,
                tool_name: None,
                exit_code: None,
                tokens: None,
                duration_ms: None,
                raw_content: stringify_val(payload.get("text")),
                reasoning: None,
            }
        })
        .collect()
}

fn write_t3_export(
    db_path: &Path,
    rollout_limits: RolloutLimits,
    loaded: &LoadedT3,
) -> Result<RawArtifactPayload, AdapterError> {
    let export = T3Export {
        messages: &loaded.messages,
        project: &loaded.project,
        provider_threads: &loaded.provider_threads,
        runs: &loaded.runs,
        schema: "t3_v2_export_v0.1",
        thread: &loaded.thread,
        turn_items: &loaded.turn_items,
    };
    let mut writer = SpoolWriter::new(0, rollout_limits);
    serde_json::to_writer_pretty(&mut writer, &export).map_err(|e| {
        if e.io_error_kind() == Some(io::ErrorKind::FileTooLarge) {
            AdapterError::OversizedRecord(format!(
                "T3 export exceeds {} byte limit",
                rollout_limits.max_raw_bytes
            ))
        } else {
            AdapterError::MalformedRecord(e.to_string())
        }
    })?;
    writer.write_all(b"\n").map_err(|e| {
        if e.kind() == io::ErrorKind::FileTooLarge {
            AdapterError::OversizedRecord(format!(
                "T3 export exceeds {} byte limit",
                rollout_limits.max_raw_bytes
            ))
        } else {
            AdapterError::MalformedRecord(e.to_string())
        }
    })?;
    let (raw_data, raw_sha256) = writer.finish()?;
    let raw_filename = SafeFilename::parse(format!(
        "t3_{}.json",
        safe_id_part(&loaded.thread.thread_id)
    ))?;
    Ok(RawArtifactPayload {
        artifact_id: format!("t3:{}", loaded.thread.thread_id),
        source: "t3".to_owned(),
        storage_kind: "sqlite_export".to_owned(),
        source_path: db_path.to_path_buf(),
        raw_filename,
        raw_data,
        raw_sha256,
    })
}

fn build_t3_session(
    db_path: &Path,
    rollout_limits: RolloutLimits,
    loaded: LoadedT3,
) -> Result<SourceSession, AdapterError> {
    let thread_payload = parse_json_obj(&loaded.thread.payload_json);
    let cwd = thread_payload
        .get("worktreePath")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            loaded
                .project
                .as_ref()
                .map(|p| PathBuf::from(&p.workspace_root))
                .filter(|p| !p.as_os_str().is_empty())
        });

    let raw_artifact = write_t3_export(db_path, rollout_limits, &loaded)?;

    let events = build_t3_events(&loaded.turn_items, &loaded.messages);
    let first_user_text = events
        .iter()
        .find(|e| e.actor == Actor::User && !e.raw_content.is_empty())
        .map_or_else(String::new, |e| e.raw_content.clone());
    let models = extract_models(&thread_payload, &loaded.runs);
    let linked_native_ids = extract_linked_ids(&loaded.provider_threads);
    let outcome = derive_outcome(&loaded.runs, &thread_payload);
    let branch = thread_payload
        .get("branch")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let parent_session_id = loaded
        .thread
        .parent_thread_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            thread_payload
                .get("parentThreadId")
                .or_else(|| thread_payload.get("parent_thread_id"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
        })
        .map(|id| format!("t3:{id}"));

    let repo_id = origin::repo_id_for_session(cwd.as_deref(), loaded.project);

    Ok(SourceSession {
        source: "t3".to_owned(),
        native_id: loaded.thread.thread_id,
        title: loaded.thread.title,
        cwd,
        repo_id,
        branch,
        base_commit: None,
        final_commit: None,
        created_at: loaded.thread.created_at,
        updated_at: loaded.thread.updated_at,
        models,
        linked_native_ids,
        parent_session_id,
        first_user_text,
        outcome_origin: docket_spec::OutcomeOrigin::SessionStatus,
        outcome,
        raw_artifact,
        extra_raw_artifacts: Vec::new(),
        events,
    })
}

struct T3BatchAdapter {
    db_path: PathBuf,
    rollout_limits: RolloutLimits,
    snapshot: Arc<SharedSqliteSnapshot>,
}

impl SourceAdapter for T3BatchAdapter {
    fn source_name(&self) -> &'static str {
        "t3"
    }

    fn discover(&self) -> Result<Vec<DiscoveredSession>, AdapterError> {
        self.snapshot.with_conn(queries::discover)
    }

    fn load_session(&self, native_id: &str) -> Result<SourceSession, AdapterError> {
        let loaded = self
            .snapshot
            .with_conn(|conn| queries::load(conn, native_id))?;
        build_t3_session(&self.db_path, self.rollout_limits, loaded)
    }
}

impl SourceAdapter for T3Adapter {
    fn source_name(&self) -> &'static str {
        "t3"
    }

    fn discover(&self) -> Result<Vec<DiscoveredSession>, AdapterError> {
        with_readonly_sqlite_snapshot(&self.db_path, self.backup_max_bytes, queries::discover)
    }

    fn load_session(&self, native_id: &str) -> Result<SourceSession, AdapterError> {
        let loaded = with_readonly_sqlite_snapshot(&self.db_path, self.backup_max_bytes, |conn| {
            queries::load(conn, native_id)
        })?;
        build_t3_session(&self.db_path, self.rollout_limits, loaded)
    }

    fn prepare_batch(&self) -> Result<Option<Box<dyn SourceAdapter>>, AdapterError> {
        let snapshot = SharedSqliteSnapshot::open(&self.db_path, self.backup_max_bytes)?;
        Ok(Some(Box::new(T3BatchAdapter {
            db_path: self.db_path.clone(),
            rollout_limits: self.rollout_limits,
            snapshot: Arc::new(snapshot),
        })))
    }
}
