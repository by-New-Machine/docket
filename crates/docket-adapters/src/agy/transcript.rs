use std::collections::{BTreeMap, VecDeque};
use std::path::Path;

use docket_spec::{Actor, CheckBasis, EventType, HexDigest64};
use serde_json::{Map, Value};

use crate::jsonl_stream::{event_memory_bytes, load_jsonl_stream, scan_jsonl_stream};
use crate::{AdapterError, RawAdapterEvent, RawArtifactData, RolloutLimits, numeric_exit_code};

#[derive(Debug, Default)]
pub(super) struct TranscriptMeta {
    pub(super) created_at: Option<String>,
    pub(super) last_ts: Option<String>,
    pub(super) first_user_text: Option<String>,
    pub(super) models: Vec<String>,
}

pub(super) struct ParsedTranscript {
    pub(super) raw_data: RawArtifactData,
    pub(super) raw_sha256: HexDigest64,
    pub(super) events: Vec<RawAdapterEvent>,
    pub(super) meta: TranscriptMeta,
}

fn non_empty_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn push_unique_model(models: &mut Vec<String>, model: Option<&str>) {
    if let Some(m) = model.map(str::trim).filter(|s| !s.is_empty())
        && !models.iter().any(|existing| existing == m)
    {
        models.push(m.to_owned());
    }
}

fn stringify_val(val: Option<&Value>) -> String {
    match val {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(items)) => {
            let mut parts = Vec::new();
            for item in items {
                match item {
                    Value::String(s) => parts.push(s.as_str()),
                    Value::Object(obj) => {
                        if let Some(t) = obj
                            .get("text")
                            .or_else(|| obj.get("content"))
                            .and_then(Value::as_str)
                        {
                            parts.push(t);
                        }
                    }
                    _ => {}
                }
            }
            if parts.is_empty() {
                serde_json::to_string(items).unwrap_or_default()
            } else {
                parts.join("\n")
            }
        }
        Some(other) => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn step_timestamp(record: &Map<String, Value>) -> String {
    non_empty_str(record, "created_at")
        .or_else(|| non_empty_str(record, "timestamp"))
        .or_else(|| non_empty_str(record, "ts"))
        .unwrap_or_default()
        .to_owned()
}

fn step_id(record: &Map<String, Value>, line_number: usize) -> String {
    if let Some(idx) = record.get("step_index").and_then(Value::as_i64) {
        return idx.to_string();
    }
    if let Some(id) = non_empty_str(record, "id") {
        return id.to_owned();
    }
    format!("line-{line_number}")
}

fn aggregate_planner_tokens(record: &Map<String, Value>) -> Option<u64> {
    let mut sum = 0u64;
    let mut any = false;
    for key in ["input_tokens", "cache_read_tokens", "output_tokens"] {
        if let Some(v) = record.get(key).and_then(Value::as_u64) {
            sum = sum.saturating_add(v);
            any = true;
        }
    }
    any.then_some(sum)
}

fn base_event(
    span_id: String,
    ts: String,
    actor: Actor,
    event_type: EventType,
    raw_content: String,
) -> RawAdapterEvent {
    RawAdapterEvent {
        span_id,
        parent_span_id: None,
        ts,
        source: "agy".to_owned(),
        actor,
        event_type,
        tool_name: None,
        exit_code: None,
        check_basis: CheckBasis::Unknown,
        tokens: None,
        duration_ms: None,
        raw_content,
        reasoning: None,
    }
}

fn is_error_status(status: &str) -> bool {
    matches!(
        status.to_ascii_uppercase().as_str(),
        "ERROR" | "FAILED" | "FAILURE" | "CANCELLED" | "CANCELED" | "TIMEOUT" | "TIMED_OUT"
    )
}

fn is_ok_status(status: &str) -> bool {
    matches!(
        status.to_ascii_uppercase().as_str(),
        "DONE" | "OK" | "SUCCESS" | "SUCCEEDED" | "COMPLETED"
    )
}

struct ParserState {
    events: Vec<RawAdapterEvent>,
    meta: TranscriptMeta,
    pending_calls: VecDeque<String>,
    named_calls: BTreeMap<String, String>,
    extracted_bytes: u64,
    max_extracted_bytes: u64,
}

impl ParserState {
    fn new(max_extracted_bytes: u64) -> Self {
        Self {
            events: Vec::new(),
            meta: TranscriptMeta::default(),
            pending_calls: VecDeque::new(),
            named_calls: BTreeMap::new(),
            extracted_bytes: 0,
            max_extracted_bytes,
        }
    }

    fn push(&mut self, event: RawAdapterEvent) -> Result<(), AdapterError> {
        self.extracted_bytes = self
            .extracted_bytes
            .saturating_add(event_memory_bytes(&event));
        if self.extracted_bytes > self.max_extracted_bytes {
            return Err(AdapterError::OversizedRecord(format!(
                "Antigravity extracted events exceed {} byte limit",
                self.max_extracted_bytes
            )));
        }
        self.events.push(event);
        Ok(())
    }

    fn process_line(&mut self, line_number: usize, line: &[u8]) -> Result<(), AdapterError> {
        let value: Value = serde_json::from_slice(line).map_err(|_| {
            AdapterError::MalformedRecord(format!(
                "invalid Antigravity transcript JSONL at line {line_number}"
            ))
        })?;
        let Some(record) = value.as_object() else {
            return Err(AdapterError::MalformedRecord(format!(
                "Antigravity transcript line {line_number} is not a JSON object"
            )));
        };
        let ts = step_timestamp(record);
        if !ts.is_empty() {
            if self.meta.created_at.is_none() {
                self.meta.created_at = Some(ts.clone());
            }
            self.meta.last_ts = Some(ts.clone());
        }
        let sid = step_id(record, line_number);
        let kind = non_empty_str(record, "type").unwrap_or("");
        let duplicate = !crate::unique_keys::unambiguous(line);

        match kind {
            "USER_INPUT" => {
                let text = stringify_val(record.get("content"));
                if !text.is_empty() {
                    if self.meta.first_user_text.is_none() {
                        self.meta.first_user_text = Some(text.clone());
                    }
                    self.push(base_event(
                        format!("agy:step:{sid}"),
                        ts,
                        Actor::User,
                        EventType::Message,
                        text,
                    ))?;
                }
            }
            "PLANNER_RESPONSE" => {
                self.handle_planner_response(record, &sid, &ts, duplicate)?;
            }
            "GENERIC" => {
                self.handle_generic(record, &sid, &ts, duplicate)?;
            }
            "SYSTEM_MESSAGE" => {
                let text = stringify_val(record.get("content"));
                if !text.is_empty() {
                    self.push(base_event(
                        format!("agy:step:{sid}"),
                        ts,
                        Actor::System,
                        EventType::Message,
                        text,
                    ))?;
                }
            }
            "ERROR_MESSAGE" => {
                let err = non_empty_str(record, "error")
                    .or_else(|| non_empty_str(record, "message"))
                    .or_else(|| non_empty_str(record, "content"));
                let code = record.get("error_code").and_then(|v| match v {
                    Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                });
                let content = match (code, err) {
                    (Some(c), Some(e)) => format!("[{c}] {e}"),
                    (None, Some(e)) => e.to_owned(),
                    (Some(c), None) => c,
                    (None, None) => stringify_val(record.get("error")),
                };
                self.push(base_event(
                    format!("agy:error:{sid}"),
                    ts,
                    Actor::System,
                    EventType::Error,
                    content,
                ))?;
            }
            _ => {}
        }
        Ok(())
    }

    fn handle_planner_response(
        &mut self,
        record: &Map<String, Value>,
        sid: &str,
        ts: &str,
        duplicate: bool,
    ) -> Result<(), AdapterError> {
        push_unique_model(&mut self.meta.models, non_empty_str(record, "model"));
        let tokens = aggregate_planner_tokens(record);
        let thinking = non_empty_str(record, "thinking").map(str::to_owned);
        let content = stringify_val(record.get("content"));
        let tool_calls = record
            .get("tool_calls")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();

        let mut tokens_attached = false;
        if !content.is_empty() || thinking.is_some() || (tool_calls.is_empty() && tokens.is_some())
        {
            let mut ev = base_event(
                format!("agy:step:{sid}"),
                ts.to_owned(),
                Actor::Assistant,
                EventType::Message,
                content,
            );
            ev.reasoning = thinking;
            ev.tokens = tokens;
            tokens_attached = tokens.is_some();
            self.push(ev)?;
        }

        for (idx, call) in tool_calls.iter().enumerate() {
            let Some(obj) = call.as_object() else {
                continue;
            };
            let name = non_empty_str(obj, "name")
                .or_else(|| non_empty_str(obj, "tool_name"))
                .unwrap_or("tool")
                .to_owned();
            let args = stringify_val(
                obj.get("args")
                    .or_else(|| obj.get("arguments"))
                    .or_else(|| obj.get("input")),
            );
            let explicit_id =
                non_empty_str(obj, "id").or_else(|| non_empty_str(obj, "tool_call_id"));
            let span_id = match explicit_id {
                Some(id) => format!("agy:tool:{id}"),
                None => format!("agy:tool:{sid}:{idx}"),
            };
            let mut ev = base_event(
                span_id.clone(),
                ts.to_owned(),
                Actor::Assistant,
                EventType::ToolCall,
                args,
            );
            ev.tool_name = Some(name);
            if duplicate {
                ev.check_basis = CheckBasis::Ambiguous;
            }
            if !tokens_attached && tokens.is_some() {
                ev.tokens = tokens;
                tokens_attached = true;
            }
            self.push(ev)?;
            if let Some(id) = explicit_id {
                self.named_calls.insert(id.to_owned(), span_id.clone());
            }
            self.pending_calls.push_back(span_id);
        }
        Ok(())
    }

    fn handle_generic(
        &mut self,
        record: &Map<String, Value>,
        sid: &str,
        ts: &str,
        duplicate: bool,
    ) -> Result<(), AdapterError> {
        let status = non_empty_str(record, "status");
        let explicit = record
            .get("exit_code")
            .or_else(|| record.get("exitCode"))
            .and_then(numeric_exit_code);
        let status_error = status.is_some_and(is_error_status);
        let status_ok = status.is_some_and(is_ok_status);

        let (check_basis, exit_code) = if duplicate {
            (CheckBasis::Ambiguous, None)
        } else if let Some(code) = explicit {
            let contradiction = (status_error && code == 0) || (status_ok && code != 0);
            if contradiction {
                (CheckBasis::Ambiguous, None)
            } else {
                (CheckBasis::ExitCode, Some(code))
            }
        } else if status.is_some() {
            (CheckBasis::ToolStatus, None)
        } else {
            (CheckBasis::Unknown, None)
        };

        let event_type = if status_error || exit_code.is_some_and(|c| c != 0) {
            EventType::Error
        } else {
            EventType::ToolResult
        };

        let parent_span_id = if let Some(cid) =
            non_empty_str(record, "tool_call_id").or_else(|| non_empty_str(record, "call_id"))
        {
            let resolved = self
                .named_calls
                .get(cid)
                .cloned()
                .unwrap_or_else(|| format!("agy:tool:{cid}"));
            if let Some(pos) = self.pending_calls.iter().position(|s| s == &resolved) {
                let _ = self.pending_calls.remove(pos);
            }
            Some(resolved)
        } else {
            self.pending_calls.pop_front()
        };

        let content = stringify_val(
            record
                .get("content")
                .or_else(|| record.get("output"))
                .or_else(|| record.get("result")),
        );
        let mut ev = base_event(
            format!("agy:res:{sid}"),
            ts.to_owned(),
            Actor::Tool,
            event_type,
            content,
        );
        ev.parent_span_id = parent_span_id;
        ev.tool_name = non_empty_str(record, "tool_name")
            .or_else(|| non_empty_str(record, "name"))
            .map(str::to_owned);
        ev.exit_code = exit_code;
        ev.check_basis = check_basis;
        ev.duration_ms = record
            .get("duration_ms")
            .or_else(|| record.get("durationMs"))
            .and_then(Value::as_u64);
        self.push(ev)
    }
}

pub(super) fn load_transcript(
    path: &Path,
    limits: RolloutLimits,
) -> Result<ParsedTranscript, AdapterError> {
    let mut state = ParserState::new(limits.max_extracted_events_bytes);
    let (raw_data, raw_sha256) = load_jsonl_stream(
        path,
        limits,
        "Antigravity transcript.jsonl",
        |line_number, line| state.process_line(line_number, line),
    )?;
    Ok(ParsedTranscript {
        raw_data,
        raw_sha256,
        events: state.events,
        meta: state.meta,
    })
}

pub(super) fn scan_transcript_meta(
    path: &Path,
    limits: RolloutLimits,
) -> Result<TranscriptMeta, AdapterError> {
    let mut meta = TranscriptMeta::default();
    scan_jsonl_stream(
        path,
        limits,
        "Antigravity transcript.jsonl",
        |_line_number, line| {
            let Ok(Value::Object(record)) = serde_json::from_slice::<Value>(line) else {
                return Ok(());
            };
            let ts = step_timestamp(&record);
            if !ts.is_empty() {
                if meta.created_at.is_none() {
                    meta.created_at = Some(ts.clone());
                }
                meta.last_ts = Some(ts.clone());
            }
            if meta.first_user_text.is_none()
                && non_empty_str(&record, "type") == Some("USER_INPUT")
            {
                let text = stringify_val(record.get("content"));
                if !text.is_empty() {
                    meta.first_user_text = Some(text);
                }
            }
            Ok(())
        },
    )?;
    Ok(meta)
}
