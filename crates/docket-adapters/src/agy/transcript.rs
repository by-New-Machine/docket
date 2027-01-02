use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

use docket_spec::{Actor, CheckBasis, EventType, HexDigest64};
use serde_json::{Map, Value};

use docket_pipeline::jsonl_stream::{event_memory_bytes, load_jsonl_stream, scan_jsonl_stream};
use docket_pipeline::{
    AdapterError, RawAdapterEvent, RawArtifactData, RolloutLimits, numeric_exit_code,
};

const AUX_ENTRY_OVERHEAD: usize = 32;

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

#[derive(Debug, Clone, Copy)]
struct NamedCallSlot {
    ambiguous: bool,
    claimed: bool,
}

enum PendingCallKey {
    Named(String),
    Indexed(String),
}

struct PendingCall {
    key: PendingCallKey,
    tool_name: String,
    ambiguous: bool,
    bytes: u64,
}

impl PendingCall {
    fn new(key: PendingCallKey, tool_name: String, ambiguous: bool) -> Self {
        let key_len = match &key {
            PendingCallKey::Named(s) | PendingCallKey::Indexed(s) => s.len(),
        };
        let bytes = std::mem::size_of::<Self>()
            .saturating_add(key_len)
            .saturating_add(tool_name.len()) as u64;
        Self {
            key,
            tool_name,
            ambiguous,
            bytes,
        }
    }

    fn span_id(&self) -> String {
        match &self.key {
            PendingCallKey::Named(id) => format!("agy:tool:{id}"),
            PendingCallKey::Indexed(span) => span.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExitCodeResolution {
    None,
    Exact(i32),
    Conflict,
}

fn non_empty_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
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
        "ERROR"
            | "FAILED"
            | "FAILURE"
            | "CANCELLED"
            | "CANCELED"
            | "KILLED"
            | "ABORTED"
            | "TIMEOUT"
            | "TIMED_OUT"
    )
}

fn is_ok_status(status: &str) -> bool {
    matches!(
        status.to_ascii_uppercase().as_str(),
        "DONE" | "OK" | "SUCCESS" | "SUCCEEDED" | "COMPLETED"
    )
}

fn resolve_exit_code(record: &Map<String, Value>) -> ExitCodeResolution {
    let mut resolved: Option<i32> = None;
    let nested = record.get("result").and_then(Value::as_object);
    let sources = [
        record.get("exit_code"),
        record.get("exitCode"),
        nested.and_then(|r| r.get("exit_code")),
        nested.and_then(|r| r.get("exitCode")),
    ];
    for val in sources.into_iter().flatten() {
        if val.is_null() {
            continue;
        }
        let Some(code) = numeric_exit_code(val) else {
            return ExitCodeResolution::Conflict;
        };
        if let Some(prev) = resolved
            && prev != code
        {
            return ExitCodeResolution::Conflict;
        }
        resolved = Some(code);
    }
    match resolved {
        Some(code) => ExitCodeResolution::Exact(code),
        None => ExitCodeResolution::None,
    }
}

fn has_non_empty_error(record: &Map<String, Value>) -> bool {
    let is_present = |v: &Value| {
        !v.is_null()
            && v.as_bool() != Some(false)
            && v.as_str().map(str::trim) != Some("")
            && !v.as_object().is_some_and(Map::is_empty)
    };
    record.get("error").is_some_and(is_present)
        || record
            .get("result")
            .and_then(Value::as_object)
            .and_then(|r| r.get("error"))
            .is_some_and(is_present)
}

struct ParserState {
    events: Vec<RawAdapterEvent>,
    meta: TranscriptMeta,
    models: BTreeSet<String>,
    pending_calls: VecDeque<PendingCall>,
    pending_batch_multi: bool,
    named_calls: BTreeMap<String, NamedCallSlot>,
    extracted_bytes: u64,
    aux_bytes: u64,
    pending_bytes: u64,
    max_extracted_bytes: u64,
}

impl ParserState {
    fn new(max_extracted_bytes: u64) -> Self {
        Self {
            events: Vec::new(),
            meta: TranscriptMeta::default(),
            models: BTreeSet::new(),
            pending_calls: VecDeque::new(),
            pending_batch_multi: false,
            named_calls: BTreeMap::new(),
            extracted_bytes: 0,
            aux_bytes: 0,
            pending_bytes: 0,
            max_extracted_bytes,
        }
    }

    fn total_retained_bytes(&self) -> u64 {
        self.extracted_bytes
            .saturating_add(self.aux_bytes)
            .saturating_add(self.pending_bytes)
    }

    fn check_memory_cap(&self) -> Result<(), AdapterError> {
        if self.total_retained_bytes() > self.max_extracted_bytes {
            return Err(AdapterError::OversizedRecord(format!(
                "Antigravity extracted events exceed {} byte limit",
                self.max_extracted_bytes
            )));
        }
        Ok(())
    }

    fn charge_aux(&mut self, bytes: u64) -> Result<(), AdapterError> {
        self.aux_bytes = self.aux_bytes.saturating_add(bytes);
        self.check_memory_cap()
    }

    fn record_model(&mut self, model: Option<&str>) -> Result<(), AdapterError> {
        let Some(m) = model.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(());
        };
        if !self.models.contains(m) {
            let delta = m
                .len()
                .saturating_add(std::mem::size_of::<String>())
                .saturating_add(AUX_ENTRY_OVERHEAD) as u64;
            self.charge_aux(delta)?;
            self.models.insert(m.to_owned());
        }
        Ok(())
    }

    fn clear_pending_calls(&mut self) {
        self.pending_calls.clear();
        self.pending_bytes = 0;
        self.pending_batch_multi = false;
    }

    fn push(&mut self, event: RawAdapterEvent) -> Result<(), AdapterError> {
        self.extracted_bytes = self
            .extracted_bytes
            .saturating_add(event_memory_bytes(&event));
        self.check_memory_cap()?;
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
        let duplicate = !docket_pipeline::unique_keys::unambiguous(line);

        match kind {
            "USER_INPUT" => {
                self.clear_pending_calls();
                let text = stringify_val(record.get("content"));
                if !text.is_empty() {
                    if self.meta.first_user_text.is_none() {
                        self.charge_aux(text.len() as u64)?;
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
                self.clear_pending_calls();
                self.handle_planner_response(record, &sid, &ts, duplicate)?;
            }
            "GENERIC" => {
                self.handle_generic(record, &sid, &ts, duplicate)?;
            }
            "SYSTEM_MESSAGE" => {
                self.clear_pending_calls();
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
                self.clear_pending_calls();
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
        self.record_model(non_empty_str(record, "model"))?;
        let tokens = aggregate_planner_tokens(record);
        let thinking = non_empty_str(record, "thinking").map(str::to_owned);
        let content = stringify_val(record.get("content"));
        let tool_calls = record
            .get("tool_calls")
            .and_then(Value::as_array)
            .map_or_default(Vec::as_slice);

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

        let valid_call_count = tool_calls.iter().filter(|c| c.is_object()).count();
        self.pending_batch_multi = valid_call_count > 1;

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
            let mut call_ambiguous = duplicate;
            let (span_id, pending_key) = if let Some(id) = explicit_id {
                if let Some(slot) = self.named_calls.get_mut(id) {
                    slot.ambiguous = true;
                    call_ambiguous = true;
                } else {
                    let delta = id
                        .len()
                        .saturating_add(std::mem::size_of::<String>())
                        .saturating_add(std::mem::size_of::<NamedCallSlot>())
                        .saturating_add(AUX_ENTRY_OVERHEAD) as u64;
                    self.charge_aux(delta)?;
                    self.named_calls.insert(
                        id.to_owned(),
                        NamedCallSlot {
                            ambiguous: duplicate,
                            claimed: false,
                        },
                    );
                }
                (
                    format!("agy:tool:{id}"),
                    PendingCallKey::Named(id.to_owned()),
                )
            } else {
                let span = format!("agy:tool:{sid}:{idx}");
                (span.clone(), PendingCallKey::Indexed(span))
            };
            let mut ev = base_event(
                span_id,
                ts.to_owned(),
                Actor::Assistant,
                EventType::ToolCall,
                args,
            );
            ev.tool_name = Some(name.clone());
            if call_ambiguous {
                ev.check_basis = CheckBasis::Ambiguous;
            }
            if !tokens_attached && tokens.is_some() {
                ev.tokens = tokens;
                tokens_attached = true;
            }
            self.push(ev)?;

            let pending = PendingCall::new(pending_key, name, call_ambiguous);
            self.pending_bytes = self.pending_bytes.saturating_add(pending.bytes);
            self.check_memory_cap()?;
            self.pending_calls.push_back(pending);
        }
        Ok(())
    }

    fn pop_next_unclaimed_pending(&mut self) -> Option<PendingCall> {
        while let Some(item) = self.pending_calls.pop_front() {
            self.pending_bytes = self.pending_bytes.saturating_sub(item.bytes);
            match &item.key {
                PendingCallKey::Named(id) => {
                    if let Some(slot) = self.named_calls.get_mut(id) {
                        if slot.claimed {
                            continue;
                        }
                        slot.claimed = true;
                        let ambiguous = item.ambiguous || slot.ambiguous;
                        return Some(PendingCall { ambiguous, ..item });
                    }
                    return Some(item);
                }
                PendingCallKey::Indexed(_) => return Some(item),
            }
        }
        None
    }

    fn handle_generic(
        &mut self,
        record: &Map<String, Value>,
        sid: &str,
        ts: &str,
        duplicate: bool,
    ) -> Result<(), AdapterError> {
        let status = non_empty_str(record, "status");
        let exit_res = resolve_exit_code(record);
        let status_error = status.is_some_and(is_error_status);
        let status_ok = status.is_some_and(is_ok_status);
        let non_terminal_status = status.is_some() && !status_error && !status_ok;
        let has_error = has_non_empty_error(record);
        let tool_name = non_empty_str(record, "tool_name")
            .or_else(|| non_empty_str(record, "name"))
            .map(str::to_owned);

        let mut correlation_ambiguous = false;
        let parent_span_id = if let Some(cid) =
            non_empty_str(record, "tool_call_id").or_else(|| non_empty_str(record, "call_id"))
        {
            if let Some(slot) = self.named_calls.get_mut(cid) {
                if slot.claimed || slot.ambiguous {
                    correlation_ambiguous = true;
                }
                slot.claimed = true;
            }
            Some(format!("agy:tool:{cid}"))
        } else if let Some(pending) = self.pop_next_unclaimed_pending() {
            let name_mismatch = tool_name
                .as_deref()
                .is_some_and(|n| pending.tool_name != "tool" && n != pending.tool_name);
            if self.pending_batch_multi || pending.ambiguous || name_mismatch {
                correlation_ambiguous = true;
            }
            Some(pending.span_id())
        } else {
            None
        };

        let (mut check_basis, mut exit_code) =
            if duplicate || matches!(exit_res, ExitCodeResolution::Conflict) {
                (CheckBasis::Ambiguous, None)
            } else if let ExitCodeResolution::Exact(code) = exit_res {
                let contradiction = non_terminal_status
                    || (status_error && code == 0)
                    || (status_ok && code != 0)
                    || (has_error && code == 0);
                if contradiction {
                    (CheckBasis::Ambiguous, None)
                } else {
                    (CheckBasis::ExitCode, Some(code))
                }
            } else if status_error || status_ok || has_error {
                (CheckBasis::ToolStatus, None)
            } else {
                (CheckBasis::Unknown, None)
            };

        if correlation_ambiguous && check_basis == CheckBasis::ExitCode {
            check_basis = CheckBasis::Ambiguous;
            exit_code = None;
        }

        let event_type = if status_error || has_error || exit_code.is_some_and(|c| c != 0) {
            EventType::Error
        } else {
            EventType::ToolResult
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
        ev.tool_name = tool_name;
        ev.exit_code = exit_code;
        ev.check_basis = check_basis;
        ev.duration_ms = record
            .get("duration_ms")
            .or_else(|| record.get("durationMs"))
            .and_then(Value::as_u64);
        self.push(ev)
    }

    fn finish(mut self) -> (Vec<RawAdapterEvent>, TranscriptMeta) {
        self.meta.models = self.models.into_iter().collect();
        (self.events, self.meta)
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
    let (events, meta) = state.finish();
    Ok(ParsedTranscript {
        raw_data,
        raw_sha256,
        events,
        meta,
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
