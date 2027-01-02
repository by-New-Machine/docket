use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use docket_spec::{Actor, CheckBasis, EventType, HexDigest64};
use serde_json::{Map, Value, json};

use docket_pipeline::jsonl_stream::{event_memory_bytes, load_jsonl_stream, scan_jsonl_stream};
use docket_pipeline::{
    AdapterError, RawAdapterEvent, RawArtifactData, RolloutLimits, numeric_exit_code,
};

const AUX_ENTRY_OVERHEAD: usize = 32;

#[derive(Debug, Default)]
pub(super) struct SessionMetaFromEvents {
    pub(super) cwd: Option<String>,
    pub(super) git_root: Option<String>,
    pub(super) branch: Option<String>,
    pub(super) head_commit: Option<String>,
    pub(super) base_commit: Option<String>,
    pub(super) repository: Option<String>,
    pub(super) host_type: Option<String>,
    pub(super) created_at: Option<String>,
    pub(super) last_ts: Option<String>,
    pub(super) first_user_text: Option<String>,
    pub(super) models: Vec<String>,
    pub(super) shutdown_tokens: Option<u64>,
    pub(super) shutdown_duration_ms: Option<u64>,
}

pub(super) struct ParsedCopilotEvents {
    pub(super) raw_data: RawArtifactData,
    pub(super) raw_sha256: HexDigest64,
    pub(super) events: Vec<RawAdapterEvent>,
    pub(super) meta: SessionMetaFromEvents,
}

#[derive(Debug, Clone, Copy)]
struct ToolCallSlot {
    event_index: usize,
    started: bool,
    ambiguous: bool,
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

fn extract_text(val: Option<&Value>) -> String {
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
            parts.join("\n")
        }
        Some(other) => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn stringify_val(val: Option<&Value>) -> String {
    match val {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn tool_args_agree(existing: &str, incoming_val: Option<&Value>, incoming_str: &str) -> bool {
    if existing == incoming_str {
        return true;
    }
    if let Ok(existing_json) = serde_json::from_str::<Value>(existing) {
        if let Some(val) = incoming_val
            && &existing_json == val
        {
            return true;
        }
        if let Ok(incoming_json) = serde_json::from_str::<Value>(incoming_str)
            && existing_json == incoming_json
        {
            return true;
        }
    }
    false
}

fn event_timestamp(record: &Map<String, Value>, data: &Map<String, Value>) -> String {
    non_empty_str(record, "timestamp")
        .or_else(|| non_empty_str(record, "ts"))
        .or_else(|| non_empty_str(data, "timestamp"))
        .or_else(|| non_empty_str(data, "startTime"))
        .unwrap_or_default()
        .to_owned()
}

fn payload_object(record: &Map<String, Value>) -> &Map<String, Value> {
    record
        .get("data")
        .and_then(Value::as_object)
        .unwrap_or(record)
}

fn record_session_start(data: &Map<String, Value>, ts: &str, meta: &mut SessionMetaFromEvents) {
    if meta.created_at.is_none() {
        let start = non_empty_str(data, "startTime")
            .or_else(|| (!ts.is_empty()).then_some(ts))
            .map(str::to_owned);
        if start.is_some() {
            meta.created_at = start;
        }
    }
    if let Some(ctx) = data.get("context").and_then(Value::as_object) {
        if meta.cwd.is_none() {
            meta.cwd = non_empty_str(ctx, "cwd").map(str::to_owned);
        }
        if meta.git_root.is_none() {
            meta.git_root = non_empty_str(ctx, "gitRoot")
                .or_else(|| non_empty_str(ctx, "git_root"))
                .map(str::to_owned);
        }
        if meta.branch.is_none() {
            meta.branch = non_empty_str(ctx, "branch").map(str::to_owned);
        }
        if meta.head_commit.is_none() {
            meta.head_commit = non_empty_str(ctx, "headCommit")
                .or_else(|| non_empty_str(ctx, "head_commit"))
                .map(str::to_owned);
        }
        if meta.base_commit.is_none() {
            meta.base_commit = non_empty_str(ctx, "baseCommit")
                .or_else(|| non_empty_str(ctx, "base_commit"))
                .map(str::to_owned);
        }
        if meta.repository.is_none() {
            meta.repository = non_empty_str(ctx, "repository").map(str::to_owned);
        }
        if meta.host_type.is_none() {
            meta.host_type = non_empty_str(ctx, "hostType")
                .or_else(|| non_empty_str(ctx, "host_type"))
                .map(str::to_owned);
        }
    }
}

fn sum_token_details(data: &Map<String, Value>) -> Option<u64> {
    if let Some(details) = data.get("tokenDetails").and_then(Value::as_object) {
        if let Some(total) = details
            .get("totalTokens")
            .or_else(|| details.get("total"))
            .and_then(Value::as_u64)
        {
            return Some(total);
        }
        let mut sum = 0u64;
        let mut any = false;
        for key in [
            "inputTokens",
            "outputTokens",
            "cacheReadTokens",
            "cacheWriteTokens",
            "input",
            "output",
        ] {
            if let Some(v) = details.get(key).and_then(Value::as_u64) {
                sum = sum.saturating_add(v);
                any = true;
            }
        }
        if any {
            return Some(sum);
        }
    }
    if let Some(metrics) = data.get("modelMetrics").and_then(Value::as_object) {
        let mut sum = 0u64;
        let mut any = false;
        for metric in metrics.values() {
            let Some(obj) = metric.as_object() else {
                continue;
            };
            let usage = obj.get("usage").and_then(Value::as_object).unwrap_or(obj);
            for key in [
                "inputTokens",
                "outputTokens",
                "cacheReadTokens",
                "cacheWriteTokens",
            ] {
                if let Some(v) = usage.get(key).and_then(Value::as_u64) {
                    sum = sum.saturating_add(v);
                    any = true;
                }
            }
        }
        if any {
            return Some(sum);
        }
    }
    None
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
        source: "copilot".to_owned(),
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

fn tool_complete_content(data: &Map<String, Value>) -> String {
    if let Some(res) = data.get("result") {
        if let Some(obj) = res.as_object() {
            let content = non_empty_str(obj, "content");
            let detailed = non_empty_str(obj, "detailedContent");
            return match (content, detailed) {
                (Some(c), Some(d)) if d.contains(c) => d.to_owned(),
                (Some(c), Some(d)) => format!("{c}\n{d}"),
                (Some(c), None) => c.to_owned(),
                (None, Some(d)) => d.to_owned(),
                (None, None) => stringify_val(Some(res)),
            };
        }
        return stringify_val(Some(res));
    }
    stringify_val(data.get("error").or_else(|| data.get("content")))
}

fn resolve_tool_exit_code(data: &Map<String, Value>) -> ExitCodeResolution {
    let mut resolved: Option<i32> = None;
    let res = data.get("result").and_then(Value::as_object);
    let sources = [
        data.get("exitCode"),
        data.get("exit_code"),
        res.and_then(|r| r.get("exitCode")),
        res.and_then(|r| r.get("exit_code")),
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

fn has_tool_error(data: &Map<String, Value>) -> bool {
    let is_present = |v: &Value| {
        !v.is_null()
            && v.as_bool() != Some(false)
            && v.as_str().map(str::trim) != Some("")
            && !v.as_object().is_some_and(Map::is_empty)
    };
    data.get("error").is_some_and(is_present)
        || data
            .get("result")
            .and_then(Value::as_object)
            .and_then(|r| r.get("error"))
            .is_some_and(is_present)
}

struct ParserState {
    events: Vec<RawAdapterEvent>,
    meta: SessionMetaFromEvents,
    models: BTreeSet<String>,
    tool_calls: BTreeMap<String, ToolCallSlot>,
    extracted_bytes: u64,
    aux_bytes: u64,
    max_extracted_bytes: u64,
}

impl ParserState {
    fn new(max_extracted_bytes: u64) -> Self {
        Self {
            events: Vec::new(),
            meta: SessionMetaFromEvents::default(),
            models: BTreeSet::new(),
            tool_calls: BTreeMap::new(),
            extracted_bytes: 0,
            aux_bytes: 0,
            max_extracted_bytes,
        }
    }

    fn total_retained_bytes(&self) -> u64 {
        self.extracted_bytes.saturating_add(self.aux_bytes)
    }

    fn check_memory_cap(&self) -> Result<(), AdapterError> {
        if self.total_retained_bytes() > self.max_extracted_bytes {
            return Err(AdapterError::OversizedRecord(format!(
                "Copilot extracted events exceed {} byte limit",
                self.max_extracted_bytes
            )));
        }
        Ok(())
    }

    fn charge_aux(&mut self, bytes: u64) -> Result<(), AdapterError> {
        self.aux_bytes = self.aux_bytes.saturating_add(bytes);
        self.check_memory_cap()
    }

    fn push(&mut self, event: RawAdapterEvent) -> Result<(), AdapterError> {
        self.extracted_bytes = self
            .extracted_bytes
            .saturating_add(event_memory_bytes(&event));
        self.check_memory_cap()?;
        self.events.push(event);
        Ok(())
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

    fn insert_tool_call_slot(
        &mut self,
        tc_id: String,
        slot: ToolCallSlot,
    ) -> Result<(), AdapterError> {
        if !self.tool_calls.contains_key(&tc_id) {
            let delta = tc_id
                .len()
                .saturating_add(std::mem::size_of::<String>())
                .saturating_add(std::mem::size_of::<ToolCallSlot>())
                .saturating_add(AUX_ENTRY_OVERHEAD) as u64;
            self.charge_aux(delta)?;
        }
        self.tool_calls.insert(tc_id, slot);
        Ok(())
    }

    fn process_line(&mut self, line_number: usize, line: &[u8]) -> Result<(), AdapterError> {
        let value: Value = serde_json::from_slice(line).map_err(|_| {
            AdapterError::MalformedRecord(format!("invalid Copilot JSONL at line {line_number}"))
        })?;
        let Some(record) = value.as_object() else {
            return Err(AdapterError::MalformedRecord(format!(
                "Copilot JSONL line {line_number} is not a JSON object"
            )));
        };
        let data = payload_object(record);
        let ts = event_timestamp(record, data);
        if !ts.is_empty() {
            if self.meta.created_at.is_none() {
                self.meta.created_at = Some(ts.clone());
            }
            self.meta.last_ts = Some(ts.clone());
        }
        let kind = non_empty_str(record, "type").unwrap_or("");
        let event_id = non_empty_str(record, "id")
            .map_or_else(|| format!("line-{line_number}"), str::to_owned);
        let duplicate = !docket_pipeline::unique_keys::unambiguous(line);

        match kind {
            "session.start" => record_session_start(data, &ts, &mut self.meta),
            "session.model_change" => {
                self.record_model(
                    non_empty_str(data, "newModel").or_else(|| non_empty_str(data, "model")),
                )?;
            }
            "system.message" => {
                let text = extract_text(data.get("content"));
                if !text.is_empty() {
                    self.push(base_event(
                        format!("copilot:{event_id}"),
                        ts,
                        Actor::System,
                        EventType::Message,
                        text,
                    ))?;
                }
            }
            "user.message" => {
                let text = {
                    let raw = extract_text(data.get("content"));
                    if raw.is_empty() {
                        extract_text(data.get("transformedContent"))
                    } else {
                        raw
                    }
                };
                if !text.is_empty() {
                    if self.meta.first_user_text.is_none() {
                        self.charge_aux(text.len() as u64)?;
                        self.meta.first_user_text = Some(text.clone());
                    }
                    self.push(base_event(
                        format!("copilot:{event_id}"),
                        ts,
                        Actor::User,
                        EventType::Message,
                        text,
                    ))?;
                }
            }
            "assistant.message" => {
                self.handle_assistant_message(data, &event_id, &ts, duplicate)?;
            }
            "tool.execution_start" => {
                self.handle_tool_start(data, line_number, &ts, duplicate)?;
            }
            "tool.execution_complete" => {
                self.handle_tool_complete(data, line_number, &ts, duplicate)?;
            }
            "skill.invoked" => {
                self.handle_skill_invoked(data, &event_id, &ts)?;
            }
            "session.shutdown" => {
                self.handle_session_shutdown(data)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn handle_assistant_message(
        &mut self,
        data: &Map<String, Value>,
        event_id: &str,
        ts: &str,
        duplicate: bool,
    ) -> Result<(), AdapterError> {
        self.record_model(non_empty_str(data, "model"))?;
        let content = extract_text(data.get("content"));
        let reasoning = non_empty_str(data, "reasoningText").map(str::to_owned);
        let output_tokens = data.get("outputTokens").and_then(Value::as_u64);
        let requests = data
            .get("toolRequests")
            .and_then(Value::as_array)
            .map_or_default(Vec::as_slice);

        let mut tokens_attached = false;
        if !content.is_empty()
            || reasoning.is_some()
            || (requests.is_empty() && output_tokens.is_some())
        {
            let mut ev = base_event(
                format!("copilot:{event_id}"),
                ts.to_owned(),
                Actor::Assistant,
                EventType::Message,
                content,
            );
            ev.reasoning = reasoning;
            ev.tokens = output_tokens;
            tokens_attached = output_tokens.is_some();
            self.push(ev)?;
        }

        for (idx, req) in requests.iter().enumerate() {
            let Some(obj) = req.as_object() else {
                continue;
            };
            let tc_id = non_empty_str(obj, "toolCallId")
                .or_else(|| non_empty_str(obj, "id"))
                .map_or_else(|| format!("{event_id}:req-{idx}"), str::to_owned);
            let tool_name = non_empty_str(obj, "name")
                .or_else(|| non_empty_str(obj, "toolName"))
                .unwrap_or("tool")
                .to_owned();
            let args = stringify_val(obj.get("arguments").or_else(|| obj.get("input")));
            let mut call_ambiguous = duplicate;
            if let Some(slot) = self.tool_calls.get_mut(&tc_id) {
                slot.ambiguous = true;
                call_ambiguous = true;
                if let Some(existing) = self.events.get_mut(slot.event_index) {
                    existing.check_basis = CheckBasis::Ambiguous;
                }
            }
            let mut ev = base_event(
                format!("copilot:tool:{tc_id}"),
                ts.to_owned(),
                Actor::Assistant,
                EventType::ToolCall,
                args,
            );
            ev.tool_name = Some(tool_name);
            if call_ambiguous {
                ev.check_basis = CheckBasis::Ambiguous;
            }
            if !tokens_attached && output_tokens.is_some() {
                ev.tokens = output_tokens;
                tokens_attached = true;
            }
            let event_index = self.events.len();
            self.push(ev)?;
            if !self.tool_calls.contains_key(&tc_id) {
                self.insert_tool_call_slot(
                    tc_id,
                    ToolCallSlot {
                        event_index,
                        started: false,
                        ambiguous: call_ambiguous,
                    },
                )?;
            }
        }
        Ok(())
    }

    fn handle_tool_start(
        &mut self,
        data: &Map<String, Value>,
        line_number: usize,
        ts: &str,
        duplicate: bool,
    ) -> Result<(), AdapterError> {
        let tc_id = non_empty_str(data, "toolCallId")
            .or_else(|| non_empty_str(data, "id"))
            .map_or_else(|| format!("line-{line_number}"), str::to_owned);
        let tool_name = non_empty_str(data, "toolName")
            .or_else(|| non_empty_str(data, "name"))
            .unwrap_or("tool")
            .to_owned();
        let raw_args_val = data
            .get("arguments")
            .or_else(|| data.get("input"))
            .or_else(|| data.get("args"));
        let args = stringify_val(raw_args_val);

        if let Some(slot) = self.tool_calls.get_mut(&tc_id) {
            let repeated_start = slot.started;
            slot.started = true;
            if let Some(existing) = self.events.get_mut(slot.event_index) {
                let name_disagrees = existing
                    .tool_name
                    .as_deref()
                    .is_some_and(|n| n != "tool" && tool_name != "tool" && n != tool_name);
                let args_disagree = !existing.raw_content.is_empty()
                    && !args.is_empty()
                    && !tool_args_agree(&existing.raw_content, raw_args_val, &args);
                if repeated_start || name_disagrees || args_disagree || duplicate {
                    slot.ambiguous = true;
                    existing.check_basis = CheckBasis::Ambiguous;
                }
                let before = event_memory_bytes(existing);
                if !repeated_start {
                    if existing.raw_content.is_empty() && !args.is_empty() {
                        existing.raw_content = args;
                    }
                    if existing.tool_name.as_deref().is_none_or(|n| n == "tool")
                        && !tool_name.is_empty()
                    {
                        existing.tool_name = Some(tool_name);
                    }
                    if existing.ts.is_empty() && !ts.is_empty() {
                        ts.clone_into(&mut existing.ts);
                    }
                }
                let after = event_memory_bytes(existing);
                self.extracted_bytes = self
                    .extracted_bytes
                    .saturating_add(after.saturating_sub(before));
                self.check_memory_cap()?;
            }
            return Ok(());
        }

        let mut ev = base_event(
            format!("copilot:tool:{tc_id}"),
            ts.to_owned(),
            Actor::Assistant,
            EventType::ToolCall,
            args,
        );
        ev.tool_name = Some(tool_name);
        if duplicate {
            ev.check_basis = CheckBasis::Ambiguous;
        }
        let event_index = self.events.len();
        self.push(ev)?;
        self.insert_tool_call_slot(
            tc_id,
            ToolCallSlot {
                event_index,
                started: true,
                ambiguous: duplicate,
            },
        )
    }

    fn handle_tool_complete(
        &mut self,
        data: &Map<String, Value>,
        line_number: usize,
        ts: &str,
        duplicate: bool,
    ) -> Result<(), AdapterError> {
        let tc_id = non_empty_str(data, "toolCallId").or_else(|| non_empty_str(data, "id"));
        let success = data.get("success").and_then(Value::as_bool);
        let exit_res = resolve_tool_exit_code(data);
        let has_error = has_tool_error(data);
        let call_ambiguous =
            tc_id.is_some_and(|id| self.tool_calls.get(id).is_some_and(|slot| slot.ambiguous));
        let (check_basis, exit_code) =
            if duplicate || call_ambiguous || matches!(exit_res, ExitCodeResolution::Conflict) {
                (CheckBasis::Ambiguous, None)
            } else if let ExitCodeResolution::Exact(code) = exit_res {
                let contradiction = if code == 0 {
                    success == Some(false) || has_error
                } else {
                    success == Some(true)
                };
                if contradiction {
                    (CheckBasis::Ambiguous, None)
                } else {
                    (CheckBasis::ExitCode, Some(code))
                }
            } else if success.is_some() || has_error {
                (CheckBasis::ToolStatus, None)
            } else {
                (CheckBasis::Unknown, None)
            };

        let event_type = if success == Some(false) || has_error || exit_code.is_some_and(|c| c != 0)
        {
            EventType::Error
        } else {
            EventType::ToolResult
        };
        let span_suffix = tc_id.map_or_else(
            || format!("line-{line_number}"),
            |id| format!("{id}:{line_number}"),
        );
        let mut ev = base_event(
            format!("copilot:res:{span_suffix}"),
            ts.to_owned(),
            Actor::Tool,
            event_type,
            tool_complete_content(data),
        );
        ev.parent_span_id = tc_id.map(|id| format!("copilot:tool:{id}"));
        ev.tool_name = non_empty_str(data, "toolName")
            .or_else(|| non_empty_str(data, "name"))
            .map(str::to_owned);
        ev.exit_code = exit_code;
        ev.check_basis = check_basis;
        ev.duration_ms = data
            .get("durationMs")
            .or_else(|| data.get("duration_ms"))
            .and_then(Value::as_u64);
        self.push(ev)
    }

    fn handle_skill_invoked(
        &mut self,
        data: &Map<String, Value>,
        event_id: &str,
        ts: &str,
    ) -> Result<(), AdapterError> {
        let mut payload = Map::new();
        for key in ["name", "path", "description", "source", "trigger"] {
            if let Some(val) = data.get(key)
                && !val.is_null()
            {
                payload.insert(key.to_owned(), val.clone());
            }
        }
        let content = serde_json::to_string(&json!(payload)).unwrap_or_else(|_| "{}".to_owned());
        let mut ev = base_event(
            format!("copilot:skill:{event_id}"),
            ts.to_owned(),
            Actor::Assistant,
            EventType::ToolCall,
            content,
        );
        ev.tool_name = Some("skill".to_owned());
        self.push(ev)
    }

    fn handle_session_shutdown(&mut self, data: &Map<String, Value>) -> Result<(), AdapterError> {
        self.record_model(
            non_empty_str(data, "currentModel").or_else(|| non_empty_str(data, "model")),
        )?;
        if let Some(metrics) = data.get("modelMetrics").and_then(Value::as_object) {
            for model in metrics.keys() {
                self.record_model(Some(model.as_str()))?;
            }
        }
        if let Some(tokens) = sum_token_details(data) {
            self.meta.shutdown_tokens = Some(tokens);
        }
        if let Some(dur) = data.get("totalApiDurationMs").and_then(Value::as_u64) {
            self.meta.shutdown_duration_ms = Some(dur);
        }
        Ok(())
    }

    fn finalize(mut self) -> (Vec<RawAdapterEvent>, SessionMetaFromEvents) {
        self.meta.models = self.models.into_iter().collect();
        if self.events.iter().all(|e| e.tokens.is_none())
            && let Some(tokens) = self.meta.shutdown_tokens
            && let Some(event) = self
                .events
                .iter_mut()
                .rfind(|e| e.actor == Actor::Assistant)
        {
            event.tokens = Some(tokens);
        }
        (self.events, self.meta)
    }
}

pub(super) fn load_events_file(
    path: &Path,
    limits: RolloutLimits,
) -> Result<ParsedCopilotEvents, AdapterError> {
    let mut state = ParserState::new(limits.max_extracted_events_bytes);
    let (raw_data, raw_sha256) =
        load_jsonl_stream(path, limits, "Copilot events.jsonl", |line_number, line| {
            state.process_line(line_number, line)
        })?;
    let (events, meta) = state.finalize();
    Ok(ParsedCopilotEvents {
        raw_data,
        raw_sha256,
        events,
        meta,
    })
}

pub(super) fn scan_events_meta(
    path: &Path,
    limits: RolloutLimits,
) -> Result<SessionMetaFromEvents, AdapterError> {
    let mut meta = SessionMetaFromEvents::default();
    scan_jsonl_stream(
        path,
        limits,
        "Copilot events.jsonl",
        |_line_number, line| {
            let Ok(Value::Object(record)) = serde_json::from_slice::<Value>(line) else {
                return Ok(());
            };
            let data = payload_object(&record);
            let ts = event_timestamp(&record, data);
            if !ts.is_empty() {
                if meta.created_at.is_none() {
                    meta.created_at = Some(ts.clone());
                }
                meta.last_ts = Some(ts.clone());
            }
            match non_empty_str(&record, "type").unwrap_or("") {
                "session.start" => record_session_start(data, &ts, &mut meta),
                "user.message" if meta.first_user_text.is_none() => {
                    let text = {
                        let raw = extract_text(data.get("content"));
                        if raw.is_empty() {
                            extract_text(data.get("transformedContent"))
                        } else {
                            raw
                        }
                    };
                    if !text.is_empty() {
                        meta.first_user_text = Some(text);
                    }
                }
                _ => {}
            }
            Ok(())
        },
    )?;
    Ok(meta)
}
