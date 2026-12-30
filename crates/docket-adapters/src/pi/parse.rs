use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, BufReader, Read};
use std::path::PathBuf;

use docket_spec::{Actor, CheckBasis, EventType};
use serde_json::{Map, Value};

use crate::codex::RolloutLimits;
use crate::{AdapterError, RawAdapterEvent, numeric_exit_code};

const ENTRY_OVERHEAD_BYTES: u64 = 128;

#[derive(Debug, Clone)]
pub(super) struct PiHeader {
    pub(super) id: String,
    pub(super) timestamp: String,
    pub(super) cwd: Option<PathBuf>,
    pub(super) parent_session: Option<String>,
}

#[derive(Debug)]
pub(super) struct ParsedSession {
    pub(super) header: PiHeader,
    pub(super) title: Option<String>,
    pub(super) created_at: String,
    pub(super) updated_at: String,
    pub(super) models: Vec<String>,
    pub(super) events: Vec<RawAdapterEvent>,
}

struct RawEntry {
    id: Option<String>,
    parent_id: Option<String>,
    record: Map<String, Value>,
}

pub(super) fn valid_session_id(id: &str) -> bool {
    !id.trim().is_empty()
        && id != "."
        && id != ".."
        && !id.contains(['/', '\\', '\0'])
        && !id.chars().any(char::is_control)
}

pub(super) fn read_line_bounded(
    reader: &mut impl BufRead,
    out: &mut Vec<u8>,
    max_line_bytes: usize,
) -> Result<usize, AdapterError> {
    out.clear();
    let mut total = 0usize;
    loop {
        let available = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::FileTooLarge => {
                return Err(AdapterError::OversizedRecord(
                    "Pi session file exceeds raw byte limit".to_owned(),
                ));
            }
            Err(e) => {
                return Err(AdapterError::SourceIo(format!(
                    "read Pi session failed: {e}"
                )));
            }
        };
        if available.is_empty() {
            return Ok(total);
        }
        let (consume, found_newline) = match available.iter().position(|&b| b == b'\n') {
            Some(idx) => (idx + 1, true),
            None => (available.len(), false),
        };
        if total.saturating_add(consume) > max_line_bytes {
            return Err(AdapterError::OversizedRecord(format!(
                "Pi session line exceeds {max_line_bytes} byte limit"
            )));
        }
        out.extend_from_slice(&available[..consume]);
        reader.consume(consume);
        total += consume;
        if found_newline {
            return Ok(total);
        }
    }
}

pub(super) fn parse_header_obj(record: &Map<String, Value>) -> Option<PiHeader> {
    if record.get("type").and_then(Value::as_str) != Some("session") {
        return None;
    }
    let id = record
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| valid_session_id(id))?
        .to_owned();
    let timestamp = record
        .get("timestamp")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let cwd = record
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let parent_session = record
        .get("parentSession")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    Some(PiHeader {
        id,
        timestamp,
        cwd,
        parent_session,
    })
}

pub(super) fn parse_stream(
    reader: impl Read,
    limits: RolloutLimits,
) -> Result<ParsedSession, AdapterError> {
    let mut reader = BufReader::new(reader.take(limits.max_stream_bytes.saturating_add(1)));
    let mut stream_bytes = 0u64;
    let mut retained_bytes = 0u64;
    let mut line = Vec::new();
    let mut header: Option<PiHeader> = None;
    let mut entries: Vec<RawEntry> = Vec::new();
    let mut line_number = 0usize;

    loop {
        let n = read_line_bounded(&mut reader, &mut line, limits.max_line_bytes)?;
        if n == 0 {
            break;
        }
        stream_bytes = stream_bytes.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if stream_bytes > limits.max_stream_bytes {
            return Err(AdapterError::OversizedRecord(format!(
                "Pi session exceeds {} byte stream limit",
                limits.max_stream_bytes
            )));
        }
        line_number += 1;
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let Value::Object(record) = serde_json::from_slice::<Value>(&line).map_err(|_| {
            AdapterError::MalformedRecord(format!("invalid Pi session JSONL at line {line_number}"))
        })?
        else {
            return Err(AdapterError::MalformedRecord(format!(
                "Pi session line {line_number} is not a JSON object"
            )));
        };

        if header.is_none() {
            let parsed = parse_header_obj(&record).ok_or_else(|| {
                AdapterError::MalformedRecord("missing valid Pi session header".to_owned())
            })?;
            header = Some(parsed);
            continue;
        }

        if record.get("type").and_then(Value::as_str) == Some("session") {
            continue;
        }

        retained_bytes = retained_bytes
            .saturating_add(u64::try_from(line.len()).unwrap_or(u64::MAX))
            .saturating_add(ENTRY_OVERHEAD_BYTES);
        if retained_bytes > limits.max_extracted_events_bytes {
            return Err(AdapterError::OversizedRecord(format!(
                "Pi session retained entries exceed {} byte limit",
                limits.max_extracted_events_bytes
            )));
        }

        let id = non_empty_str(record.get("id")).map(str::to_owned);
        let parent_id = non_empty_str(record.get("parentId")).map(str::to_owned);
        entries.push(RawEntry {
            id,
            parent_id,
            record,
        });
    }

    let header =
        header.ok_or_else(|| AdapterError::MalformedRecord("empty Pi session file".to_owned()))?;
    build_session(header, &entries, limits.max_extracted_events_bytes)
}

fn active_branch_indices(entries: &[RawEntry]) -> Vec<usize> {
    let mut id_to_idx: BTreeMap<&str, usize> = BTreeMap::new();
    let mut last_id_idx = None;
    for (idx, entry) in entries.iter().enumerate() {
        if let Some(id) = entry.id.as_deref() {
            id_to_idx.insert(id, idx);
            last_id_idx = Some(idx);
        }
    }
    let Some(leaf_idx) = last_id_idx else {
        return (0..entries.len()).collect();
    };

    let mut path = Vec::new();
    let mut visited = BTreeSet::new();
    let mut cursor = Some(leaf_idx);
    while let Some(idx) = cursor {
        if !visited.insert(idx) {
            break;
        }
        path.push(idx);
        cursor = entries[idx]
            .parent_id
            .as_deref()
            .and_then(|parent| id_to_idx.get(parent).copied());
    }
    path.reverse();
    path
}

fn build_session(
    header: PiHeader,
    entries: &[RawEntry],
    max_events_bytes: u64,
) -> Result<ParsedSession, AdapterError> {
    let indices = active_branch_indices(entries);
    let mut state = SessionBuilder::new(&header, max_events_bytes);

    for idx in indices {
        let entry = &entries[idx];
        state.process_entry(&entry.record, idx)?;
    }

    // Apply session_info entries that carry no tree id (e.g. unlinked metadata lines).
    for entry in entries {
        if entry.id.is_none()
            && entry.record.get("type").and_then(Value::as_str) == Some("session_info")
            && let Some(name) = non_empty_str(entry.record.get("name"))
        {
            state.title = Some(name.to_owned());
        }
    }

    Ok(state.finish(header))
}

struct SessionBuilder {
    title: Option<String>,
    created_at: String,
    updated_at: String,
    active_model: Option<String>,
    models: Vec<String>,
    events: Vec<RawAdapterEvent>,
    call_tools: BTreeMap<String, String>,
    extracted_bytes: u64,
    max_events_bytes: u64,
}

impl SessionBuilder {
    fn new(header: &PiHeader, max_events_bytes: u64) -> Self {
        Self {
            title: None,
            created_at: header.timestamp.clone(),
            updated_at: header.timestamp.clone(),
            active_model: None,
            models: Vec::new(),
            events: Vec::new(),
            call_tools: BTreeMap::new(),
            extracted_bytes: 0,
            max_events_bytes,
        }
    }

    fn finish(self, header: PiHeader) -> ParsedSession {
        ParsedSession {
            header,
            title: self.title,
            created_at: self.created_at,
            updated_at: self.updated_at,
            models: self.models,
            events: self.events,
        }
    }

    fn push_event(&mut self, event: RawAdapterEvent) -> Result<(), AdapterError> {
        self.extracted_bytes = self
            .extracted_bytes
            .saturating_add(event_memory_bytes(&event));
        if self.extracted_bytes > self.max_events_bytes {
            return Err(AdapterError::OversizedRecord(format!(
                "Pi extracted events exceed {} byte limit",
                self.max_events_bytes
            )));
        }
        self.events.push(event);
        Ok(())
    }

    fn record_model(&mut self, model: String) {
        if !model.is_empty() && !self.models.iter().any(|existing| existing == &model) {
            self.models.push(model);
        }
    }

    fn record_ts(&mut self, ts: &str) {
        if !ts.is_empty() {
            if self.created_at.is_empty() {
                ts.clone_into(&mut self.created_at);
            }
            ts.clone_into(&mut self.updated_at);
        }
    }

    fn process_entry(
        &mut self,
        record: &Map<String, Value>,
        idx: usize,
    ) -> Result<(), AdapterError> {
        let entry_id =
            non_empty_str(record.get("id")).map_or_else(|| format!("entry-{idx}"), str::to_owned);
        let ts = non_empty_str(record.get("timestamp")).unwrap_or_default();
        self.record_ts(ts);

        match record.get("type").and_then(Value::as_str).unwrap_or("") {
            "session_info" => {
                if let Some(name) = non_empty_str(record.get("name")) {
                    self.title = Some(name.to_owned());
                }
            }
            "model_change" => {
                let model = format_model(
                    non_empty_str(record.get("provider")),
                    non_empty_str(record.get("modelId"))
                        .or_else(|| non_empty_str(record.get("model"))),
                );
                if let Some(model) = model {
                    self.active_model = Some(model.clone());
                    self.record_model(model);
                }
            }
            "compaction" => {
                let summary = non_empty_str(record.get("summary")).unwrap_or("compaction");
                self.push_event(base_event(
                    format!("pi:compaction:{entry_id}"),
                    ts,
                    Actor::System,
                    EventType::Compaction,
                    summary.to_owned(),
                ))?;
            }
            "branch_summary" => {
                if let Some(summary) = non_empty_str(record.get("summary")) {
                    self.push_event(base_event(
                        format!("pi:branch_summary:{entry_id}"),
                        ts,
                        Actor::System,
                        EventType::Compaction,
                        summary.to_owned(),
                    ))?;
                }
            }
            "message" => {
                if let Some(msg) = record.get("message").and_then(Value::as_object) {
                    self.process_message(msg, &entry_id, ts)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn process_message(
        &mut self,
        msg: &Map<String, Value>,
        entry_id: &str,
        ts: &str,
    ) -> Result<(), AdapterError> {
        let role = msg.get("role").and_then(Value::as_str).unwrap_or("");
        match role {
            "user" => {
                let text = extract_content_blocks(msg.get("content"));
                if !text.is_empty() {
                    self.push_event(base_event(
                        format!("pi:{entry_id}"),
                        ts,
                        Actor::User,
                        EventType::Message,
                        text,
                    ))?;
                }
            }
            "assistant" => self.process_assistant_message(msg, entry_id, ts)?,
            "toolResult" => self.process_tool_result(msg, entry_id, ts)?,
            "bashExecution" => self.process_bash_execution(msg, entry_id, ts)?,
            "custom" | "hookMessage" | "system" | "compactionSummary" | "branchSummary" => {
                let text = extract_content_blocks(msg.get("content"));
                if !text.is_empty() {
                    let event_type = if matches!(role, "compactionSummary" | "branchSummary") {
                        EventType::Compaction
                    } else {
                        EventType::Message
                    };
                    self.push_event(base_event(
                        format!("pi:{entry_id}"),
                        ts,
                        Actor::System,
                        event_type,
                        text,
                    ))?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn process_assistant_message(
        &mut self,
        msg: &Map<String, Value>,
        entry_id: &str,
        ts: &str,
    ) -> Result<(), AdapterError> {
        if let Some(model) = format_model(
            non_empty_str(msg.get("provider")),
            non_empty_str(msg.get("model")),
        )
        .or_else(|| self.active_model.clone())
        {
            self.record_model(model);
        }

        let mut remaining_tokens = extract_usage_tokens(msg.get("usage"));
        let mut pending_reasoning = collect_thinking(msg.get("content"));
        let mut emitted_any = false;

        match msg.get("content") {
            Some(Value::String(text)) if !text.is_empty() => {
                let mut ev = base_event(
                    format!("pi:{entry_id}"),
                    ts,
                    Actor::Assistant,
                    EventType::Message,
                    text.clone(),
                );
                ev.tokens = remaining_tokens.take();
                ev.reasoning = pending_reasoning.take();
                self.push_event(ev)?;
                emitted_any = true;
            }
            Some(Value::Array(blocks)) => {
                for (block_idx, block) in blocks.iter().enumerate() {
                    if let Some(obj) = block.as_object()
                        && self.process_assistant_block(
                            obj,
                            entry_id,
                            block_idx,
                            ts,
                            &mut remaining_tokens,
                            &mut pending_reasoning,
                        )?
                    {
                        emitted_any = true;
                    }
                }
            }
            _ => {}
        }

        if let Some(reasoning) = pending_reasoning.take() {
            let mut ev = base_event(
                format!("pi:{entry_id}:thinking"),
                ts,
                Actor::Assistant,
                EventType::Message,
                String::new(),
            );
            ev.tokens = remaining_tokens.take();
            ev.reasoning = Some(reasoning);
            self.push_event(ev)?;
            emitted_any = true;
        }

        let stop_reason = non_empty_str(msg.get("stopReason"));
        let error_message = non_empty_str(msg.get("errorMessage"));
        if matches!(stop_reason, Some("error" | "aborted")) || error_message.is_some() {
            let content = error_message.map_or_else(
                || format!("assistant stopped: {}", stop_reason.unwrap_or("error")),
                str::to_owned,
            );
            let mut ev = base_event(
                format!("pi:error:{entry_id}"),
                ts,
                Actor::Assistant,
                EventType::Error,
                content,
            );
            if !emitted_any {
                ev.tokens = remaining_tokens.take();
            }
            self.push_event(ev)?;
        }
        Ok(())
    }

    fn process_assistant_block(
        &mut self,
        obj: &Map<String, Value>,
        entry_id: &str,
        block_idx: usize,
        ts: &str,
        remaining_tokens: &mut Option<u64>,
        pending_reasoning: &mut Option<String>,
    ) -> Result<bool, AdapterError> {
        match obj.get("type").and_then(Value::as_str).unwrap_or("") {
            "text" => {
                if let Some(text) = obj.get("text").and_then(Value::as_str)
                    && !text.is_empty()
                {
                    let mut ev = base_event(
                        format!("pi:{entry_id}:{block_idx}"),
                        ts,
                        Actor::Assistant,
                        EventType::Message,
                        text.to_owned(),
                    );
                    ev.tokens = remaining_tokens.take();
                    ev.reasoning = pending_reasoning.take();
                    self.push_event(ev)?;
                    return Ok(true);
                }
                Ok(false)
            }
            "image" => {
                let mut ev = base_event(
                    format!("pi:{entry_id}:{block_idx}"),
                    ts,
                    Actor::Assistant,
                    EventType::Message,
                    format_image_placeholder(obj),
                );
                ev.tokens = remaining_tokens.take();
                ev.reasoning = pending_reasoning.take();
                self.push_event(ev)?;
                Ok(true)
            }
            "toolCall" => {
                if let Some(reasoning) = pending_reasoning.take() {
                    let mut r_ev = base_event(
                        format!("pi:{entry_id}:thinking"),
                        ts,
                        Actor::Assistant,
                        EventType::Message,
                        String::new(),
                    );
                    r_ev.tokens = remaining_tokens.take();
                    r_ev.reasoning = Some(reasoning);
                    self.push_event(r_ev)?;
                }
                let call_id = non_empty_str(obj.get("id"))
                    .map_or_else(|| format!("{entry_id}:tc:{block_idx}"), str::to_owned);
                let tool_name = non_empty_str(obj.get("name")).unwrap_or("tool").to_owned();
                let arguments = stringify_arguments(obj.get("arguments"));
                self.call_tools.insert(call_id.clone(), tool_name.clone());
                let mut ev = base_event(
                    format!("pi:tool:{call_id}"),
                    ts,
                    Actor::Assistant,
                    EventType::ToolCall,
                    arguments,
                );
                ev.tool_name = Some(tool_name);
                ev.tokens = remaining_tokens.take();
                self.push_event(ev)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn process_tool_result(
        &mut self,
        msg: &Map<String, Value>,
        entry_id: &str,
        ts: &str,
    ) -> Result<(), AdapterError> {
        let tool_call_id = non_empty_str(msg.get("toolCallId"));
        let tool_name = non_empty_str(msg.get("toolName"))
            .map(str::to_owned)
            .or_else(|| tool_call_id.and_then(|id| self.call_tools.get(id).cloned()));
        let is_error = msg.get("isError").and_then(Value::as_bool).unwrap_or(false);
        let explicit_exit = msg
            .get("exitCode")
            .or_else(|| msg.get("exit_code"))
            .or_else(|| msg.get("details").and_then(|d| d.get("exitCode")))
            .or_else(|| msg.get("details").and_then(|d| d.get("exit_code")))
            .and_then(numeric_exit_code);
        let exit_code = explicit_exit.or(Some(i32::from(is_error)));
        let event_type = if is_error || exit_code.is_some_and(|code| code != 0) {
            EventType::Error
        } else {
            EventType::ToolResult
        };
        let content = extract_content_blocks(msg.get("content"));
        let mut ev = base_event(
            format!("pi:res:{entry_id}"),
            ts,
            Actor::Tool,
            event_type,
            content,
        );
        ev.parent_span_id = tool_call_id.map(|id| format!("pi:tool:{id}"));
        ev.tool_name = tool_name;
        ev.exit_code = exit_code;
        ev.check_basis = if explicit_exit.is_some() {
            CheckBasis::ExitCode
        } else {
            CheckBasis::ToolStatus
        };
        self.push_event(ev)
    }

    fn process_bash_execution(
        &mut self,
        msg: &Map<String, Value>,
        entry_id: &str,
        ts: &str,
    ) -> Result<(), AdapterError> {
        let command = msg
            .get("command")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let output = msg
            .get("output")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let exit_code = msg.get("exitCode").and_then(numeric_exit_code);
        let cancelled = msg
            .get("cancelled")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let call_span = format!("pi:bash:{entry_id}");
        let mut call = base_event(
            call_span.clone(),
            ts,
            Actor::Assistant,
            EventType::ToolCall,
            command,
        );
        call.tool_name = Some("bash".to_owned());
        self.push_event(call)?;

        let event_type = if cancelled || exit_code.is_some_and(|code| code != 0) {
            EventType::Error
        } else {
            EventType::ToolResult
        };
        let mut result = base_event(
            format!("pi:bash-res:{entry_id}"),
            ts,
            Actor::Tool,
            event_type,
            output,
        );
        result.parent_span_id = Some(call_span);
        result.tool_name = Some("bash".to_owned());
        result.exit_code = exit_code;
        result.check_basis = if exit_code.is_some() {
            CheckBasis::ExitCode
        } else if cancelled {
            CheckBasis::ToolStatus
        } else {
            CheckBasis::Unknown
        };
        self.push_event(result)
    }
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
        source: "pi".to_owned(),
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

fn non_empty_str(val: Option<&Value>) -> Option<&str> {
    val.and_then(Value::as_str).filter(|s| !s.trim().is_empty())
}

fn format_model(provider: Option<&str>, model: Option<&str>) -> Option<String> {
    let model = model?;
    match provider {
        Some(provider) if !model.contains('/') => Some(format!("{provider}/{model}")),
        _ => Some(model.to_owned()),
    }
}

fn format_image_placeholder(obj: &Map<String, Value>) -> String {
    let mime = non_empty_str(obj.get("mimeType"))
        .or_else(|| non_empty_str(obj.get("mime_type")))
        .or_else(|| {
            obj.get("source")
                .and_then(|s| non_empty_str(s.get("media_type")))
        })
        .unwrap_or("unknown");
    format!("[image: {mime}]")
}

pub(super) fn extract_content_blocks(content: Option<&Value>) -> String {
    match content {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(blocks)) => {
            let mut parts = Vec::new();
            for block in blocks {
                match block {
                    Value::String(s) if !s.is_empty() => parts.push(s.clone()),
                    Value::Object(obj) => {
                        match obj.get("type").and_then(Value::as_str).unwrap_or("") {
                            "text" => {
                                if let Some(text) = obj.get("text").and_then(Value::as_str)
                                    && !text.is_empty()
                                {
                                    parts.push(text.to_owned());
                                }
                            }
                            "image" => parts.push(format_image_placeholder(obj)),
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
            parts.join("\n")
        }
        _ => String::new(),
    }
}

fn collect_thinking(content: Option<&Value>) -> Option<String> {
    let Value::Array(blocks) = content? else {
        return None;
    };
    let mut parts = Vec::new();
    for block in blocks {
        let Some(obj) = block.as_object() else {
            continue;
        };
        if obj.get("type").and_then(Value::as_str) != Some("thinking") {
            continue;
        }
        if obj.get("redacted").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        if let Some(thinking) = obj.get("thinking").and_then(Value::as_str)
            && !thinking.is_empty()
        {
            parts.push(thinking);
        }
    }
    (!parts.is_empty()).then(|| parts.join("\n"))
}

fn stringify_arguments(val: Option<&Value>) -> String {
    match val {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn extract_usage_tokens(usage: Option<&Value>) -> Option<u64> {
    let obj = usage?.as_object()?;
    if let Some(total) = obj.get("totalTokens").and_then(Value::as_u64) {
        return Some(total);
    }
    let mut sum: Option<u64> = None;
    for key in ["input", "output", "cacheRead", "cacheWrite"] {
        if let Some(count) = obj.get(key).and_then(Value::as_u64) {
            sum = Some(sum.unwrap_or(0).saturating_add(count));
        }
    }
    sum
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
