use std::collections::BTreeMap;
use std::io::{BufReader, Read};

use docket_spec::{Actor, CheckBasis, EventType};
use serde_json::Value;

use super::entry::{
    AssistantBlock, AssistantMessage, BashExecutionMessage, DiscoveryEntry, ExitCodeState,
    ParsedEntry, ParsedEntryKind, ParsedMessage, PiHeader, ToolResultMessage,
    active_branch_indices, discovery_entry_memory_bytes, parse_discovery_record,
    parse_entry_record, parse_header_obj, parsed_entry_memory_bytes, read_line_bounded,
};
use docket_pipeline::RolloutLimits;
use docket_pipeline::hash::truncate_chars;
use docket_pipeline::{AdapterError, RawAdapterEvent};

#[derive(Debug)]
pub(super) struct ParsedSession {
    pub(super) header: PiHeader,
    pub(super) title: Option<String>,
    pub(super) created_at: String,
    pub(super) updated_at: String,
    pub(super) models: Vec<String>,
    pub(super) events: Vec<RawAdapterEvent>,
}

#[derive(Debug)]
pub(super) struct DiscoveredSummary {
    pub(super) header: PiHeader,
    pub(super) title: String,
    pub(super) updated_at: String,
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
    let mut entries: Vec<ParsedEntry> = Vec::new();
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

        let unambiguous = docket_pipeline::unique_keys::unambiguous(&line);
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

        let entry = parse_entry_record(&record, unambiguous);
        drop(record);

        retained_bytes = retained_bytes.saturating_add(parsed_entry_memory_bytes(&entry));
        if retained_bytes > limits.max_extracted_events_bytes {
            return Err(AdapterError::OversizedRecord(format!(
                "Pi session retained entries exceed {} byte limit",
                limits.max_extracted_events_bytes
            )));
        }
        entries.push(entry);
    }

    let header =
        header.ok_or_else(|| AdapterError::MalformedRecord("empty Pi session file".to_owned()))?;
    build_session(header, &entries, limits.max_extracted_events_bytes)
}

pub(super) fn discover_stream(
    reader: impl Read,
    limits: RolloutLimits,
) -> Option<DiscoveredSummary> {
    let mut reader = BufReader::new(reader.take(limits.max_stream_bytes.saturating_add(1)));
    let mut line = Vec::new();
    let mut header: Option<PiHeader> = None;
    let mut entries: Vec<DiscoveryEntry> = Vec::new();
    let mut stream_bytes = 0u64;
    let mut retained_bytes = 0u64;

    loop {
        let n = read_line_bounded(&mut reader, &mut line, limits.max_line_bytes).ok()?;
        if n == 0 {
            break;
        }
        stream_bytes = stream_bytes.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if stream_bytes > limits.max_stream_bytes {
            return None;
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let Ok(Value::Object(record)) = serde_json::from_slice::<Value>(&line) else {
            header.as_ref()?;
            continue;
        };
        if header.is_none() {
            header = Some(parse_header_obj(&record)?);
            continue;
        }
        if record.get("type").and_then(Value::as_str) == Some("session") {
            continue;
        }

        let entry = parse_discovery_record(&record);
        drop(record);

        retained_bytes = retained_bytes.saturating_add(discovery_entry_memory_bytes(&entry));
        if retained_bytes > limits.max_extracted_events_bytes {
            return None;
        }
        entries.push(entry);
    }

    let header = header?;
    let indices = active_branch_indices(
        &entries,
        |entry| entry.id.as_deref(),
        |entry| entry.parent_id.as_deref(),
    );
    let mut updated_at = header.timestamp.clone();
    let mut latest_title: Option<String> = None;
    let mut first_user: Option<String> = None;

    for idx in indices {
        let entry = &entries[idx];
        if !entry.timestamp.is_empty() {
            updated_at.clone_from(&entry.timestamp);
        }
        if let Some(name) = &entry.session_info_name {
            latest_title = Some(name.clone());
        }
        if first_user.is_none()
            && let Some(snippet) = &entry.user_snippet
        {
            first_user = Some(snippet.clone());
        }
    }

    for entry in &entries {
        if entry.id.is_none()
            && let Some(name) = &entry.session_info_name
        {
            latest_title = Some(name.clone());
        }
    }

    let title = latest_title
        .filter(|t| !t.trim().is_empty())
        .or(first_user)
        .unwrap_or_else(|| header.id.clone());

    Some(DiscoveredSummary {
        header,
        title: truncate_chars(title.trim(), 200),
        updated_at,
    })
}

fn build_session(
    header: PiHeader,
    entries: &[ParsedEntry],
    max_events_bytes: u64,
) -> Result<ParsedSession, AdapterError> {
    let indices = active_branch_indices(
        entries,
        |entry| entry.id.as_deref(),
        |entry| entry.parent_id.as_deref(),
    );
    let mut state = SessionBuilder::new(&header, max_events_bytes);

    for idx in indices {
        state.process_entry(&entries[idx], idx)?;
    }

    // Apply session_info entries that carry no tree id (e.g. unlinked metadata lines).
    for entry in entries {
        if entry.id.is_none()
            && let ParsedEntryKind::SessionInfo { name: Some(name) } = &entry.kind
        {
            state.title = Some(name.clone());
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

    fn process_entry(&mut self, entry: &ParsedEntry, idx: usize) -> Result<(), AdapterError> {
        let entry_id = entry.id.clone().unwrap_or_else(|| format!("entry-{idx}"));
        let ts = entry.timestamp.as_str();
        self.record_ts(ts);

        match &entry.kind {
            ParsedEntryKind::SessionInfo { name } => {
                if let Some(name) = name {
                    self.title = Some(name.clone());
                }
            }
            ParsedEntryKind::ModelChange { model } => {
                if let Some(model) = model {
                    self.active_model = Some(model.clone());
                    self.record_model(model.clone());
                }
            }
            ParsedEntryKind::Compaction { summary } => {
                self.push_event(base_event(
                    format!("pi:compaction:{entry_id}"),
                    ts,
                    Actor::System,
                    EventType::Compaction,
                    summary.clone(),
                ))?;
            }
            ParsedEntryKind::BranchSummary { summary } => {
                if let Some(summary) = summary {
                    self.push_event(base_event(
                        format!("pi:branch_summary:{entry_id}"),
                        ts,
                        Actor::System,
                        EventType::Compaction,
                        summary.clone(),
                    ))?;
                }
            }
            ParsedEntryKind::Message(msg) => self.process_message(msg, &entry_id, ts)?,
            ParsedEntryKind::Other => {}
        }
        Ok(())
    }

    fn process_message(
        &mut self,
        msg: &ParsedMessage,
        entry_id: &str,
        ts: &str,
    ) -> Result<(), AdapterError> {
        match msg {
            ParsedMessage::User { content } => {
                if !content.is_empty() {
                    self.push_event(base_event(
                        format!("pi:{entry_id}"),
                        ts,
                        Actor::User,
                        EventType::Message,
                        content.clone(),
                    ))?;
                }
            }
            ParsedMessage::Assistant(assistant) => {
                self.process_assistant_message(assistant, entry_id, ts)?;
            }
            ParsedMessage::ToolResult(res) => self.process_tool_result(res, entry_id, ts)?,
            ParsedMessage::BashExecution(bash) => {
                self.process_bash_execution(bash, entry_id, ts)?;
            }
            ParsedMessage::System {
                is_compaction,
                content,
            } => {
                if !content.is_empty() {
                    let event_type = if *is_compaction {
                        EventType::Compaction
                    } else {
                        EventType::Message
                    };
                    self.push_event(base_event(
                        format!("pi:{entry_id}"),
                        ts,
                        Actor::System,
                        event_type,
                        content.clone(),
                    ))?;
                }
            }
        }
        Ok(())
    }

    fn process_assistant_message(
        &mut self,
        msg: &AssistantMessage,
        entry_id: &str,
        ts: &str,
    ) -> Result<(), AdapterError> {
        if let Some(model) = msg.model.clone().or_else(|| self.active_model.clone()) {
            self.record_model(model);
        }

        let mut remaining_tokens = msg.tokens;
        let mut pending_reasoning = msg.reasoning.clone();
        let mut emitted_any = false;

        for block in &msg.blocks {
            self.process_assistant_block(
                block,
                entry_id,
                ts,
                &mut remaining_tokens,
                &mut pending_reasoning,
            )?;
            emitted_any = true;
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

        if matches!(msg.stop_reason.as_deref(), Some("error" | "aborted"))
            || msg.error_message.is_some()
        {
            let content = msg.error_message.clone().unwrap_or_else(|| {
                format!(
                    "assistant stopped: {}",
                    msg.stop_reason.as_deref().unwrap_or("error")
                )
            });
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
        block: &AssistantBlock,
        entry_id: &str,
        ts: &str,
        remaining_tokens: &mut Option<u64>,
        pending_reasoning: &mut Option<String>,
    ) -> Result<(), AdapterError> {
        match block {
            AssistantBlock::StringContent(text) => {
                let mut ev = base_event(
                    format!("pi:{entry_id}"),
                    ts,
                    Actor::Assistant,
                    EventType::Message,
                    text.clone(),
                );
                ev.tokens = remaining_tokens.take();
                ev.reasoning = pending_reasoning.take();
                self.push_event(ev)
            }
            AssistantBlock::Text { block_idx, text } => {
                let mut ev = base_event(
                    format!("pi:{entry_id}:{block_idx}"),
                    ts,
                    Actor::Assistant,
                    EventType::Message,
                    text.clone(),
                );
                ev.tokens = remaining_tokens.take();
                ev.reasoning = pending_reasoning.take();
                self.push_event(ev)
            }
            AssistantBlock::Image {
                block_idx,
                placeholder,
            } => {
                let mut ev = base_event(
                    format!("pi:{entry_id}:{block_idx}"),
                    ts,
                    Actor::Assistant,
                    EventType::Message,
                    placeholder.clone(),
                );
                ev.tokens = remaining_tokens.take();
                ev.reasoning = pending_reasoning.take();
                self.push_event(ev)
            }
            AssistantBlock::ToolCall {
                block_idx,
                call_id,
                tool_name,
                arguments,
                ambiguous,
            } => {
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
                let resolved_call_id = call_id
                    .clone()
                    .unwrap_or_else(|| format!("{entry_id}:tc:{block_idx}"));
                self.call_tools
                    .insert(resolved_call_id.clone(), tool_name.clone());
                let mut ev = base_event(
                    format!("pi:tool:{resolved_call_id}"),
                    ts,
                    Actor::Assistant,
                    EventType::ToolCall,
                    arguments.clone(),
                );
                ev.tool_name = Some(tool_name.clone());
                ev.tokens = remaining_tokens.take();
                if *ambiguous {
                    ev.check_basis = CheckBasis::Ambiguous;
                }
                self.push_event(ev)
            }
        }
    }

    fn process_tool_result(
        &mut self,
        msg: &ToolResultMessage,
        entry_id: &str,
        ts: &str,
    ) -> Result<(), AdapterError> {
        let tool_call_id = msg.tool_call_id.as_deref();
        let resolved_tool = msg
            .tool_name
            .clone()
            .or_else(|| tool_call_id.and_then(|id| self.call_tools.get(id).cloned()));
        let (event_type, exit_code, check_basis) =
            classify_tool_outcome(msg.is_error, msg.exit_state, msg.ambiguous);

        let mut ev = base_event(
            format!("pi:res:{entry_id}"),
            ts,
            Actor::Tool,
            event_type,
            msg.content.clone(),
        );
        ev.parent_span_id = tool_call_id.map(|id| format!("pi:tool:{id}"));
        ev.tool_name = resolved_tool;
        ev.exit_code = exit_code;
        ev.check_basis = check_basis;
        self.push_event(ev)
    }

    fn process_bash_execution(
        &mut self,
        msg: &BashExecutionMessage,
        entry_id: &str,
        ts: &str,
    ) -> Result<(), AdapterError> {
        let call_span = format!("pi:bash:{entry_id}");
        let mut call = base_event(
            call_span.clone(),
            ts,
            Actor::Assistant,
            EventType::ToolCall,
            msg.command.clone(),
        );
        call.tool_name = Some("bash".to_owned());
        if msg.ambiguous {
            call.check_basis = CheckBasis::Ambiguous;
        }
        self.push_event(call)?;

        let (event_type, exit_code, check_basis) =
            classify_tool_outcome(msg.cancelled, msg.exit_state, msg.ambiguous);
        let mut result = base_event(
            format!("pi:bash-res:{entry_id}"),
            ts,
            Actor::Tool,
            event_type,
            msg.output.clone(),
        );
        result.parent_span_id = Some(call_span);
        result.tool_name = Some("bash".to_owned());
        result.exit_code = exit_code;
        result.check_basis = check_basis;
        self.push_event(result)
    }
}

fn classify_tool_outcome(
    flagged_error: bool,
    exit_state: ExitCodeState,
    ambiguous: bool,
) -> (EventType, Option<i32>, CheckBasis) {
    if ambiguous {
        let is_err = flagged_error
            || matches!(
                exit_state,
                ExitCodeState::Explicit(code) if code != 0
            )
            || matches!(exit_state, ExitCodeState::Conflict { any_nonzero: true });
        let event_type = if is_err {
            EventType::Error
        } else {
            EventType::ToolResult
        };
        return (event_type, None, CheckBasis::Ambiguous);
    }

    match exit_state {
        ExitCodeState::Conflict { any_nonzero } => {
            let event_type = if flagged_error || any_nonzero {
                EventType::Error
            } else {
                EventType::ToolResult
            };
            (event_type, None, CheckBasis::Ambiguous)
        }
        ExitCodeState::Explicit(0) if flagged_error => {
            (EventType::Error, None, CheckBasis::Ambiguous)
        }
        ExitCodeState::Explicit(code) => {
            let event_type = if code != 0 {
                EventType::Error
            } else {
                EventType::ToolResult
            };
            (event_type, Some(code), CheckBasis::ExitCode)
        }
        ExitCodeState::None if flagged_error => (EventType::Error, None, CheckBasis::ToolStatus),
        ExitCodeState::None => (EventType::ToolResult, None, CheckBasis::Unknown),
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
