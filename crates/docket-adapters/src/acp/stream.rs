use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use docket_spec::{Actor, CheckBasis, EventType, HexDigest64};
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::{Map, Value};

use crate::codex::RolloutLimits;
use crate::{AdapterError, RawAdapterEvent, RawArtifactData, open_regular_source_file};

pub(crate) use super::capture::{AcpPeek, peek_acp_stream};
use super::capture::{Capture, read_line_bounded};
use super::discover::{file_mtime_iso, sanitize_cwd};
use super::extract::{
    MAX_TOOL_CONTENT_BYTES, certify_tool_update, collect_explicit_exit_codes, extract_content_text,
    extract_models_from_objects, extract_timestamp, extract_usage_tokens, format_tool_call_content,
    format_tool_update_content, has_meaningful_tool_output, is_tool_error_flag, non_blank,
    resolve_tool_name, truncate_utf8_bytes, unwrap_update_envelope,
};

const CALL_SPAN_NODE_OVERHEAD: u64 = 64;

pub(crate) struct ParsedAcpStream {
    pub(crate) raw_data: RawArtifactData,
    pub(crate) raw_sha256: HexDigest64,
    pub(crate) events: Vec<RawAdapterEvent>,
    pub(crate) title: Option<String>,
    pub(crate) cwd: Option<PathBuf>,
    pub(crate) models: Vec<String>,
    pub(crate) first_ts: Option<String>,
    pub(crate) last_ts: Option<String>,
    pub(crate) file_mtime: String,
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
    std::mem::size_of::<RawAdapterEvent>().saturating_add(heap) as u64
}

// Re-checks dispatch and correlation keys when a line contains duplicate JSON keys.
#[derive(Deserialize)]
struct AcpEnvelopeIdentity {
    #[serde(rename = "method")]
    _method: Option<IgnoredAny>,
    #[serde(rename = "params")]
    _params: Option<AcpParamsIdentity>,
    #[serde(rename = "update")]
    _update: Option<AcpUpdateIdentity>,
    #[serde(rename = "sessionUpdate")]
    _session_update: Option<IgnoredAny>,
    #[serde(rename = "toolCallId")]
    _tool_call_id: Option<IgnoredAny>,
}

#[derive(Deserialize)]
struct AcpParamsIdentity {
    #[serde(rename = "sessionId")]
    _session_id: Option<IgnoredAny>,
    #[serde(rename = "update")]
    _update: Option<AcpUpdateIdentity>,
    #[serde(rename = "sessionUpdate")]
    _session_update: Option<IgnoredAny>,
    #[serde(rename = "toolCallId")]
    _tool_call_id: Option<IgnoredAny>,
}

#[derive(Deserialize)]
struct AcpUpdateIdentity {
    #[serde(rename = "sessionUpdate")]
    _session_update: Option<IgnoredAny>,
    #[serde(rename = "toolCallId")]
    _tool_call_id: Option<IgnoredAny>,
    #[serde(rename = "status")]
    _status: Option<IgnoredAny>,
    #[serde(rename = "rawOutput")]
    _raw_output: Option<IgnoredAny>,
    #[serde(rename = "exitCode")]
    _exit_code_camel: Option<IgnoredAny>,
    #[serde(rename = "exit_code")]
    _exit_code_snake: Option<IgnoredAny>,
    #[serde(rename = "isError")]
    _is_error_camel: Option<IgnoredAny>,
    #[serde(rename = "is_error")]
    _is_error_snake: Option<IgnoredAny>,
}

#[derive(Default)]
struct CallSpans {
    map: BTreeMap<String, Option<(String, Option<String>)>>,
    bytes: u64,
    has_duplicates: bool,
}

impl CallSpans {
    fn insert(&mut self, call_id: String, span_id: String, tool_name: Option<String>) {
        use std::collections::btree_map::Entry;
        if call_id.trim().is_empty() {
            return;
        }
        match self.map.entry(call_id) {
            Entry::Vacant(slot) => {
                self.bytes = self
                    .bytes
                    .saturating_add(slot.key().len() as u64)
                    .saturating_add(span_id.len() as u64)
                    .saturating_add(tool_name.as_deref().map_or(0, str::len) as u64)
                    .saturating_add(CALL_SPAN_NODE_OVERHEAD);
                slot.insert(Some((span_id, tool_name)));
            }
            Entry::Occupied(mut slot) => {
                self.has_duplicates = true;
                if let Some((prior_span, prior_tool)) = slot.get_mut().take() {
                    self.bytes = self
                        .bytes
                        .saturating_sub(prior_span.len() as u64)
                        .saturating_sub(prior_tool.as_deref().map_or(0, str::len) as u64);
                }
            }
        }
    }

    fn get(&self, call_id: &str) -> Option<&(String, Option<String>)> {
        self.map.get(call_id)?.as_ref()
    }

    fn is_duplicated(&self, call_id: &str) -> bool {
        matches!(self.map.get(call_id), Some(None))
    }

    fn unlink_ambiguous_outputs(&self, events: &mut [RawAdapterEvent]) {
        if !self.has_duplicates {
            return;
        }
        for event in events {
            if let Some(parent) = event.parent_span_id.as_deref()
                && self.is_duplicated(parent)
            {
                event.parent_span_id = None;
                event.check_basis = CheckBasis::Ambiguous;
                event.exit_code = None;
            }
        }
    }
}

struct PendingUser {
    ts: String,
    text: String,
}

struct PendingAssistant {
    ts: String,
    content: String,
    reasoning: String,
}

struct StreamState<'a> {
    source: &'a str,
    limits: RolloutLimits,
    events: Vec<RawAdapterEvent>,
    call_spans: CallSpans,
    extracted_bytes: u64,
    pending_user: Option<PendingUser>,
    pending_assistant: Option<PendingAssistant>,
    title: Option<String>,
    cwd: Option<PathBuf>,
    models: Vec<String>,
    seen_models: BTreeSet<String>,
    first_ts: Option<String>,
    last_ts: Option<String>,
    ambiguous_identity: bool,
    seq_counter: usize,
}

impl<'a> StreamState<'a> {
    fn new(source: &'a str, limits: RolloutLimits) -> Self {
        Self {
            source,
            limits,
            events: Vec::new(),
            call_spans: CallSpans::default(),
            extracted_bytes: 0,
            pending_user: None,
            pending_assistant: None,
            title: None,
            cwd: None,
            models: Vec::new(),
            seen_models: BTreeSet::new(),
            first_ts: None,
            last_ts: None,
            ambiguous_identity: false,
            seq_counter: 0,
        }
    }

    fn pending_bytes(&self) -> u64 {
        let user_bytes = self.pending_user.as_ref().map_or(0, |u| {
            u.ts.len()
                .saturating_add(u.text.len())
                .saturating_add(std::mem::size_of::<RawAdapterEvent>()) as u64
        });
        let assistant_bytes = self.pending_assistant.as_ref().map_or(0, |a| {
            a.ts.len()
                .saturating_add(a.content.len())
                .saturating_add(a.reasoning.len())
                .saturating_add(std::mem::size_of::<RawAdapterEvent>()) as u64
        });
        user_bytes.saturating_add(assistant_bytes)
    }

    fn check_memory_budget(&self) -> Result<(), AdapterError> {
        let total = self
            .extracted_bytes
            .saturating_add(self.pending_bytes())
            .saturating_add(self.call_spans.bytes);
        if total > self.limits.max_extracted_events_bytes {
            return Err(AdapterError::OversizedRecord(format!(
                "ACP extracted events exceed {} byte limit",
                self.limits.max_extracted_events_bytes
            )));
        }
        Ok(())
    }

    fn push_event(&mut self, event: RawAdapterEvent) -> Result<(), AdapterError> {
        self.extracted_bytes = self
            .extracted_bytes
            .saturating_add(event_memory_bytes(&event));
        self.events.push(event);
        self.check_memory_budget()
    }

    fn next_seq(&mut self) -> usize {
        self.seq_counter = self.seq_counter.saturating_add(1);
        self.seq_counter
    }

    fn record_ts(&mut self, ts: &str) {
        if ts.is_empty() {
            return;
        }
        if self.first_ts.is_none() {
            self.first_ts = Some(ts.to_owned());
        }
        self.last_ts = Some(ts.to_owned());
    }

    fn record_model(&mut self, model: Option<&str>) {
        let Some(model) = model.map(str::trim).filter(|s| !s.is_empty()) else {
            return;
        };
        if self.seen_models.insert(model.to_owned()) {
            self.models.push(model.to_owned());
        }
    }

    fn flush_user(&mut self) -> Result<(), AdapterError> {
        let Some(pending) = self.pending_user.take() else {
            return Ok(());
        };
        if pending.text.is_empty() {
            return Ok(());
        }
        let seq = self.next_seq();
        self.push_event(RawAdapterEvent {
            span_id: format!("{}:user:{seq}", self.source),
            parent_span_id: None,
            ts: pending.ts,
            source: self.source.to_owned(),
            actor: Actor::User,
            event_type: EventType::Message,
            tool_name: None,
            exit_code: None,
            check_basis: CheckBasis::Unknown,
            tokens: None,
            duration_ms: None,
            raw_content: pending.text,
            reasoning: None,
        })
    }

    fn flush_assistant(&mut self) -> Result<(), AdapterError> {
        let Some(pending) = self.pending_assistant.take() else {
            return Ok(());
        };
        if pending.content.is_empty() && pending.reasoning.is_empty() {
            return Ok(());
        }
        let seq = self.next_seq();
        let reasoning = (!pending.reasoning.is_empty()).then_some(pending.reasoning);
        self.push_event(RawAdapterEvent {
            span_id: format!("{}:assistant:{seq}", self.source),
            parent_span_id: None,
            ts: pending.ts,
            source: self.source.to_owned(),
            actor: Actor::Assistant,
            event_type: EventType::Message,
            tool_name: None,
            exit_code: None,
            check_basis: CheckBasis::Unknown,
            tokens: None,
            duration_ms: None,
            raw_content: pending.content,
            reasoning,
        })
    }

    fn flush_all(&mut self) -> Result<(), AdapterError> {
        self.flush_user()?;
        self.flush_assistant()
    }

    fn handle_record(
        &mut self,
        record: &Map<String, Value>,
        unambiguous: bool,
    ) -> Result<(), AdapterError> {
        let Some((params, update)) = unwrap_update_envelope(record) else {
            return Ok(());
        };
        if self.cwd.is_none() {
            let raw_cwd = non_blank(update.get("cwd"))
                .or_else(|| params.and_then(|p| non_blank(p.get("cwd"))))
                .or_else(|| non_blank(record.get("cwd")));
            self.cwd = sanitize_cwd(raw_cwd);
        }
        let ts = extract_timestamp(record, params, update).unwrap_or_default();
        self.record_ts(&ts);
        extract_models_from_objects(record, params, update, |m| self.record_model(Some(m)));

        let Some(kind) = non_blank(update.get("sessionUpdate")) else {
            return Ok(());
        };
        match kind {
            "user_message_chunk" => self.handle_user_chunk(update, &ts),
            "agent_message_chunk" => self.handle_agent_message_chunk(update, &ts),
            "agent_thought_chunk" => self.handle_agent_thought_chunk(update, &ts),
            "tool_call" => self.handle_tool_call(update, &ts, unambiguous),
            "tool_call_update" => self.handle_tool_call_update(params, update, &ts, unambiguous),
            "plan" => self.handle_plan(update, &ts),
            "turn_completed" => self.handle_turn_completed(update, &ts),
            "session_info_update" => {
                if let Some(title) = non_blank(update.get("title")) {
                    self.title = Some(title.to_owned());
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn handle_user_chunk(
        &mut self,
        update: &Map<String, Value>,
        ts: &str,
    ) -> Result<(), AdapterError> {
        let text = extract_content_text(update.get("content"), "");
        if text.is_empty() {
            return Ok(());
        }
        self.flush_assistant()?;
        match &mut self.pending_user {
            Some(pending) => {
                if pending.ts.is_empty() && !ts.is_empty() {
                    ts.clone_into(&mut pending.ts);
                }
                pending.text.push_str(&text);
            }
            None => {
                self.pending_user = Some(PendingUser {
                    ts: ts.to_owned(),
                    text,
                });
            }
        }
        self.check_memory_budget()
    }

    fn handle_agent_thought_chunk(
        &mut self,
        update: &Map<String, Value>,
        ts: &str,
    ) -> Result<(), AdapterError> {
        let text = extract_content_text(update.get("content"), "");
        if text.is_empty() {
            return Ok(());
        }
        self.flush_user()?;
        if self
            .pending_assistant
            .as_ref()
            .is_some_and(|pending| !pending.content.is_empty())
        {
            self.flush_assistant()?;
        }
        match &mut self.pending_assistant {
            Some(pending) => {
                if pending.ts.is_empty() && !ts.is_empty() {
                    ts.clone_into(&mut pending.ts);
                }
                pending.reasoning.push_str(&text);
            }
            None => {
                self.pending_assistant = Some(PendingAssistant {
                    ts: ts.to_owned(),
                    content: String::new(),
                    reasoning: text,
                });
            }
        }
        self.check_memory_budget()
    }

    fn handle_agent_message_chunk(
        &mut self,
        update: &Map<String, Value>,
        ts: &str,
    ) -> Result<(), AdapterError> {
        let text = extract_content_text(update.get("content"), "");
        if text.is_empty() {
            return Ok(());
        }
        self.flush_user()?;
        match &mut self.pending_assistant {
            Some(pending) => {
                if pending.ts.is_empty() && !ts.is_empty() {
                    ts.clone_into(&mut pending.ts);
                }
                pending.content.push_str(&text);
            }
            None => {
                self.pending_assistant = Some(PendingAssistant {
                    ts: ts.to_owned(),
                    content: text,
                    reasoning: String::new(),
                });
            }
        }
        self.check_memory_budget()
    }

    fn handle_tool_call(
        &mut self,
        update: &Map<String, Value>,
        ts: &str,
        unambiguous: bool,
    ) -> Result<(), AdapterError> {
        self.flush_all()?;
        let seq = self.next_seq();
        let call_id = non_blank(update.get("toolCallId"))
            .or_else(|| non_blank(update.get("tool_call_id")))
            .or_else(|| non_blank(update.get("id")));
        let span_id = call_id.map_or_else(|| format!("{}:tool:{seq}", self.source), str::to_owned);
        let tool_name = resolve_tool_name(update);
        if let Some(id) = call_id {
            self.call_spans
                .insert(id.to_owned(), span_id.clone(), Some(tool_name.clone()));
        }
        let raw_content = format_tool_call_content(update);
        let check_basis = if unambiguous {
            CheckBasis::Unknown
        } else {
            CheckBasis::Ambiguous
        };
        self.push_event(RawAdapterEvent {
            span_id,
            parent_span_id: None,
            ts: ts.to_owned(),
            source: self.source.to_owned(),
            actor: Actor::Assistant,
            event_type: EventType::ToolCall,
            tool_name: Some(tool_name),
            exit_code: None,
            check_basis,
            tokens: None,
            duration_ms: None,
            raw_content,
            reasoning: None,
        })
    }

    fn handle_tool_call_update(
        &mut self,
        params: Option<&Map<String, Value>>,
        update: &Map<String, Value>,
        ts: &str,
        unambiguous: bool,
    ) -> Result<(), AdapterError> {
        let status = non_blank(update.get("status"));
        let explicit_codes = collect_explicit_exit_codes(params, update);
        let is_error_true = is_tool_error_flag(update);
        let has_payload = has_meaningful_tool_output(update);
        let is_intermediate = matches!(status, Some("pending" | "in_progress"));
        if is_intermediate && explicit_codes.is_empty() && !is_error_true {
            return Ok(());
        }
        if status.is_none() && explicit_codes.is_empty() && !is_error_true && !has_payload {
            return Ok(());
        }

        self.flush_all()?;
        let seq = self.next_seq();
        let call_id = non_blank(update.get("toolCallId"))
            .or_else(|| non_blank(update.get("tool_call_id")))
            .or_else(|| non_blank(update.get("id")));
        let linked = call_id.and_then(|id| self.call_spans.get(id).cloned());
        let duplicated_call = call_id.is_some_and(|id| self.call_spans.is_duplicated(id));
        let (parent_span_id, tool_name) = match linked {
            Some((span, tool)) => (Some(span), tool),
            None => (
                call_id.filter(|_| !duplicated_call).map(str::to_owned),
                None,
            ),
        };
        let suffix = call_id.map_or_else(|| seq.to_string(), |id| format!("{id}:{seq}"));

        let status_failed =
            matches!(status, Some("failed" | "error" | "cancelled")) || is_error_true;
        let status_terminal = matches!(
            status,
            Some("completed" | "success" | "failed" | "error" | "cancelled")
        ) || is_error_true;

        let (check_basis, exit_code, event_type) = certify_tool_update(
            unambiguous && !duplicated_call,
            &explicit_codes,
            status,
            status_failed,
            status_terminal,
        );

        let raw_content = format_tool_update_content(update);
        self.push_event(RawAdapterEvent {
            span_id: format!("{}:res:{suffix}", self.source),
            parent_span_id,
            ts: ts.to_owned(),
            source: self.source.to_owned(),
            actor: Actor::Tool,
            event_type,
            tool_name,
            exit_code,
            check_basis,
            tokens: None,
            duration_ms: update
                .get("durationMs")
                .or_else(|| update.get("duration_ms"))
                .and_then(Value::as_u64),
            raw_content,
            reasoning: None,
        })
    }

    fn handle_plan(&mut self, update: &Map<String, Value>, ts: &str) -> Result<(), AdapterError> {
        if let Some(title) = non_blank(update.get("title"))
            && self.title.is_none()
        {
            self.title = Some(title.to_owned());
        }
        let Some(entries) = update.get("entries").and_then(Value::as_array) else {
            return Ok(());
        };
        let lines: Vec<String> = entries
            .iter()
            .filter_map(|entry| {
                let text =
                    non_blank(entry.get("content")).or_else(|| non_blank(entry.get("title")))?;
                let status = non_blank(entry.get("status"));
                Some(match status {
                    Some(st) => format!("[{st}] {text}"),
                    None => text.to_owned(),
                })
            })
            .collect();
        if lines.is_empty() {
            return Ok(());
        }
        self.flush_all()?;
        let seq = self.next_seq();
        self.push_event(RawAdapterEvent {
            span_id: format!("{}:plan:{seq}", self.source),
            parent_span_id: None,
            ts: ts.to_owned(),
            source: self.source.to_owned(),
            actor: Actor::System,
            event_type: EventType::Message,
            tool_name: None,
            exit_code: None,
            check_basis: CheckBasis::Unknown,
            tokens: None,
            duration_ms: None,
            raw_content: truncate_utf8_bytes(lines.join("\n"), MAX_TOOL_CONTENT_BYTES),
            reasoning: None,
        })
    }

    fn handle_turn_completed(
        &mut self,
        update: &Map<String, Value>,
        ts: &str,
    ) -> Result<(), AdapterError> {
        self.flush_all()?;
        if let Some(title) = non_blank(update.get("title"))
            && self.title.is_none()
        {
            self.title = Some(title.to_owned());
        }
        if let Some(tokens) = extract_usage_tokens(update.get("usage"))
            && let Some(last) = self
                .events
                .iter_mut()
                .rev()
                .find(|ev| ev.actor == Actor::Assistant && ev.event_type == EventType::Message)
            && last.tokens.is_none()
        {
            last.tokens = Some(tokens);
        }
        if let Some(err) = update.get("error").filter(|v| !v.is_null()) {
            let content = match err {
                Value::String(s) if !s.trim().is_empty() => s.clone(),
                Value::Object(obj) => non_blank(obj.get("message")).map_or_else(
                    || serde_json::to_string(err).unwrap_or_default(),
                    str::to_owned,
                ),
                _ => serde_json::to_string(err).unwrap_or_default(),
            };
            if !content.trim().is_empty() {
                let seq = self.next_seq();
                self.push_event(RawAdapterEvent {
                    span_id: format!("{}:turn_error:{seq}", self.source),
                    parent_span_id: None,
                    ts: ts.to_owned(),
                    source: self.source.to_owned(),
                    actor: Actor::System,
                    event_type: EventType::Error,
                    tool_name: None,
                    exit_code: None,
                    check_basis: CheckBasis::Unknown,
                    tokens: None,
                    duration_ms: None,
                    raw_content: truncate_utf8_bytes(content, MAX_TOOL_CONTENT_BYTES),
                    reasoning: None,
                })?;
            }
        }
        Ok(())
    }
}

fn parse_stream_reader(
    reader: impl Read,
    source: &str,
    limits: RolloutLimits,
) -> Result<StreamState<'_>, AdapterError> {
    let mut reader = BufReader::new(reader.take(limits.max_stream_bytes.saturating_add(1)));
    let mut state = StreamState::new(source, limits);
    let mut stream_bytes = 0u64;
    let mut line = Vec::new();
    let mut line_number = 0usize;
    let mut valid_lines = 0usize;
    let mut invalid = None;

    loop {
        let n = read_line_bounded(&mut reader, &mut line, limits.max_line_bytes)?;
        if n == 0 {
            break;
        }
        stream_bytes = stream_bytes.saturating_add(n as u64);
        if stream_bytes > limits.max_stream_bytes {
            return Err(AdapterError::OversizedRecord(format!(
                "ACP stream exceeds {} byte stream cap",
                limits.max_stream_bytes
            )));
        }
        line_number += 1;
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        if let Some(index) = invalid {
            return Err(AdapterError::MalformedRecord(format!(
                "invalid ACP jsonl at line {index}"
            )));
        }
        match serde_json::from_slice::<Value>(&line) {
            Ok(Value::Object(record)) => {
                valid_lines += 1;
                let unambiguous = crate::unique_keys::unambiguous(&line);
                if !unambiguous && serde_json::from_slice::<AcpEnvelopeIdentity>(&line).is_err() {
                    state.ambiguous_identity = true;
                }
                state.handle_record(&record, unambiguous)?;
            }
            Ok(_) => {
                valid_lines += 1;
            }
            Err(_) => {
                invalid = Some(line_number);
            }
        }
    }
    if let Some(index) = invalid
        && valid_lines == 0
    {
        return Err(AdapterError::MalformedRecord(format!(
            "invalid ACP jsonl at line {index}"
        )));
    }
    state.flush_all()?;
    state.call_spans.unlink_ambiguous_outputs(&mut state.events);
    if state.ambiguous_identity {
        for event in &mut state.events {
            event.check_basis = CheckBasis::Ambiguous;
            event.exit_code = None;
        }
    }
    Ok(state)
}

/// Streams, validates, hashes, and extracts events from an ACP JSONL file with strict bounds.
pub(crate) fn load_acp_stream(
    path: &Path,
    source: &str,
    limits: RolloutLimits,
) -> Result<ParsedAcpStream, AdapterError> {
    let source_error = |e| AdapterError::SourceIo(format!("open ACP stream failed: {e}"));
    let (file, len) = open_regular_source_file(path).map_err(source_error)?;
    if len > limits.max_raw_bytes {
        return Err(AdapterError::OversizedRecord(format!(
            "raw ACP stream exceeds {} byte limit",
            limits.max_raw_bytes
        )));
    }
    let file_mtime = file_mtime_iso(&file);
    let mut capture = Capture::new(file, len, limits);
    let state = match parse_stream_reader(&mut capture, source, limits) {
        Ok(parsed) => parsed,
        Err(_) if capture.oversized => {
            return Err(AdapterError::OversizedRecord(format!(
                "raw ACP stream exceeds {} byte limit",
                limits.max_raw_bytes
            )));
        }
        Err(err) => return Err(err),
    };
    capture.drain_remaining()?;
    let (raw_data, raw_sha256) = capture.finish()?;
    Ok(ParsedAcpStream {
        raw_data,
        raw_sha256,
        events: state.events,
        title: state.title,
        cwd: state.cwd,
        models: state.models,
        first_ts: state.first_ts,
        last_ts: state.last_ts,
        file_mtime,
    })
}
