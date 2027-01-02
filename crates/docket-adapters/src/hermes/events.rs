use std::collections::BTreeMap;

use docket_spec::{Actor, CheckBasis, EventType, OutcomeOrigin};
use serde_json::{Map, Value};

use super::{HermesMessageRow, HermesSessionRow, LoadedHermes, SOURCE, non_empty};
use docket_pipeline::{
    AdapterError, DEFAULT_MAX_EXTRACTED_EVENTS_BYTES, RawAdapterEvent, numeric_exit_code,
    outcome_from_events,
};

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
    ambiguous: bool,
}

fn parse_tool_calls(raw: &str, msg_id: i64) -> Vec<ParsedToolCall> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let ambiguous = !docket_pipeline::unique_keys::unambiguous(trimmed.as_bytes());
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
            ambiguous,
        });
    }
    parsed
}

#[derive(Clone, Copy)]
enum ExitCodeState {
    None,
    Explicit(i32),
    Conflict { any_nonzero: bool },
}

fn extract_content_exit(obj: &Map<String, Value>) -> ExitCodeState {
    let mut present = Vec::new();
    for key in ["exit_code", "exitCode"] {
        if let Some(val) = obj.get(key) {
            present.push(val);
        }
    }
    if present.is_empty() {
        return ExitCodeState::None;
    }

    let mut agreed: Option<i32> = None;
    let mut conflict = false;
    let mut any_nonzero = false;
    let mut any_non_null = false;

    for val in &present {
        if val.is_null() {
            continue;
        }
        any_non_null = true;
        if let Some(code) = numeric_exit_code(val) {
            if code != 0 {
                any_nonzero = true;
            }
            if let Some(prev) = agreed {
                if prev != code {
                    conflict = true;
                }
            } else {
                agreed = Some(code);
            }
        } else {
            conflict = true;
        }
    }

    if !any_non_null {
        return ExitCodeState::None;
    }
    if present.iter().any(|v| v.is_null()) {
        conflict = true;
    }
    if conflict {
        ExitCodeState::Conflict { any_nonzero }
    } else if let Some(code) = agreed {
        ExitCodeState::Explicit(code)
    } else {
        ExitCodeState::None
    }
}

/// Inspects free-form Hermes tool output text for display/error heuristics.
/// Because `messages.content` is untrusted free-form output text rather than a
/// structured process exit field, it NEVER emits `CheckBasis::ExitCode`.
fn inspect_tool_result_content(content: &str) -> (EventType, Option<i32>, CheckBasis) {
    let trimmed = content.trim();
    if trimmed.starts_with('{')
        && let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed)
    {
        if !docket_pipeline::unique_keys::unambiguous(trimmed.as_bytes()) {
            return (EventType::ToolResult, None, CheckBasis::Ambiguous);
        }
        return inspect_tool_result_obj(&obj);
    }
    (EventType::ToolResult, None, CheckBasis::Unknown)
}

fn inspect_tool_result_obj(obj: &Map<String, Value>) -> (EventType, Option<i32>, CheckBasis) {
    let exit_state = extract_content_exit(obj);
    let flagged_error = obj.get("is_error").and_then(Value::as_bool) == Some(true)
        || obj.get("isError").and_then(Value::as_bool) == Some(true)
        || obj.get("error").is_some_and(|v| {
            v.as_bool() == Some(true)
                || v.as_str().is_some_and(|s| !s.trim().is_empty())
                || v.is_object()
        });
    match exit_state {
        ExitCodeState::Conflict { any_nonzero } => {
            let kind = if flagged_error || any_nonzero {
                EventType::Error
            } else {
                EventType::ToolResult
            };
            (kind, None, CheckBasis::Ambiguous)
        }
        ExitCodeState::Explicit(0) if flagged_error => {
            (EventType::Error, None, CheckBasis::Ambiguous)
        }
        ExitCodeState::Explicit(code) => {
            let kind = if code != 0 {
                EventType::Error
            } else {
                EventType::ToolResult
            };
            (kind, Some(code), CheckBasis::OutputText)
        }
        ExitCodeState::None if flagged_error => (EventType::Error, None, CheckBasis::Unknown),
        ExitCodeState::None => (EventType::ToolResult, None, CheckBasis::Unknown),
    }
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
            if call.ambiguous {
                ev.check_basis = CheckBasis::Ambiguous;
            }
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
        let (event_type, exit_code, check_basis) = inspect_tool_result_content(&msg.content);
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

pub(super) fn build_events(loaded: &LoadedHermes) -> Result<Vec<RawAdapterEvent>, AdapterError> {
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

pub(super) fn derive_outcome(
    end_reason: Option<&str>,
    events: &[RawAdapterEvent],
) -> (String, OutcomeOrigin) {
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
