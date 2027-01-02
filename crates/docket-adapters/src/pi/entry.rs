use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead};
use std::path::PathBuf;

use serde_json::{Map, Value};

use docket_pipeline::hash::truncate_chars;
use docket_pipeline::{AdapterError, numeric_exit_code};

#[derive(Debug, Clone)]
pub(super) struct PiHeader {
    pub(super) id: String,
    pub(super) timestamp: String,
    pub(super) cwd: Option<PathBuf>,
    pub(super) parent_session: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ExitCodeState {
    None,
    Explicit(i32),
    Conflict { any_nonzero: bool },
}

#[derive(Debug)]
pub(super) struct ParsedEntry {
    pub(super) id: Option<String>,
    pub(super) parent_id: Option<String>,
    pub(super) timestamp: String,
    pub(super) kind: ParsedEntryKind,
}

#[derive(Debug)]
pub(super) enum ParsedEntryKind {
    SessionInfo { name: Option<String> },
    ModelChange { model: Option<String> },
    Compaction { summary: String },
    BranchSummary { summary: Option<String> },
    Message(ParsedMessage),
    Other,
}

#[derive(Debug)]
pub(super) enum ParsedMessage {
    User {
        content: String,
    },
    Assistant(Box<AssistantMessage>),
    ToolResult(ToolResultMessage),
    BashExecution(BashExecutionMessage),
    System {
        is_compaction: bool,
        content: String,
    },
}

#[derive(Debug)]
pub(super) struct ToolResultMessage {
    pub(super) tool_call_id: Option<String>,
    pub(super) tool_name: Option<String>,
    pub(super) is_error: bool,
    pub(super) exit_state: ExitCodeState,
    pub(super) ambiguous: bool,
    pub(super) content: String,
}

#[derive(Debug)]
pub(super) struct BashExecutionMessage {
    pub(super) command: String,
    pub(super) output: String,
    pub(super) exit_state: ExitCodeState,
    pub(super) cancelled: bool,
    pub(super) ambiguous: bool,
}

#[derive(Debug)]
pub(super) struct AssistantMessage {
    pub(super) model: Option<String>,
    pub(super) tokens: Option<u64>,
    pub(super) reasoning: Option<String>,
    pub(super) blocks: Vec<AssistantBlock>,
    pub(super) stop_reason: Option<String>,
    pub(super) error_message: Option<String>,
}

#[derive(Debug)]
pub(super) enum AssistantBlock {
    StringContent(String),
    Text {
        block_idx: usize,
        text: String,
    },
    Image {
        block_idx: usize,
        placeholder: String,
    },
    ToolCall {
        block_idx: usize,
        call_id: Option<String>,
        tool_name: String,
        arguments: String,
        ambiguous: bool,
    },
}

#[derive(Debug)]
pub(super) struct DiscoveryEntry {
    pub(super) id: Option<String>,
    pub(super) parent_id: Option<String>,
    pub(super) timestamp: String,
    pub(super) session_info_name: Option<String>,
    pub(super) user_snippet: Option<String>,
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

pub(super) fn parse_entry_record(record: &Map<String, Value>, unambiguous: bool) -> ParsedEntry {
    let id = non_empty_str(record.get("id")).map(str::to_owned);
    let parent_id = non_empty_str(record.get("parentId")).map(str::to_owned);
    let timestamp = non_empty_str(record.get("timestamp"))
        .unwrap_or_default()
        .to_owned();
    let ambiguous = !unambiguous;

    let kind = match record.get("type").and_then(Value::as_str).unwrap_or("") {
        "session_info" => ParsedEntryKind::SessionInfo {
            name: non_empty_str(record.get("name")).map(str::to_owned),
        },
        "model_change" => ParsedEntryKind::ModelChange {
            model: format_model(
                non_empty_str(record.get("provider")),
                non_empty_str(record.get("modelId")).or_else(|| non_empty_str(record.get("model"))),
            ),
        },
        "compaction" => ParsedEntryKind::Compaction {
            summary: non_empty_str(record.get("summary"))
                .unwrap_or("compaction")
                .to_owned(),
        },
        "branch_summary" => ParsedEntryKind::BranchSummary {
            summary: non_empty_str(record.get("summary")).map(str::to_owned),
        },
        "message" => record
            .get("message")
            .and_then(Value::as_object)
            .and_then(|msg| parse_message(msg, ambiguous))
            .map_or(ParsedEntryKind::Other, ParsedEntryKind::Message),
        _ => ParsedEntryKind::Other,
    };

    ParsedEntry {
        id,
        parent_id,
        timestamp,
        kind,
    }
}

pub(super) fn parse_discovery_record(record: &Map<String, Value>) -> DiscoveryEntry {
    let id = non_empty_str(record.get("id")).map(str::to_owned);
    let parent_id = non_empty_str(record.get("parentId")).map(str::to_owned);
    let timestamp = non_empty_str(record.get("timestamp"))
        .unwrap_or_default()
        .to_owned();
    let mut session_info_name = None;
    let mut user_snippet = None;

    match record.get("type").and_then(Value::as_str).unwrap_or("") {
        "session_info" => {
            if let Some(name) = non_empty_str(record.get("name")) {
                session_info_name = Some(truncate_chars(name.trim(), 200));
            }
        }
        "message" => {
            if let Some(msg) = record.get("message").and_then(Value::as_object)
                && msg.get("role").and_then(Value::as_str) == Some("user")
            {
                let text = extract_content_blocks(msg.get("content"));
                if !text.trim().is_empty() {
                    user_snippet = Some(truncate_chars(text.trim(), 160));
                }
            }
        }
        _ => {}
    }

    DiscoveryEntry {
        id,
        parent_id,
        timestamp,
        session_info_name,
        user_snippet,
    }
}

pub(super) fn active_branch_indices<T>(
    entries: &[T],
    get_id: impl Fn(&T) -> Option<&str>,
    get_parent_id: impl Fn(&T) -> Option<&str>,
) -> Vec<usize> {
    let mut id_to_idx: BTreeMap<&str, usize> = BTreeMap::new();
    let mut last_id_idx = None;
    for (idx, entry) in entries.iter().enumerate() {
        if let Some(id) = get_id(entry) {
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
        cursor = get_parent_id(&entries[idx]).and_then(|parent| id_to_idx.get(parent).copied());
    }
    path.reverse();
    path
}

pub(super) fn parsed_entry_memory_bytes(entry: &ParsedEntry) -> u64 {
    let mut bytes = std::mem::size_of::<ParsedEntry>()
        .saturating_add(opt_str_bytes(entry.id.as_deref()))
        .saturating_add(opt_str_bytes(entry.parent_id.as_deref()))
        .saturating_add(entry.timestamp.len());
    match &entry.kind {
        ParsedEntryKind::SessionInfo { name } => {
            bytes = bytes.saturating_add(opt_str_bytes(name.as_deref()));
        }
        ParsedEntryKind::ModelChange { model } => {
            bytes = bytes.saturating_add(opt_str_bytes(model.as_deref()));
        }
        ParsedEntryKind::Compaction { summary } => {
            bytes = bytes.saturating_add(summary.len());
        }
        ParsedEntryKind::BranchSummary { summary } => {
            bytes = bytes.saturating_add(opt_str_bytes(summary.as_deref()));
        }
        ParsedEntryKind::Message(msg) => {
            bytes = bytes.saturating_add(parsed_message_bytes(msg));
        }
        ParsedEntryKind::Other => {}
    }
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

pub(super) fn discovery_entry_memory_bytes(entry: &DiscoveryEntry) -> u64 {
    let bytes = std::mem::size_of::<DiscoveryEntry>()
        .saturating_add(opt_str_bytes(entry.id.as_deref()))
        .saturating_add(opt_str_bytes(entry.parent_id.as_deref()))
        .saturating_add(entry.timestamp.len())
        .saturating_add(opt_str_bytes(entry.session_info_name.as_deref()))
        .saturating_add(opt_str_bytes(entry.user_snippet.as_deref()));
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

fn opt_str_bytes(val: Option<&str>) -> usize {
    val.map_or(0, str::len)
}

fn parsed_message_bytes(msg: &ParsedMessage) -> usize {
    match msg {
        ParsedMessage::User { content } | ParsedMessage::System { content, .. } => content.len(),
        ParsedMessage::Assistant(assistant) => {
            let mut bytes = std::mem::size_of::<AssistantMessage>()
                .saturating_add(opt_str_bytes(assistant.model.as_deref()))
                .saturating_add(opt_str_bytes(assistant.reasoning.as_deref()))
                .saturating_add(opt_str_bytes(assistant.stop_reason.as_deref()))
                .saturating_add(opt_str_bytes(assistant.error_message.as_deref()))
                .saturating_add(
                    assistant
                        .blocks
                        .len()
                        .saturating_mul(std::mem::size_of::<AssistantBlock>()),
                );
            for block in &assistant.blocks {
                bytes = bytes.saturating_add(match block {
                    AssistantBlock::StringContent(s)
                    | AssistantBlock::Text { text: s, .. }
                    | AssistantBlock::Image { placeholder: s, .. } => s.len(),
                    AssistantBlock::ToolCall {
                        call_id,
                        tool_name,
                        arguments,
                        ..
                    } => opt_str_bytes(call_id.as_deref())
                        .saturating_add(tool_name.len())
                        .saturating_add(arguments.len()),
                });
            }
            bytes
        }
        ParsedMessage::ToolResult(res) => opt_str_bytes(res.tool_call_id.as_deref())
            .saturating_add(opt_str_bytes(res.tool_name.as_deref()))
            .saturating_add(res.content.len()),
        ParsedMessage::BashExecution(bash) => bash.command.len().saturating_add(bash.output.len()),
    }
}

fn parse_message(msg: &Map<String, Value>, ambiguous: bool) -> Option<ParsedMessage> {
    let role = msg.get("role").and_then(Value::as_str).unwrap_or("");
    match role {
        "user" => Some(ParsedMessage::User {
            content: extract_content_blocks(msg.get("content")),
        }),
        "assistant" => Some(ParsedMessage::Assistant(Box::new(parse_assistant_message(
            msg, ambiguous,
        )))),
        "toolResult" => Some(ParsedMessage::ToolResult(ToolResultMessage {
            tool_call_id: non_empty_str(msg.get("toolCallId")).map(str::to_owned),
            tool_name: non_empty_str(msg.get("toolName")).map(str::to_owned),
            is_error: msg.get("isError").and_then(Value::as_bool).unwrap_or(false)
                || msg
                    .get("is_error")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            exit_state: extract_explicit_exit(msg),
            ambiguous,
            content: extract_content_blocks(msg.get("content")),
        })),
        "bashExecution" => Some(ParsedMessage::BashExecution(BashExecutionMessage {
            command: msg
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            output: msg
                .get("output")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            exit_state: extract_explicit_exit(msg),
            cancelled: msg
                .get("cancelled")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            ambiguous,
        })),
        "custom" | "hookMessage" | "system" | "compactionSummary" | "branchSummary" => {
            Some(ParsedMessage::System {
                is_compaction: matches!(role, "compactionSummary" | "branchSummary"),
                content: extract_content_blocks(msg.get("content")),
            })
        }
        _ => None,
    }
}

fn parse_assistant_message(msg: &Map<String, Value>, ambiguous: bool) -> AssistantMessage {
    let model = format_model(
        non_empty_str(msg.get("provider")),
        non_empty_str(msg.get("model")),
    );
    let tokens = extract_usage_tokens(msg.get("usage"));
    let reasoning = collect_thinking(msg.get("content"));
    let stop_reason = non_empty_str(msg.get("stopReason")).map(str::to_owned);
    let error_message = non_empty_str(msg.get("errorMessage")).map(str::to_owned);

    let mut blocks = Vec::new();
    match msg.get("content") {
        Some(Value::String(text)) if !text.is_empty() => {
            blocks.push(AssistantBlock::StringContent(text.clone()));
        }
        Some(Value::Array(items)) => {
            for (block_idx, block) in items.iter().enumerate() {
                let Some(obj) = block.as_object() else {
                    continue;
                };
                match obj.get("type").and_then(Value::as_str).unwrap_or("") {
                    "text" => {
                        if let Some(text) = obj.get("text").and_then(Value::as_str)
                            && !text.is_empty()
                        {
                            blocks.push(AssistantBlock::Text {
                                block_idx,
                                text: text.to_owned(),
                            });
                        }
                    }
                    "image" => {
                        blocks.push(AssistantBlock::Image {
                            block_idx,
                            placeholder: format_image_placeholder(obj),
                        });
                    }
                    "toolCall" => {
                        blocks.push(AssistantBlock::ToolCall {
                            block_idx,
                            call_id: non_empty_str(obj.get("id")).map(str::to_owned),
                            tool_name: non_empty_str(obj.get("name")).unwrap_or("tool").to_owned(),
                            arguments: stringify_arguments(obj.get("arguments")),
                            ambiguous,
                        });
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }

    AssistantMessage {
        model,
        tokens,
        reasoning,
        blocks,
        stop_reason,
        error_message,
    }
}

fn extract_explicit_exit(msg: &Map<String, Value>) -> ExitCodeState {
    let details = msg.get("details").and_then(Value::as_object);
    let mut present = Vec::new();
    for obj in [Some(msg), details].into_iter().flatten() {
        for key in ["exitCode", "exit_code"] {
            if let Some(val) = obj.get(key) {
                present.push(val);
            }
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

fn extract_content_blocks(content: Option<&Value>) -> String {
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
