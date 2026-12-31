use docket_spec::{CheckBasis, EventType};
use serde_json::{Map, Value};

use crate::hash::truncate_chars;
use crate::numeric_exit_code;

use super::discover::parse_timestamp_value;

pub(super) const MAX_TOOL_CONTENT_BYTES: usize = 2 * 1024 * 1024;
const MAX_BLOB_STRIP_DEPTH: usize = 32;

pub(super) type UpdateEnvelope<'a> = (Option<&'a Map<String, Value>>, &'a Map<String, Value>);

pub(super) fn truncate_utf8_bytes(text: String, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

pub(super) fn non_blank(val: Option<&Value>) -> Option<&str> {
    val?.as_str().map(str::trim).filter(|s| !s.is_empty())
}

pub(super) fn is_inline_media_data_uri(s: &str) -> bool {
    (s.starts_with("data:image/") || s.starts_with("data:audio/")) && s.contains(";base64,")
}

/// Strips inline base64 image/audio blobs before retaining or serializing payloads.
pub(super) fn strip_binary_blobs(val: &Value, depth: usize) -> Option<Value> {
    if depth >= MAX_BLOB_STRIP_DEPTH {
        return Some(val.clone());
    }
    match val {
        Value::String(s) => (!is_inline_media_data_uri(s)).then(|| Value::String(s.clone())),
        Value::Array(items) => {
            let cleaned: Vec<Value> = items
                .iter()
                .filter_map(|item| strip_binary_blobs(item, depth + 1))
                .collect();
            Some(Value::Array(cleaned))
        }
        Value::Object(map) => {
            let kind = map.get("type").and_then(Value::as_str);
            if matches!(kind, Some("image" | "audio")) {
                return None;
            }
            let has_mime = map.contains_key("mimeType") || map.contains_key("mime_type");
            let mut cleaned = Map::with_capacity(map.len());
            for (k, v) in map {
                if k == "blob" || (has_mime && k == "data" && v.is_string()) {
                    continue;
                }
                if let Some(next) = strip_binary_blobs(v, depth + 1) {
                    cleaned.insert(k.clone(), next);
                }
            }
            Some(Value::Object(cleaned))
        }
        other => Some(other.clone()),
    }
}

pub(super) fn extract_content_text(val: Option<&Value>, joiner: &str) -> String {
    let Some(val) = val else {
        return String::new();
    };
    match val {
        Value::String(s) => {
            if is_inline_media_data_uri(s) {
                String::new()
            } else {
                s.clone()
            }
        }
        Value::Object(obj) => {
            let kind = obj.get("type").and_then(Value::as_str);
            if matches!(kind, Some("image" | "audio" | "resource_link")) {
                return String::new();
            }
            if kind == Some("content") {
                return extract_content_text(obj.get("content"), joiner);
            }
            if kind == Some("resource") {
                return obj
                    .get("resource")
                    .and_then(|r| r.get("text"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_default();
            }
            if kind == Some("diff") {
                let path = non_blank(obj.get("path")).unwrap_or_default();
                let new_text = obj
                    .get("newText")
                    .or_else(|| obj.get("new_text"))
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                return match (path.is_empty(), new_text.is_empty()) {
                    (false, false) => format!("{path}\n{new_text}"),
                    (false, true) => path.to_owned(),
                    (true, false) => new_text.to_owned(),
                    (true, true) => String::new(),
                };
            }
            if let Some(text) = obj.get("text").and_then(Value::as_str)
                && !is_inline_media_data_uri(text)
            {
                return text.to_owned();
            }
            if let Some(inner) = obj.get("content") {
                return extract_content_text(Some(inner), joiner);
            }
            String::new()
        }
        Value::Array(items) => {
            let mut out = String::new();
            for item in items {
                let piece = extract_content_text(Some(item), joiner);
                if piece.is_empty() {
                    continue;
                }
                if !out.is_empty() && !joiner.is_empty() {
                    out.push_str(joiner);
                }
                out.push_str(&piece);
            }
            out
        }
        _ => String::new(),
    }
}

pub(super) fn unwrap_update_envelope(record: &Map<String, Value>) -> Option<UpdateEnvelope<'_>> {
    if let Some(method) = record.get("method").and_then(Value::as_str) {
        if !matches!(method, "session/update" | "_x.ai/session/update") {
            return None;
        }
        let params = record.get("params")?.as_object()?;
        let update = params
            .get("update")
            .and_then(Value::as_object)
            .or_else(|| params.contains_key("sessionUpdate").then_some(params))?;
        return Some((Some(params), update));
    }
    if record.contains_key("result") || (record.contains_key("error") && record.contains_key("id"))
    {
        return None;
    }
    if let Some(update) = record.get("update").and_then(Value::as_object)
        && update.contains_key("sessionUpdate")
    {
        return Some((None, update));
    }
    if record.contains_key("sessionUpdate") {
        return Some((None, record));
    }
    None
}

pub(super) fn extract_session_id<'a>(
    record: &'a Map<String, Value>,
    params: Option<&'a Map<String, Value>>,
    update: &'a Map<String, Value>,
) -> Option<&'a str> {
    params
        .and_then(|p| non_blank(p.get("sessionId")).or_else(|| non_blank(p.get("session_id"))))
        .or_else(|| non_blank(record.get("sessionId")))
        .or_else(|| non_blank(record.get("session_id")))
        .or_else(|| non_blank(update.get("sessionId")))
        .or_else(|| non_blank(update.get("session_id")))
}

pub(super) fn extract_timestamp(
    record: &Map<String, Value>,
    params: Option<&Map<String, Value>>,
    update: &Map<String, Value>,
) -> Option<String> {
    for candidate in [
        update.get("timestamp"),
        update.get("ts"),
        update.get("_meta").and_then(|m| m.get("timestamp")),
        params.and_then(|p| p.get("timestamp")),
        params.and_then(|p| p.get("ts")),
        params
            .and_then(|p| p.get("_meta"))
            .and_then(|m| m.get("timestamp")),
        record.get("timestamp"),
        record.get("ts"),
        record.get("createdAt"),
        record.get("created_at"),
    ] {
        if let Some(ts) = parse_timestamp_value(candidate) {
            return Some(ts);
        }
    }
    None
}

pub(super) fn extract_models_from_objects<'a>(
    record: &'a Map<String, Value>,
    params: Option<&'a Map<String, Value>>,
    update: &'a Map<String, Value>,
    mut accept: impl FnMut(&'a str),
) {
    let containers = [
        Some(update),
        update.get("_meta").and_then(Value::as_object),
        update.get("meta").and_then(Value::as_object),
        params,
        params
            .and_then(|p| p.get("_meta"))
            .and_then(Value::as_object),
        Some(record),
    ];
    for obj in containers.into_iter().flatten() {
        for key in [
            "model",
            "modelId",
            "model_id",
            "currentModelId",
            "current_model_id",
        ] {
            if let Some(model) = non_blank(obj.get(key)) {
                accept(model);
            }
        }
    }
}

fn is_shell_tool_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "shell"
            | "bash"
            | "terminal"
            | "exec_command"
            | "run_shell_command"
            | "run_command"
            | "shell_command"
    )
}

pub(super) fn resolve_tool_name(update: &Map<String, Value>) -> String {
    let explicit_name = update
        .get("_meta")
        .and_then(|m| non_blank(m.get("toolName")).or_else(|| non_blank(m.get("tool_name"))))
        .or_else(|| non_blank(update.get("toolName")))
        .or_else(|| non_blank(update.get("tool_name")))
        .or_else(|| non_blank(update.get("name")));
    if let Some(name) = explicit_name {
        return name.to_owned();
    }
    let kind = non_blank(update.get("kind"));
    let title = non_blank(update.get("title"));
    if let Some(title) = title {
        if kind == Some("execute") && !is_shell_tool_name(title) {
            return "shell".to_owned();
        }
        return truncate_chars(title, 128);
    }
    if kind == Some("execute") {
        return "shell".to_owned();
    }
    kind.unwrap_or("tool").to_owned()
}

pub(super) fn format_tool_call_content(update: &Map<String, Value>) -> String {
    let raw_input = update
        .get("rawInput")
        .or_else(|| update.get("raw_input"))
        .or_else(|| update.get("input"))
        .filter(|v| !v.is_null());
    let locations = update
        .get("locations")
        .and_then(Value::as_array)
        .filter(|arr| !arr.is_empty());

    let content = match raw_input {
        Some(Value::String(s)) => {
            if is_inline_media_data_uri(s) {
                String::new()
            } else {
                s.clone()
            }
        }
        Some(Value::Object(_)) => {
            let mut cleaned = raw_input
                .and_then(|v| strip_binary_blobs(v, 0))
                .unwrap_or_else(|| Value::Object(Map::new()));
            if let (Value::Object(map), Some(locs)) = (&mut cleaned, locations)
                && !map.contains_key("locations")
                && let Some(clean_locs) = strip_binary_blobs(&Value::Array(locs.clone()), 0)
            {
                map.insert("locations".to_owned(), clean_locs);
            }
            serde_json::to_string(&cleaned).unwrap_or_default()
        }
        Some(other) => strip_binary_blobs(other, 0)
            .and_then(|v| serde_json::to_string(&v).ok())
            .unwrap_or_default(),
        None => {
            let mut fallback = Map::new();
            if let Some(title) = non_blank(update.get("title")) {
                fallback.insert("title".to_owned(), Value::String(title.to_owned()));
            }
            if let Some(locs) = locations
                && let Some(clean_locs) = strip_binary_blobs(&Value::Array(locs.clone()), 0)
            {
                fallback.insert("locations".to_owned(), clean_locs);
            }
            if fallback.is_empty() {
                String::new()
            } else {
                serde_json::to_string(&Value::Object(fallback)).unwrap_or_default()
            }
        }
    };
    truncate_utf8_bytes(content, MAX_TOOL_CONTENT_BYTES)
}

pub(super) fn collect_explicit_exit_codes(
    params: Option<&Map<String, Value>>,
    update: &Map<String, Value>,
) -> Vec<i32> {
    let raw_output = update
        .get("rawOutput")
        .or_else(|| update.get("raw_output"))
        .or_else(|| update.get("output"));
    let candidates = [
        update.get("exitCode"),
        update.get("exit_code"),
        raw_output.and_then(|v| v.get("exitCode")),
        raw_output.and_then(|v| v.get("exit_code")),
        raw_output
            .and_then(|v| v.get("metadata"))
            .and_then(|m| m.get("exitCode")),
        raw_output
            .and_then(|v| v.get("metadata"))
            .and_then(|m| m.get("exit_code")),
        update.get("meta").and_then(|m| m.get("exitCode")),
        update.get("meta").and_then(|m| m.get("exit_code")),
        update.get("_meta").and_then(|m| m.get("exitCode")),
        update.get("_meta").and_then(|m| m.get("exit_code")),
        params
            .and_then(|p| p.get("_meta"))
            .and_then(|m| m.get("exitCode")),
        params
            .and_then(|p| p.get("_meta"))
            .and_then(|m| m.get("exit_code")),
    ];
    let mut distinct = Vec::new();
    for val in candidates.into_iter().flatten() {
        if let Some(code) = numeric_exit_code(val)
            && !distinct.contains(&code)
        {
            distinct.push(code);
        }
    }
    distinct
}

pub(super) fn is_tool_error_flag(update: &Map<String, Value>) -> bool {
    let raw_output = update
        .get("rawOutput")
        .or_else(|| update.get("raw_output"))
        .or_else(|| update.get("output"));
    [
        update.get("isError"),
        update.get("is_error"),
        raw_output.and_then(|v| v.get("isError")),
        raw_output.and_then(|v| v.get("is_error")),
    ]
    .into_iter()
    .flatten()
    .any(|v| v.as_bool() == Some(true))
}

pub(super) fn has_meaningful_tool_output(update: &Map<String, Value>) -> bool {
    let has_content = !extract_content_text(update.get("content"), "\n")
        .trim()
        .is_empty();
    let has_raw = update
        .get("rawOutput")
        .or_else(|| update.get("raw_output"))
        .or_else(|| update.get("output"))
        .is_some_and(|v| !v.is_null());
    has_content || has_raw
}

pub(super) fn certify_tool_update(
    unambiguous: bool,
    explicit_codes: &[i32],
    status: Option<&str>,
    status_failed: bool,
    status_terminal: bool,
) -> (CheckBasis, Option<i32>, EventType) {
    if !unambiguous {
        let ev_type = if status_failed {
            EventType::Error
        } else {
            EventType::ToolResult
        };
        return (CheckBasis::Ambiguous, None, ev_type);
    }
    match explicit_codes {
        [] => {
            let basis = if status_terminal {
                CheckBasis::ToolStatus
            } else {
                CheckBasis::Unknown
            };
            let ev_type = if status_failed {
                EventType::Error
            } else {
                EventType::ToolResult
            };
            (basis, None, ev_type)
        }
        [code] => {
            let intermediate = matches!(status, Some("pending" | "in_progress"));
            let contradicts = intermediate || (*code == 0 && status_failed);
            if contradicts {
                let ev_type = if status_failed {
                    EventType::Error
                } else {
                    EventType::ToolResult
                };
                (CheckBasis::Ambiguous, None, ev_type)
            } else {
                let ev_type = if *code != 0 || status_failed {
                    EventType::Error
                } else {
                    EventType::ToolResult
                };
                (CheckBasis::ExitCode, Some(*code), ev_type)
            }
        }
        _ => (CheckBasis::Ambiguous, None, EventType::Error),
    }
}

pub(super) fn format_tool_update_content(update: &Map<String, Value>) -> String {
    let content_text = extract_content_text(update.get("content"), "\n");
    if !content_text.trim().is_empty() {
        return truncate_utf8_bytes(content_text, MAX_TOOL_CONTENT_BYTES);
    }
    let raw_output = update
        .get("rawOutput")
        .or_else(|| update.get("raw_output"))
        .or_else(|| update.get("output"))
        .filter(|v| !v.is_null());
    let rendered = match raw_output {
        Some(Value::String(s)) => {
            if is_inline_media_data_uri(s) {
                String::new()
            } else {
                s.clone()
            }
        }
        Some(other) => strip_binary_blobs(other, 0)
            .and_then(|v| serde_json::to_string(&v).ok())
            .unwrap_or_default(),
        None => String::new(),
    };
    truncate_utf8_bytes(rendered, MAX_TOOL_CONTENT_BYTES)
}

pub(super) fn extract_usage_tokens(usage: Option<&Value>) -> Option<u64> {
    let obj = usage?.as_object()?;
    if let Some(total) = obj
        .get("totalTokens")
        .or_else(|| obj.get("total_tokens"))
        .and_then(Value::as_u64)
    {
        return Some(total);
    }
    let input = obj
        .get("inputTokens")
        .or_else(|| obj.get("input_tokens"))
        .and_then(Value::as_u64);
    let output = obj
        .get("outputTokens")
        .or_else(|| obj.get("output_tokens"))
        .and_then(Value::as_u64);
    match (input, output) {
        (Some(i), Some(o)) => Some(i.saturating_add(o)),
        (Some(i), None) => Some(i),
        (None, Some(o)) => Some(o),
        (None, None) => None,
    }
}
