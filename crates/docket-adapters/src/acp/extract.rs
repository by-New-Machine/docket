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
    if !record.contains_key("sessionUpdate")
        && !record.contains_key("update")
        && (record.contains_key("result")
            || (record.contains_key("error") && record.contains_key("id")))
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

pub(super) struct CallIdInfo<'a> {
    pub(super) primary: Option<&'a str>,
    pub(super) all: Vec<&'a str>,
    pub(super) conflict: bool,
}

pub(super) fn extract_call_ids(update: &Map<String, Value>) -> CallIdInfo<'_> {
    let mut all: Vec<&str> = Vec::new();
    let mut conflict = false;
    for key in ["toolCallId", "tool_call_id", "id"] {
        let Some(val) = update.get(key).filter(|v| !v.is_null()) else {
            continue;
        };
        match val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            Some(id) => {
                if !all.contains(&id) {
                    all.push(id);
                }
            }
            None => conflict = true,
        }
    }
    if all.len() > 1 {
        conflict = true;
    }
    let primary = all.first().copied();
    CallIdInfo {
        primary,
        all,
        conflict,
    }
}

fn raw_input_values(update: &Map<String, Value>) -> Vec<&Value> {
    ["rawInput", "raw_input", "input"]
        .into_iter()
        .filter_map(|key| update.get(key))
        .filter(|v| !v.is_null())
        .collect()
}

fn raw_output_values(update: &Map<String, Value>) -> Vec<&Value> {
    ["rawOutput", "raw_output", "output"]
        .into_iter()
        .filter_map(|key| update.get(key))
        .filter(|v| !v.is_null())
        .collect()
}

fn render_raw_value(val: &Value, locations: Option<&Vec<Value>>) -> String {
    match val {
        Value::String(s) => {
            if is_inline_media_data_uri(s) {
                String::new()
            } else {
                s.clone()
            }
        }
        Value::Object(_) => {
            let mut cleaned =
                strip_binary_blobs(val, 0).unwrap_or_else(|| Value::Object(Map::new()));
            if let (Value::Object(map), Some(locs)) = (&mut cleaned, locations)
                && !map.contains_key("locations")
                && let Some(clean_locs) = strip_binary_blobs(&Value::Array(locs.clone()), 0)
            {
                map.insert("locations".to_owned(), clean_locs);
            }
            serde_json::to_string(&cleaned).unwrap_or_default()
        }
        other => strip_binary_blobs(other, 0)
            .and_then(|v| serde_json::to_string(&v).ok())
            .unwrap_or_default(),
    }
}

pub(super) fn format_tool_call_content(update: &Map<String, Value>) -> String {
    let inputs = raw_input_values(update);
    let locations = update
        .get("locations")
        .and_then(Value::as_array)
        .filter(|arr| !arr.is_empty());

    let content = if inputs.is_empty() {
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
    } else {
        let mut parts: Vec<String> = Vec::new();
        let mut locations_attached = false;
        for input in inputs {
            let attach = if !locations_attached && input.is_object() {
                locations_attached = true;
                locations
            } else {
                None
            };
            let rendered = render_raw_value(input, attach);
            if !rendered.is_empty() && !parts.contains(&rendered) {
                parts.push(rendered);
            }
        }
        if !locations_attached
            && let Some(locs) = locations
            && let Some(clean_locs) = strip_binary_blobs(&Value::Array(locs.clone()), 0)
            && let Ok(rendered) = serde_json::to_string(&clean_locs)
        {
            parts.push(rendered);
        }
        parts.join("\n")
    };
    truncate_utf8_bytes(content, MAX_TOOL_CONTENT_BYTES)
}

const EXIT_CODE_KEYS: [&str; 3] = ["exitCode", "exit_code", "exit"];
const IS_ERROR_KEYS: [&str; 2] = ["isError", "is_error"];

fn value_is_present_error(val: &Value) -> bool {
    !val.is_null() && val.as_bool() != Some(false) && val.as_str().map(str::trim) != Some("")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ToolStatusKind {
    PositiveTerminal,
    FailedTerminal,
    CanceledTerminal,
    Intermediate,
    Unverified,
}

fn classify_tool_status(status: Option<&str>) -> ToolStatusKind {
    let Some(raw) = status else {
        return ToolStatusKind::Unverified;
    };
    match raw.to_ascii_lowercase().as_str() {
        "completed" | "success" => ToolStatusKind::PositiveTerminal,
        "failed" | "error" => ToolStatusKind::FailedTerminal,
        "cancelled" | "canceled" | "aborted" | "timed_out" | "timeout" => {
            ToolStatusKind::CanceledTerminal
        }
        "pending" | "in_progress" | "running" => ToolStatusKind::Intermediate,
        _ => ToolStatusKind::Unverified,
    }
}

pub(super) struct ToolUpdateSignals {
    pub(super) status_kind: ToolStatusKind,
    pub(super) explicit_codes: Vec<i32>,
    pub(super) has_error: bool,
    pub(super) alias_conflict: bool,
    pub(super) has_payload: bool,
}

impl ToolUpdateSignals {
    pub(super) fn is_failed(&self) -> bool {
        matches!(
            self.status_kind,
            ToolStatusKind::FailedTerminal | ToolStatusKind::CanceledTerminal
        ) || self.has_error
    }

    pub(super) fn is_terminal(&self) -> bool {
        matches!(
            self.status_kind,
            ToolStatusKind::PositiveTerminal
                | ToolStatusKind::FailedTerminal
                | ToolStatusKind::CanceledTerminal
        ) || self.has_error
    }

    pub(super) fn is_skippable_intermediate(&self) -> bool {
        self.status_kind == ToolStatusKind::Intermediate
            && self.explicit_codes.is_empty()
            && !self.has_error
            && !self.alias_conflict
    }
}

fn is_pure_status_output(val: &Value) -> bool {
    let Value::Object(map) = val else {
        return false;
    };
    !map.is_empty()
        && map.keys().all(|k| {
            matches!(
                k.as_str(),
                "exitCode" | "exit_code" | "exit" | "isError" | "is_error"
            )
        })
}

pub(super) fn inspect_tool_update(
    params: Option<&Map<String, Value>>,
    update: &Map<String, Value>,
) -> ToolUpdateSignals {
    let status_val = update.get("status").filter(|v| !v.is_null());
    let status = status_val
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut alias_conflict = status_val.is_some() && status.is_none();
    if let Some(p) = params
        && !std::ptr::eq(p, update)
        && let Some(p_status) = p.get("status").filter(|v| !v.is_null())
        && p_status
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none_or(|ps| status.is_none_or(|us| !ps.eq_ignore_ascii_case(us)))
    {
        alias_conflict = true;
    }
    let status_kind = classify_tool_status(status);

    let outputs = raw_output_values(update);
    if outputs.len() > 1 && outputs.iter().any(|v| *v != outputs[0]) {
        alias_conflict = true;
    }

    let mut containers: Vec<&Map<String, Value>> = vec![update];
    if let Some(p) = params
        && !std::ptr::eq(p, update)
    {
        containers.push(p);
    }
    for key in ["meta", "_meta"] {
        if let Some(m) = update.get(key).and_then(Value::as_object) {
            containers.push(m);
        }
        if let Some(m) = params.and_then(|p| p.get(key)).and_then(Value::as_object) {
            containers.push(m);
        }
    }
    for out in &outputs {
        if let Some(obj) = out.as_object() {
            containers.push(obj);
            if let Some(meta) = obj.get("metadata").and_then(Value::as_object) {
                containers.push(meta);
            }
        }
    }

    let mut explicit_codes = Vec::new();
    let mut seen_is_error_true = false;
    let mut seen_is_error_false = false;
    let mut has_error_field = params
        .and_then(|p| p.get("error"))
        .is_some_and(value_is_present_error);

    for obj in containers {
        for key in EXIT_CODE_KEYS {
            if let Some(val) = obj.get(key).filter(|v| !v.is_null()) {
                match numeric_exit_code(val) {
                    Some(code) => {
                        if !explicit_codes.contains(&code) {
                            explicit_codes.push(code);
                        }
                    }
                    None => alias_conflict = true,
                }
            }
        }
        for key in IS_ERROR_KEYS {
            if let Some(val) = obj.get(key).filter(|v| !v.is_null()) {
                match val.as_bool() {
                    Some(true) => seen_is_error_true = true,
                    Some(false) => seen_is_error_false = true,
                    None => alias_conflict = true,
                }
            }
        }
        if obj.get("error").is_some_and(value_is_present_error) {
            has_error_field = true;
        }
    }
    if seen_is_error_true && seen_is_error_false {
        alias_conflict = true;
    }

    let has_content = !extract_content_text(update.get("content"), "\n")
        .trim()
        .is_empty();
    let has_payload = has_content || !outputs.is_empty() || has_error_field;

    ToolUpdateSignals {
        status_kind,
        explicit_codes,
        has_error: seen_is_error_true || has_error_field,
        alias_conflict,
        has_payload,
    }
}

pub(super) fn certify_tool_update(
    unambiguous: bool,
    signals: &ToolUpdateSignals,
) -> (CheckBasis, Option<i32>, EventType) {
    let failed = signals.is_failed();
    let err_or_res = |is_err: bool| {
        if is_err {
            EventType::Error
        } else {
            EventType::ToolResult
        }
    };
    if !unambiguous || signals.alias_conflict {
        return (CheckBasis::Ambiguous, None, err_or_res(failed));
    }
    match signals.explicit_codes.as_slice() {
        [] => {
            let basis = if signals.is_terminal() {
                CheckBasis::ToolStatus
            } else {
                CheckBasis::Unknown
            };
            (basis, None, err_or_res(failed))
        }
        [code] => {
            if *code == 0 {
                if signals.status_kind == ToolStatusKind::PositiveTerminal && !failed {
                    (CheckBasis::ExitCode, Some(0), EventType::ToolResult)
                } else {
                    (CheckBasis::Ambiguous, None, err_or_res(failed))
                }
            } else {
                let can_certify_failure = matches!(
                    signals.status_kind,
                    ToolStatusKind::PositiveTerminal | ToolStatusKind::FailedTerminal
                );
                if can_certify_failure {
                    (CheckBasis::ExitCode, Some(*code), EventType::Error)
                } else {
                    (CheckBasis::Ambiguous, None, EventType::Error)
                }
            }
        }
        _ => (CheckBasis::Ambiguous, None, EventType::Error),
    }
}

pub(super) fn format_tool_update_content(update: &Map<String, Value>) -> String {
    let content_text = extract_content_text(update.get("content"), "\n");
    let mut parts: Vec<String> = Vec::new();
    if !content_text.trim().is_empty() {
        parts.push(content_text);
    }
    let has_text_content = !parts.is_empty();
    for output in raw_output_values(update) {
        if has_text_content && is_pure_status_output(output) {
            continue;
        }
        let rendered = render_raw_value(output, None);
        if !rendered.is_empty() && !parts.contains(&rendered) {
            parts.push(rendered);
        }
    }
    if parts.is_empty()
        && let Some(err) = update.get("error").filter(|v| value_is_present_error(v))
    {
        let rendered = render_raw_value(err, None);
        if !rendered.is_empty() {
            parts.push(rendered);
        }
    }
    truncate_utf8_bytes(parts.join("\n"), MAX_TOOL_CONTENT_BYTES)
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
