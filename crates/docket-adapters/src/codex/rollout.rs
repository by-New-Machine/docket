use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use bytes::Bytes;
use docket_spec::{Actor, EventType, HexDigest64};
use regex::Regex;
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::{
    AdapterError, DEFAULT_MAX_DECOMPRESSED_BYTES, DEFAULT_MAX_EXTRACTED_EVENTS_BYTES,
    DEFAULT_MAX_RAW_ARTIFACT_BYTES, DEFAULT_MAX_ROLLOUT_STREAM_BYTES, RAW_ARTIFACT_CHUNK_BYTES,
    RawAdapterEvent, RawArtifactData, is_zstd_window_too_large, numeric_exit_code,
    open_regular_source_file,
};

/// Bounded memory and size limits for reading and streaming Codex rollout files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RolloutLimits {
    /// Files up to this raw size stay a single CAS object; larger files split into chunks.
    pub single_object_bytes: u64,
    /// Size of each chunk when splitting raw files larger than `single_object_bytes`.
    pub chunk_bytes: usize,
    /// Maximum total raw rollout file size accepted (compressed size for `.jsonl.zst`).
    pub max_raw_bytes: u64,
    /// Maximum total decompressed JSONL bytes streamed while extracting events.
    pub max_stream_bytes: u64,
    /// Maximum size of a single JSONL line before rejecting without allocating unbounded memory.
    pub max_line_bytes: usize,
    /// Maximum cumulative extracted event memory (structs, metadata, content, reasoning, call spans) retained per session.
    pub max_extracted_events_bytes: u64,
}

impl Default for RolloutLimits {
    fn default() -> Self {
        Self {
            single_object_bytes: DEFAULT_MAX_DECOMPRESSED_BYTES,
            chunk_bytes: RAW_ARTIFACT_CHUNK_BYTES,
            max_raw_bytes: DEFAULT_MAX_RAW_ARTIFACT_BYTES,
            max_stream_bytes: DEFAULT_MAX_ROLLOUT_STREAM_BYTES,
            max_line_bytes: usize::try_from(DEFAULT_MAX_DECOMPRESSED_BYTES).unwrap_or(usize::MAX),
            max_extracted_events_bytes: DEFAULT_MAX_EXTRACTED_EVENTS_BYTES,
        }
    }
}

struct Capture {
    file: File,
    limits: RolloutLimits,
    chunk_cap: usize,
    chunked: bool,
    chunks: Vec<Bytes>,
    current: Vec<u8>,
    total_bytes: u64,
    hasher: Sha256,
    oversized: bool,
}

impl Capture {
    fn new(file: File, initial_len: u64, limits: RolloutLimits) -> Self {
        let single_cap = usize::try_from(limits.single_object_bytes).unwrap_or(usize::MAX);
        let chunk_cap = limits.chunk_bytes.max(1).min(single_cap.max(1));
        let initial_cap = usize::try_from(initial_len)
            .unwrap_or(chunk_cap)
            .min(chunk_cap);
        Self {
            file,
            limits,
            chunk_cap,
            chunked: false,
            chunks: Vec::new(),
            current: Vec::with_capacity(initial_cap),
            total_bytes: 0,
            hasher: Sha256::new(),
            oversized: false,
        }
    }

    fn switch_to_chunked(&mut self) {
        self.chunked = true;
        if self.current.len() < self.chunk_cap {
            return;
        }
        let existing = std::mem::take(&mut self.current);
        let mut rest = existing.as_slice();
        while rest.len() >= self.chunk_cap {
            let (head, tail) = rest.split_at(self.chunk_cap);
            self.chunks.push(Bytes::copy_from_slice(head));
            rest = tail;
        }
        self.current = Vec::with_capacity(self.chunk_cap);
        self.current.extend_from_slice(rest);
    }

    fn push_chunked(&mut self, mut slice: &[u8]) {
        while !slice.is_empty() {
            let space = self.chunk_cap.saturating_sub(self.current.len());
            let take = slice.len().min(space);
            self.current.extend_from_slice(&slice[..take]);
            slice = &slice[take..];
            if self.current.len() == self.chunk_cap {
                let cap = if slice.is_empty() { 0 } else { self.chunk_cap };
                let finished = std::mem::replace(&mut self.current, Vec::with_capacity(cap));
                self.chunks.push(Bytes::from(finished));
            }
        }
    }

    fn drain_remaining(&mut self) -> Result<(), AdapterError> {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match self.read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if self.oversized || e.kind() == io::ErrorKind::FileTooLarge => {
                    return Err(AdapterError::OversizedRecord(format!(
                        "raw rollout exceeds {} byte limit",
                        self.limits.max_raw_bytes
                    )));
                }
                Err(e) => return Err(AdapterError::SourceIo(format!("read rollout failed: {e}"))),
            }
        }
    }

    fn finish(mut self) -> Result<(RawArtifactData, HexDigest64), AdapterError> {
        let digest_bytes = self.hasher.finalize();
        let mut hex = String::with_capacity(64);
        for byte in digest_bytes {
            let _ = write!(&mut hex, "{byte:02x}");
        }
        let raw_sha256 = HexDigest64::parse("sha256", hex)?;
        let raw_data = if self.chunked {
            if !self.current.is_empty() {
                self.chunks.push(Bytes::from(self.current));
            }
            RawArtifactData::Chunked(self.chunks)
        } else {
            RawArtifactData::Single(Bytes::from(self.current))
        };
        Ok((raw_data, raw_sha256))
    }
}

impl Read for Capture {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.file.read(buf)?;
        if n == 0 {
            return Ok(0);
        }
        let next_total = self.total_bytes.saturating_add(n as u64);
        if next_total > self.limits.max_raw_bytes {
            self.oversized = true;
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                format!(
                    "raw rollout exceeds {} byte limit",
                    self.limits.max_raw_bytes
                ),
            ));
        }
        self.total_bytes = next_total;
        let data = &buf[..n];
        self.hasher.update(data);
        if !self.chunked && self.total_bytes > self.limits.single_object_bytes {
            self.switch_to_chunked();
        }
        if self.chunked {
            self.push_chunked(data);
        } else {
            self.current.extend_from_slice(data);
        }
        Ok(n)
    }
}

pub(super) struct Rollout {
    pub(super) raw_data: RawArtifactData,
    pub(super) raw_sha256: HexDigest64,
    pub(super) events: Vec<RawAdapterEvent>,
    pub(super) cwd: Option<PathBuf>,
}

pub(super) fn load(path: &Path, limits: RolloutLimits) -> Result<Rollout, AdapterError> {
    let source_error = |e| AdapterError::SourceIo(format!("open rollout failed: {e}"));
    let (file, len) = open_regular_source_file(path).map_err(source_error)?;
    if len > limits.max_raw_bytes {
        return Err(AdapterError::OversizedRecord(format!(
            "raw rollout exceeds {} byte limit",
            limits.max_raw_bytes
        )));
    }
    let mut source = Capture::new(file, len, limits);
    let parse_result = if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("zst"))
    {
        let init_error = |e| AdapterError::MalformedRecord(format!("zstd init failed: {e}"));
        let mut decoder = zstd::stream::read::Decoder::new(&mut source).map_err(init_error)?;
        decoder
            .window_log_max(DEFAULT_MAX_DECOMPRESSED_BYTES.ilog2())
            .map_err(init_error)?;
        parse_events(decoder, limits)
    } else {
        parse_events(&mut source, limits)
    };
    let (events, cwd) = match parse_result {
        Ok(parsed) => parsed,
        Err(_) if source.oversized => {
            return Err(AdapterError::OversizedRecord(format!(
                "raw rollout exceeds {} byte limit",
                limits.max_raw_bytes
            )));
        }
        Err(err) => return Err(err),
    };
    source.drain_remaining()?;
    let (raw_data, raw_sha256) = source.finish()?;
    Ok(Rollout {
        raw_data,
        raw_sha256,
        events,
        cwd,
    })
}

fn read_line_bounded(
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
            Err(e) if is_zstd_window_too_large(&e) => {
                return Err(AdapterError::OversizedRecord(format!(
                    "rollout exceeds decompression memory limit: {e}"
                )));
            }
            Err(e) => {
                return Err(AdapterError::MalformedRecord(format!(
                    "rollout read failed: {e}"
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
                "rollout line exceeds {max_line_bytes} byte limit"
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

const CALL_SPAN_NODE_OVERHEAD: u64 = 64;

// On a non-unique record, re-read only the fields used for dispatch and correlation.
// Derived deserialization rejects repeated fields even if the last value hid the tool.
#[derive(Deserialize)]
struct RecordIdentity {
    #[serde(rename = "type")]
    _kind: Option<IgnoredAny>,
    #[serde(rename = "ordinal")]
    _ordinal: Option<IgnoredAny>,
    #[serde(rename = "payload")]
    _payload: Option<ItemIdentity>,
}

#[derive(Deserialize)]
struct ItemIdentity {
    #[serde(rename = "type")]
    _kind: Option<IgnoredAny>,
    #[serde(rename = "id")]
    _id: Option<IgnoredAny>,
    #[serde(rename = "call_id")]
    _call_id: Option<IgnoredAny>,
}

#[derive(Default)]
struct CallSpans {
    map: BTreeMap<String, Option<String>>,
    bytes: u64,
    has_duplicates: bool,
}

impl CallSpans {
    fn insert(&mut self, call_id: String, span_id: String) {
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
                    .saturating_add(CALL_SPAN_NODE_OVERHEAD);
                slot.insert(Some(span_id));
            }
            Entry::Occupied(mut slot) => {
                self.has_duplicates = true;
                if let Some(prior) = slot.get_mut().take() {
                    self.bytes = self.bytes.saturating_sub(prior.len() as u64);
                }
            }
        }
    }

    fn get(&self, call_id: &str) -> Option<&String> {
        self.map.get(call_id)?.as_ref()
    }

    fn unlink_ambiguous_outputs(&self, events: &mut [RawAdapterEvent]) {
        if !self.has_duplicates {
            return;
        }
        // A duplicate may be discovered after an output already linked to the call.
        for event in events {
            if event.parent_span_id.is_some()
                && let Some(id) = event.span_id.strip_prefix("codex:out:")
                && matches!(self.map.get(id), Some(None))
            {
                event.parent_span_id = None;
            }
        }
    }
}

fn parse_events(
    reader: impl Read,
    limits: RolloutLimits,
) -> Result<(Vec<RawAdapterEvent>, Option<PathBuf>), AdapterError> {
    let mut reader = BufReader::new(reader.take(limits.max_stream_bytes.saturating_add(1)));
    let mut events = Vec::new();
    let mut call_spans = CallSpans::default();
    let mut ambiguous_identity = false;
    let mut cwd = None;
    let mut stream_bytes = 0u64;
    let mut extracted_bytes = 0u64;
    let mut line = Vec::new();
    let mut line_number = 0;
    let mut invalid = None;
    loop {
        let n = read_line_bounded(&mut reader, &mut line, limits.max_line_bytes)?;
        if n == 0 {
            break;
        }
        stream_bytes = stream_bytes.saturating_add(n as u64);
        if stream_bytes > limits.max_stream_bytes {
            return Err(AdapterError::OversizedRecord(format!(
                "rollout exceeds {} byte decompression stream cap",
                limits.max_stream_bytes
            )));
        }
        line_number += 1;
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        if let Some(index) = invalid {
            return Err(AdapterError::MalformedRecord(format!(
                "invalid rollout jsonl at line {index}"
            )));
        }
        match serde_json::from_slice::<Value>(&line) {
            Ok(Value::Object(record)) => {
                if cwd.is_none()
                    && record.get("type").and_then(Value::as_str) == Some("session_meta")
                {
                    cwd = record
                        .get("payload")
                        .and_then(|p| p.get("cwd"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(PathBuf::from);
                }
                let duplicate = !crate::unique_keys::unambiguous(&line);
                if duplicate && serde_json::from_slice::<RecordIdentity>(&line).is_err() {
                    ambiguous_identity = true;
                }
                if let Some(mut event) = parse_record(&record, events.len() + 1, &mut call_spans) {
                    if duplicate {
                        event.check_basis = docket_spec::CheckBasis::Ambiguous;
                    }
                    extracted_bytes = extracted_bytes.saturating_add(event_memory_bytes(&event));
                    if extracted_bytes.saturating_add(call_spans.bytes)
                        > limits.max_extracted_events_bytes
                    {
                        return Err(AdapterError::OversizedRecord(format!(
                            "rollout extracted events exceed {} byte limit",
                            limits.max_extracted_events_bytes
                        )));
                    }
                    events.push(event);
                }
            }
            Ok(_) => {}
            Err(_) => invalid = Some(line_number),
        }
    }
    call_spans.unlink_ambiguous_outputs(&mut events);
    if ambiguous_identity {
        // A hidden ID can refer to an earlier or later call anywhere in this rollout.
        // Retain the source events. Only the derived observations lose their links.
        for event in &mut events {
            event.check_basis = docket_spec::CheckBasis::Ambiguous;
        }
    }
    Ok((events, cwd))
}

fn parse_record(
    record: &Map<String, Value>,
    seq: usize,
    call_spans: &mut CallSpans,
) -> Option<RawAdapterEvent> {
    let payload = record.get("payload")?.as_object()?;
    match record.get("type")?.as_str()? {
        "response_item" => return parse_response_item(record, payload, seq, call_spans),
        "event_msg" => {}
        _ => return None,
    }
    let (span_id, event_type, raw_content) = match payload.get("type")?.as_str()? {
        "task_complete" => {
            let turn_id = payload
                .get("turn_id")
                .and_then(Value::as_str)
                .map_or_else(|| seq.to_string(), str::to_owned);
            (
                format!("codex:turn_complete:{turn_id}"),
                EventType::Message,
                "task_complete".to_owned(),
            )
        }
        "error" => (
            format!("codex:error:{seq}"),
            EventType::Error,
            stringify_field(payload.get("message")),
        ),
        _ => return None,
    };
    Some(RawAdapterEvent {
        check_basis: docket_spec::CheckBasis::Unknown,
        span_id,
        parent_span_id: None,
        ts: record
            .get("timestamp")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        source: "codex".to_owned(),
        actor: Actor::System,
        event_type,
        tool_name: None,
        exit_code: None,
        tokens: None,
        duration_ms: payload.get("duration_ms").and_then(Value::as_u64),
        raw_content,
        reasoning: None,
    })
}

fn extract_message_text(content: Option<&Value>) -> String {
    match content {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(items)) => {
            let mut parts = Vec::new();
            for item in items {
                match item {
                    Value::String(s) => parts.push(s.as_str()),
                    Value::Object(obj) => {
                        let txt = obj
                            .get("text")
                            .or_else(|| obj.get("input_text"))
                            .or_else(|| obj.get("output_text"))
                            .and_then(Value::as_str);
                        if let Some(t) = txt {
                            parts.push(t);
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

fn stringify_field(val: Option<&Value>) -> String {
    match val {
        None => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn extract_meta_exit_code(value: &Value) -> Option<i32> {
    value
        .get("exit_code")
        .or_else(|| value.get("metadata")?.get("exit_code"))
        .and_then(numeric_exit_code)
}

fn parse_exit_code(raw_output: Option<&Value>, content: &str) -> Option<i32> {
    static CODE: OnceLock<Option<Regex>> = OnceLock::new();
    if raw_output.is_some_and(Value::is_string)
        && content.trim_start().starts_with('{')
        && let Ok(parsed) = serde_json::from_str::<Value>(content)
        && let Some(v) = extract_meta_exit_code(&parsed)
    {
        return Some(v);
    }
    let pattern = CODE
        .get_or_init(|| Regex::new(r"^(?:Process exited with code:?|Exit code:)\s*(-?\d+)\b").ok())
        .as_ref()?;
    content.lines().take(6).find_map(|line| {
        pattern
            .captures(line.trim_start())?
            .get(1)?
            .as_str()
            .parse()
            .ok()
    })
}

fn parse_tool_output_item(
    payload: &Map<String, Value>,
    seq: usize,
    ts: String,
    call_spans: &CallSpans,
) -> RawAdapterEvent {
    let call_id = payload.get("call_id").and_then(Value::as_str).unwrap_or("");
    let out_val = payload.get("output");
    let content = stringify_field(out_val);
    let explicit = payload
        .get("exit_code")
        .and_then(numeric_exit_code)
        .or_else(|| out_val.and_then(extract_meta_exit_code));
    let exit_code = explicit.or_else(|| parse_exit_code(out_val, &content));
    let event_type = if exit_code.is_some_and(|c| c != 0) {
        EventType::Error
    } else {
        EventType::ToolResult
    };
    let out_suffix = if call_id.is_empty() {
        seq.to_string()
    } else {
        call_id.to_owned()
    };
    RawAdapterEvent {
        check_basis: if explicit.is_some() {
            docket_spec::CheckBasis::ExitCode
        } else {
            docket_spec::CheckBasis::OutputText
        },
        span_id: format!("codex:out:{out_suffix}"),
        parent_span_id: call_spans.get(call_id).cloned(),
        ts,
        source: "codex".to_owned(),
        actor: Actor::Tool,
        event_type,
        tool_name: None,
        exit_code,
        tokens: None,
        duration_ms: None,
        raw_content: content,
        reasoning: None,
    }
}

fn parse_response_item(
    rec: &Map<String, Value>,
    payload: &Map<String, Value>,
    seq: usize,
    call_spans: &mut CallSpans,
) -> Option<RawAdapterEvent> {
    let ptype = payload.get("type").and_then(Value::as_str).unwrap_or("");
    let ts = rec
        .get("timestamp")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let item_id = payload
        .get("id")
        .or_else(|| payload.get("call_id"))
        .and_then(Value::as_str)
        .map_or_else(
            || {
                let ord = rec
                    .get("ordinal")
                    .and_then(Value::as_u64)
                    .map_or_else(|| seq.to_string(), |v| v.to_string());
                format!("ord_{ord}")
            },
            str::to_owned,
        );
    let span_id = format!("codex:{item_id}");

    match ptype {
        "message" => {
            let role = payload
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or("assistant");
            let actor = match role {
                "user" => Actor::User,
                "assistant" => Actor::Assistant,
                "system" | "developer" => Actor::System,
                _ => return None,
            };
            let text = extract_message_text(payload.get("content"));
            if text.is_empty() {
                return None;
            }
            Some(RawAdapterEvent {
                check_basis: docket_spec::CheckBasis::Unknown,
                span_id,
                parent_span_id: None,
                ts,
                source: "codex".to_owned(),
                actor,
                event_type: EventType::Message,
                tool_name: None,
                exit_code: None,
                tokens: None,
                duration_ms: None,
                raw_content: text,
                reasoning: None,
            })
        }
        "custom_tool_call" | "function_call" => {
            let call_id = payload
                .get("call_id")
                .and_then(Value::as_str)
                .unwrap_or(&item_id)
                .to_owned();
            call_spans.insert(call_id, span_id.clone());
            let raw_in = if ptype == "custom_tool_call" {
                payload.get("input")
            } else {
                payload.get("arguments")
            };
            let tool_name = payload
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(ptype)
                .to_owned();
            Some(RawAdapterEvent {
                check_basis: docket_spec::CheckBasis::Unknown,
                span_id,
                parent_span_id: None,
                ts,
                source: "codex".to_owned(),
                actor: Actor::Assistant,
                event_type: EventType::ToolCall,
                tool_name: Some(tool_name),
                exit_code: None,
                tokens: None,
                duration_ms: None,
                raw_content: stringify_field(raw_in),
                reasoning: None,
            })
        }
        "custom_tool_call_output" | "function_call_output" => {
            Some(parse_tool_output_item(payload, seq, ts, call_spans))
        }
        _ => None,
    }
}
