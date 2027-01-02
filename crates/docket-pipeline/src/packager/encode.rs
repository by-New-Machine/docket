use std::io::{self, Write};

use bytes::Bytes;
use docket_spec::EventSpan;
use serde::Serialize;
use serde::ser::{SerializeMap, Serializer};

use crate::{AdapterError, DEFAULT_MAX_DECOMPRESSED_BYTES};

pub(super) fn check_size(kind: &str, bytes: usize) -> Result<(), AdapterError> {
    if bytes as u64 > DEFAULT_MAX_DECOMPRESSED_BYTES {
        return Err(AdapterError::OversizedRecord(format!(
            "{kind} exceeded the 128 MiB per-file staging limit"
        )));
    }
    Ok(())
}

fn map_serde_encode_error(context: &str, error: &serde_json::Error) -> AdapterError {
    if error.io_error_kind() == Some(io::ErrorKind::FileTooLarge) {
        AdapterError::OversizedRecord(format!(
            "{context}: serialized file exceeded the 128 MiB per-file staging limit"
        ))
    } else {
        AdapterError::MalformedRecord(format!("{context}: {error}"))
    }
}

pub(super) fn write_event_to(
    writer: &mut impl Write,
    event: &EventSpan,
) -> Result<(), AdapterError> {
    if event.source == "codex" {
        serde_json::to_writer(&mut *writer, &CodexEventLine(event))
    } else {
        serde_json::to_writer(&mut *writer, event)
    }
    .map_err(|e| map_serde_encode_error("encode sanitized/events.jsonl", &e))?;
    writer.write_all(b"\n").map_err(|e| {
        if e.kind() == io::ErrorKind::FileTooLarge {
            AdapterError::OversizedRecord(e.to_string())
        } else {
            AdapterError::MalformedRecord(e.to_string())
        }
    })
}

pub(super) fn write_pretty_json_to(
    writer: &mut impl Write,
    value: &impl Serialize,
) -> Result<(), AdapterError> {
    serde_json::to_writer_pretty(&mut *writer, value)
        .map_err(|e| map_serde_encode_error("serialize staged JSON failed", &e))?;
    writer.write_all(b"\n").map_err(|e| {
        if e.kind() == io::ErrorKind::FileTooLarge {
            AdapterError::OversizedRecord(e.to_string())
        } else {
            AdapterError::MalformedRecord(e.to_string())
        }
    })
}

pub(super) struct FileBuffer {
    bytes: Vec<u8>,
    limit: u64,
}

impl FileBuffer {
    pub(super) fn new() -> Self {
        Self {
            bytes: Vec::new(),
            limit: DEFAULT_MAX_DECOMPRESSED_BYTES,
        }
    }

    pub(super) fn finish(self) -> Bytes {
        self.bytes.into()
    }
}

impl Write for FileBuffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.bytes.len().saturating_add(buf.len()) as u64 > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "serialized file exceeded the 128 MiB per-file staging limit",
            ));
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn pretty_json(value: &impl Serialize) -> Result<Bytes, AdapterError> {
    let mut buffer = FileBuffer::new();
    write_pretty_json_to(&mut buffer, value)?;
    Ok(buffer.finish())
}

struct CodexEventLine<'a>(&'a EventSpan);

impl Serialize for CodexEventLine<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let ev = self.0;
        let mut line = serializer.serialize_map(None)?;
        line.serialize_entry("case_id", &ev.case_id)?;
        line.serialize_entry("parent_span_id", &ev.parent_span_id)?;
        line.serialize_entry("source", &ev.source)?;
        line.serialize_entry("tool_name", &ev.tool_name)?;
        line.serialize_entry("exit_code", &ev.exit_code)?;
        line.serialize_entry("tokens", &ev.tokens)?;
        line.serialize_entry("duration_ms", &ev.duration_ms)?;
        line.serialize_entry("blob_ref", &ev.blob_ref)?;
        line.serialize_entry("seq", &ev.seq)?;
        line.serialize_entry("span_id", &ev.span_id)?;
        line.serialize_entry("ts", &ev.ts)?;
        line.serialize_entry("actor", &ev.actor)?;
        line.serialize_entry("type", &ev.event_type)?;
        line.serialize_entry("content", &ev.content)?;
        if let Some(reasoning) = &ev.reasoning {
            line.serialize_entry("reasoning", reasoning)?;
        }
        line.end()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_limit_counts_encoded_bytes_and_every_line_break()
    -> Result<(), Box<dyn std::error::Error>> {
        let event: EventSpan = serde_json::from_str(
            r#"{"case_id":"case-001","span_id":"one","seq":1,"ts":"","source":"demo","actor":"tool","type":"tool_result","content":"\u0000\n"}"#,
        )?;
        let length = serde_json::to_vec(&event)?.len() as u64 + 1;
        let mut buffer = FileBuffer::new();
        buffer.limit = 2 * length;
        write_event_to(&mut buffer, &event)?;
        write_event_to(&mut buffer, &event)?;
        assert_eq!(buffer.bytes.len() as u64, buffer.limit);
        assert!(matches!(
            write_event_to(&mut buffer, &event),
            Err(AdapterError::OversizedRecord(_))
        ));
        let mut short = FileBuffer::new();
        short.limit = length - 1;
        assert!(matches!(
            write_event_to(&mut short, &event),
            Err(AdapterError::OversizedRecord(_))
        ));
        Ok(())
    }
}
