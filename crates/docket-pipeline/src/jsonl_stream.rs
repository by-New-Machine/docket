use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;

use docket_spec::{HexDigest64, SafeFilename};

use crate::hash::parse_iso_epoch_ms;
use crate::spool::SpoolReader;
use crate::{
    AdapterError, RawAdapterEvent, RawArtifactData, RolloutLimits, open_regular_source_file,
};

fn is_windows_reserved_name(id: &str) -> bool {
    let stem = id.split('.').next().unwrap_or(id);
    let upper = stem.to_ascii_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || matches!(
            upper.as_bytes(),
            [b'C', b'O', b'M', b'1'..=b'9'] | [b'L', b'P', b'T', b'1'..=b'9']
        )
}

#[must_use]
pub fn valid_native_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 255
        && id.trim() == id
        && !id.chars().any(char::is_control)
        && !id.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|'])
        && id != "."
        && id != ".."
        && !id.ends_with(['.', ' '])
        && !is_windows_reserved_name(id)
        && SafeFilename::parse(id).is_ok()
}

#[must_use]
pub fn event_memory_bytes(event: &RawAdapterEvent) -> u64 {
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

#[must_use]
pub fn newer_timestamp(primary: Option<&str>, fallback: Option<&str>) -> String {
    let a = primary.map(str::trim).filter(|s| !s.is_empty());
    let b = fallback.map(str::trim).filter(|s| !s.is_empty());
    match (a, b) {
        (Some(x), Some(y)) => match (parse_iso_epoch_ms(x), parse_iso_epoch_ms(y)) {
            (Some(mx), Some(my)) if my > mx => y.to_owned(),
            (None, Some(_)) => y.to_owned(),
            _ => x.to_owned(),
        },
        (Some(x), None) => x.to_owned(),
        (None, Some(y)) => y.to_owned(),
        (None, None) => String::new(),
    }
}

#[must_use]
pub fn compare_timestamps(a: &str, b: &str) -> std::cmp::Ordering {
    match (parse_iso_epoch_ms(a), parse_iso_epoch_ms(b)) {
        (Some(ma), Some(mb)) => ma.cmp(&mb).then_with(|| a.cmp(b)),
        (Some(_), None) => std::cmp::Ordering::Greater,
        (None, Some(_)) => std::cmp::Ordering::Less,
        (None, None) => a.cmp(b),
    }
}

fn read_line_bounded(
    reader: &mut impl BufRead,
    out: &mut Vec<u8>,
    max_line_bytes: usize,
    label: &str,
) -> Result<usize, AdapterError> {
    out.clear();
    let mut total = 0usize;
    loop {
        let available = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::FileTooLarge => {
                return Err(AdapterError::OversizedRecord(format!(
                    "{label} exceeds size limit"
                )));
            }
            Err(e) => {
                return Err(AdapterError::SourceIo(format!("read {label} failed: {e}")));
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
                "{label} line exceeds {max_line_bytes} byte limit"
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

fn stream_lines(
    reader: impl Read,
    limits: RolloutLimits,
    label: &str,
    mut on_line: impl FnMut(usize, &[u8]) -> Result<(), AdapterError>,
) -> Result<(), AdapterError> {
    let mut reader = BufReader::new(reader.take(limits.max_stream_bytes.saturating_add(1)));
    let mut stream_bytes = 0u64;
    let mut line = Vec::new();
    let mut line_number = 0usize;
    loop {
        let n = read_line_bounded(&mut reader, &mut line, limits.max_line_bytes, label)?;
        if n == 0 {
            break;
        }
        stream_bytes = stream_bytes.saturating_add(n as u64);
        if stream_bytes > limits.max_stream_bytes {
            return Err(AdapterError::OversizedRecord(format!(
                "{label} exceeds {} byte stream limit",
                limits.max_stream_bytes
            )));
        }
        line_number += 1;
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        on_line(line_number, &line)?;
    }
    Ok(())
}

/// Streams a regular JSONL file line-by-line while capturing chunked raw bytes and SHA-256.
pub fn load_jsonl_stream(
    path: &Path,
    limits: RolloutLimits,
    label: &str,
    on_line: impl FnMut(usize, &[u8]) -> Result<(), AdapterError>,
) -> Result<(RawArtifactData, HexDigest64), AdapterError> {
    let (file, len) = open_regular_source_file(path)
        .map_err(|e| AdapterError::SourceIo(format!("open {label} failed: {e}")))?;
    if len > limits.max_raw_bytes {
        return Err(AdapterError::OversizedRecord(format!(
            "{label} exceeds {} byte limit",
            limits.max_raw_bytes
        )));
    }
    let mut capture = SpoolReader::new(file, len, limits);
    let parse_result = stream_lines(&mut capture, limits, label, on_line);
    match parse_result {
        Ok(()) => {}
        Err(_) if capture.is_oversized() => {
            return Err(AdapterError::OversizedRecord(format!(
                "{label} exceeds {} byte limit",
                limits.max_raw_bytes
            )));
        }
        Err(err) => return Err(err),
    }
    capture.drain_remaining(label)?;
    capture.finish()
}

/// Streams a regular JSONL file line-by-line without buffering raw bytes (for discovery).
pub fn scan_jsonl_stream(
    path: &Path,
    limits: RolloutLimits,
    label: &str,
    on_line: impl FnMut(usize, &[u8]) -> Result<(), AdapterError>,
) -> Result<(), AdapterError> {
    let (file, _len) = open_regular_source_file(path)
        .map_err(|e| AdapterError::SourceIo(format!("open {label} failed: {e}")))?;
    stream_lines(file, limits, label, on_line)
}
