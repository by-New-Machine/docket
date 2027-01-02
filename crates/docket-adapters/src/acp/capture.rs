use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use docket_spec::HexDigest64;
use serde_json::Value;

use docket_pipeline::RolloutLimits;
use docket_pipeline::hash::truncate_chars;
use docket_pipeline::spool::SpoolReader;
use docket_pipeline::{AdapterError, RawArtifactData, open_regular_source_file};

use super::discover::{file_mtime_iso, validate_cwd_values};
use super::extract::{
    extract_content_text, extract_session_id, extract_timestamp, non_blank, unwrap_update_envelope,
};

const PEEK_HEAD_BYTES: u64 = 64 * 1024;
const PEEK_TAIL_BYTES: u64 = 64 * 1024;
const PEEK_HEAD_LINES: usize = 128;
const PEEK_HEAD_SCAN_CAP: u64 = 4 * 1024 * 1024;

pub(crate) struct AcpPeek {
    pub(crate) session_id: Option<String>,
    pub(crate) title: Option<String>,
    pub(crate) cwd: Option<PathBuf>,
    pub(crate) invalid_cwd: bool,
    pub(crate) updated_at: String,
}

pub(super) struct Capture {
    inner: SpoolReader,
    pub(super) oversized: bool,
}

impl Capture {
    pub(super) fn new(file: File, initial_len: u64, limits: RolloutLimits) -> Self {
        Self {
            inner: SpoolReader::new(file, initial_len, limits),
            oversized: false,
        }
    }

    pub(super) fn drain_remaining(&mut self) -> Result<(), AdapterError> {
        let res = self.inner.drain_remaining("raw ACP stream");
        self.oversized = self.inner.is_oversized();
        res
    }

    pub(super) fn finish(self) -> Result<(RawArtifactData, HexDigest64), AdapterError> {
        self.inner.finish()
    }
}

impl Read for Capture {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let res = self.inner.read(buf);
        self.oversized = self.inner.is_oversized();
        res
    }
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
            Err(e) => {
                return Err(AdapterError::MalformedRecord(format!(
                    "ACP stream read failed: {e}"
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
                "ACP stream line exceeds {max_line_bytes} byte limit"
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

enum PeekLine {
    Eof,
    Line,
    SkippedLong,
}

fn read_peek_line(
    reader: &mut impl BufRead,
    out: &mut Vec<u8>,
    max_capture: usize,
    max_line_bytes: usize,
) -> Result<PeekLine, AdapterError> {
    out.clear();
    let mut total = 0usize;
    let mut skipped = false;
    loop {
        let available = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(AdapterError::MalformedRecord(format!(
                    "ACP stream read failed: {e}"
                )));
            }
        };
        if available.is_empty() {
            return Ok(if total == 0 {
                PeekLine::Eof
            } else if skipped {
                PeekLine::SkippedLong
            } else {
                PeekLine::Line
            });
        }
        let (consume, found_newline) = match available.iter().position(|&b| b == b'\n') {
            Some(idx) => (idx + 1, true),
            None => (available.len(), false),
        };
        if total.saturating_add(consume) > max_line_bytes {
            return Err(AdapterError::OversizedRecord(format!(
                "ACP stream line exceeds {max_line_bytes} byte limit"
            )));
        }
        if !skipped {
            if out.len().saturating_add(consume) <= max_capture {
                out.extend_from_slice(&available[..consume]);
            } else {
                out.clear();
                skipped = true;
            }
        }
        reader.consume(consume);
        total += consume;
        if found_newline {
            return Ok(if skipped {
                PeekLine::SkippedLong
            } else {
                PeekLine::Line
            });
        }
    }
}

/// Lightweight read-only metadata peek for discovery with guaranteed `updated_at`
/// parity against `load_acp_stream()`.
pub(crate) fn peek_acp_stream(path: &Path, limits: RolloutLimits) -> Result<AcpPeek, AdapterError> {
    let source_error = |e| AdapterError::SourceIo(format!("open ACP stream failed: {e}"));
    let (mut file, len) = open_regular_source_file(path).map_err(source_error)?;
    let file_mtime = file_mtime_iso(&file);

    let mut session_id = None;
    let mut explicit_title = None;
    let mut first_user = String::new();
    let mut collecting_user = false;
    let mut user_done = false;
    let mut cwd = None;
    let mut invalid_cwd = false;
    let mut head_last_ts = None;

    let head_scan_cap = PEEK_HEAD_SCAN_CAP.min(limits.max_stream_bytes);
    let capture_cap = usize::try_from(PEEK_HEAD_BYTES)
        .unwrap_or(65_536)
        .min(limits.max_line_bytes);
    let mut reader = BufReader::new((&mut file).take(head_scan_cap));
    let mut line = Vec::new();
    for _ in 0..PEEK_HEAD_LINES {
        match read_peek_line(&mut reader, &mut line, capture_cap, limits.max_line_bytes) {
            Ok(PeekLine::Eof) | Err(_) => break,
            Ok(PeekLine::SkippedLong) => continue,
            Ok(PeekLine::Line) => {}
        }
        let Ok(Value::Object(record)) = serde_json::from_slice::<Value>(&line) else {
            continue;
        };
        let Some((params, update)) = unwrap_update_envelope(&record) else {
            continue;
        };
        if session_id.is_none()
            && let Some(id) = extract_session_id(&record, params, update)
        {
            session_id = Some(id.to_owned());
        }
        match validate_cwd_values([
            update.get("cwd"),
            params.and_then(|p| p.get("cwd")),
            record.get("cwd"),
        ]) {
            Ok(Some(valid)) if cwd.is_none() => cwd = Some(valid),
            Ok(_) => {}
            Err(_) => invalid_cwd = true,
        }
        if let Some(ts) = extract_timestamp(&record, params, update) {
            head_last_ts = Some(ts);
        }
        match non_blank(update.get("sessionUpdate")) {
            Some("user_message_chunk") if !user_done => {
                let piece = extract_content_text(update.get("content"), "");
                if !piece.is_empty() {
                    collecting_user = true;
                    if first_user.chars().count() < 200 {
                        first_user.push_str(&piece);
                    }
                }
            }
            Some("session_info_update" | "turn_completed" | "plan") => {
                if collecting_user {
                    user_done = true;
                }
                if explicit_title.is_none()
                    && let Some(title) = non_blank(update.get("title"))
                {
                    explicit_title = Some(truncate_chars(title, 200));
                }
            }
            Some(_) if collecting_user => {
                user_done = true;
            }
            Some(_) | None => {}
        }
    }

    let tail_ts = read_tail_timestamp(&mut file, len);
    let last_ts = if tail_ts.is_some() {
        tail_ts
    } else if len > PEEK_TAIL_BYTES {
        scan_last_timestamp(&mut file, limits).or(head_last_ts)
    } else {
        head_last_ts
    };

    let title = explicit_title.or_else(|| {
        let trimmed = first_user.trim();
        (!trimmed.is_empty()).then(|| truncate_chars(trimmed, 160))
    });

    Ok(AcpPeek {
        session_id,
        title,
        cwd,
        invalid_cwd,
        updated_at: last_ts.unwrap_or(file_mtime),
    })
}

fn read_tail_timestamp(file: &mut File, len: u64) -> Option<String> {
    let start = len.saturating_sub(PEEK_TAIL_BYTES.saturating_add(1));
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut tail = Vec::new();
    file.take(PEEK_TAIL_BYTES.saturating_add(1))
        .read_to_end(&mut tail)
        .ok()?;
    let slice = if start == 0 {
        tail.as_slice()
    } else {
        tail.splitn(2, |b| *b == b'\n').nth(1).unwrap_or_default()
    };
    slice.rsplit(|b| *b == b'\n').find_map(|raw_line| {
        let Value::Object(record) = serde_json::from_slice::<Value>(raw_line).ok()? else {
            return None;
        };
        let (params, update) = unwrap_update_envelope(&record)?;
        extract_timestamp(&record, params, update)
    })
}

fn scan_last_timestamp(file: &mut File, limits: RolloutLimits) -> Option<String> {
    file.seek(SeekFrom::Start(0)).ok()?;
    let mut reader = BufReader::new(file.take(limits.max_stream_bytes));
    let mut line = Vec::new();
    let mut last_ts = None;
    while let Ok(n) = read_line_bounded(&mut reader, &mut line, limits.max_line_bytes) {
        if n == 0 {
            break;
        }
        if let Ok(Value::Object(record)) = serde_json::from_slice::<Value>(&line)
            && let Some((params, update)) = unwrap_update_envelope(&record)
            && let Some(ts) = extract_timestamp(&record, params, update)
        {
            last_ts = Some(ts);
        }
    }
    last_ts
}
