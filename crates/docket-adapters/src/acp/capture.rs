use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use bytes::Bytes;
use docket_spec::HexDigest64;
use serde_json::Value;
use sha2::{Digest, Sha256};

use docket_pipeline::RolloutLimits;
use docket_pipeline::hash::truncate_chars;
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
    file: File,
    limits: RolloutLimits,
    chunk_cap: usize,
    chunked: bool,
    chunks: Vec<Bytes>,
    current: Vec<u8>,
    total_bytes: u64,
    hasher: Sha256,
    pub(super) oversized: bool,
}

impl Capture {
    pub(super) fn new(file: File, initial_len: u64, limits: RolloutLimits) -> Self {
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

    pub(super) fn drain_remaining(&mut self) -> Result<(), AdapterError> {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match self.read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if self.oversized || e.kind() == io::ErrorKind::FileTooLarge => {
                    return Err(AdapterError::OversizedRecord(format!(
                        "raw ACP stream exceeds {} byte limit",
                        self.limits.max_raw_bytes
                    )));
                }
                Err(e) => {
                    return Err(AdapterError::SourceIo(format!(
                        "read ACP stream failed: {e}"
                    )));
                }
            }
        }
    }

    pub(super) fn finish(mut self) -> Result<(RawArtifactData, HexDigest64), AdapterError> {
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
                    "raw ACP stream exceeds {} byte limit",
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
