mod parse;

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};

use bytes::Bytes;
use docket_spec::{Actor, HexDigest64, OutcomeOrigin, SafeFilename};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use self::parse::{
    PiHeader, extract_content_blocks, parse_header_obj, parse_stream, read_line_bounded,
    valid_session_id,
};
use crate::codex::RolloutLimits;
use crate::hash::{safe_id_part, truncate_chars};
use crate::{
    AdapterError, DiscoveredSession, RawArtifactData, RawArtifactPayload, SourceAdapter,
    SourceSession, open_regular_source_file, outcome_from_events,
};

const SOURCE: &str = "pi";
const HEADER_PEEK_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct PiAdapter {
    sessions_dir: PathBuf,
    rollout_limits: RolloutLimits,
}

impl PiAdapter {
    #[must_use]
    pub fn new(sessions_dir: PathBuf) -> Self {
        Self {
            sessions_dir,
            rollout_limits: RolloutLimits::default(),
        }
    }

    #[must_use]
    pub const fn with_rollout_limits(mut self, limits: RolloutLimits) -> Self {
        self.rollout_limits = limits;
        self
    }

    #[must_use]
    pub fn sessions_dir(&self) -> &Path {
        &self.sessions_dir
    }

    fn collect_jsonl_files(&self) -> Result<Vec<PathBuf>, AdapterError> {
        let meta = match fs::symlink_metadata(&self.sessions_dir) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(AdapterError::SourceIo(format!(
                    "read Pi sessions directory failed: {e}"
                )));
            }
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(AdapterError::SourceIo(
                "Pi sessions directory must be a regular non-symlink directory".to_owned(),
            ));
        }
        let mut files = Vec::new();
        let entries = fs::read_dir(&self.sessions_dir).map_err(|e| {
            AdapterError::SourceIo(format!("read Pi sessions directory failed: {e}"))
        })?;
        for entry in entries {
            let entry = entry.map_err(|e| {
                AdapterError::SourceIo(format!("read Pi sessions entry failed: {e}"))
            })?;
            let path = entry.path();
            let Ok(entry_meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if entry_meta.file_type().is_symlink() {
                continue;
            }
            if entry_meta.is_file() && is_jsonl_file(&path) {
                files.push(path);
            } else if entry_meta.is_dir() {
                collect_subdir_jsonl(&path, &mut files);
            }
        }
        files.sort();
        Ok(files)
    }

    fn load_file(&self, path: &Path) -> Result<SourceSession, AdapterError> {
        let source_error = |e| AdapterError::SourceIo(format!("open Pi session failed: {e}"));
        let (file, len) = open_regular_source_file(path).map_err(source_error)?;
        if len > self.rollout_limits.max_raw_bytes {
            return Err(AdapterError::OversizedRecord(format!(
                "Pi session exceeds {} byte limit",
                self.rollout_limits.max_raw_bytes
            )));
        }
        let mut capture = Capture::new(file, len, self.rollout_limits);
        let parsed = match parse_stream(&mut capture, self.rollout_limits) {
            Ok(parsed) => parsed,
            Err(_) if capture.oversized => {
                return Err(AdapterError::OversizedRecord(format!(
                    "Pi session exceeds {} byte limit",
                    self.rollout_limits.max_raw_bytes
                )));
            }
            Err(err) => return Err(err),
        };
        capture.drain_remaining()?;
        let (raw_data, raw_sha256) = capture.finish()?;

        let first_user_text = parsed
            .events
            .iter()
            .find(|e| e.actor == Actor::User && !e.raw_content.is_empty())
            .map_or_else(String::new, |e| e.raw_content.clone());
        let title = parsed
            .title
            .filter(|t| !t.trim().is_empty())
            .or_else(|| {
                (!first_user_text.trim().is_empty())
                    .then(|| truncate_chars(first_user_text.trim(), 160))
            })
            .unwrap_or_else(|| parsed.header.id.clone());
        let title = truncate_chars(title.trim(), 200);

        let cwd = parsed.header.cwd;
        let repo_id = cwd
            .as_deref()
            .and_then(crate::infer_repo_id_from_cwd)
            .filter(|id| !crate::has_unsafe_repo_path(id));
        let parent_session_id = parsed
            .header
            .parent_session
            .as_deref()
            .map(|parent| format!("{SOURCE}:{parent}"));
        let linked_native_ids = parsed
            .header
            .parent_session
            .map(|parent| (SOURCE.to_owned(), parent))
            .into_iter()
            .collect();
        let raw_filename =
            SafeFilename::parse(format!("pi_{}.jsonl", safe_id_part(&parsed.header.id)))?;

        Ok(SourceSession {
            source: SOURCE.to_owned(),
            native_id: parsed.header.id.clone(),
            title,
            cwd,
            repo_id,
            branch: None,
            base_commit: None,
            final_commit: None,
            created_at: parsed.created_at,
            updated_at: parsed.updated_at,
            models: parsed.models,
            linked_native_ids,
            parent_session_id,
            first_user_text,
            outcome_origin: OutcomeOrigin::AdapterInferred,
            outcome: outcome_from_events(&parsed.events),
            raw_artifact: RawArtifactPayload {
                artifact_id: format!("{SOURCE}:{}", parsed.header.id),
                source: SOURCE.to_owned(),
                storage_kind: "file".to_owned(),
                source_path: path.to_path_buf(),
                raw_filename,
                raw_data,
                raw_sha256,
            },
            events: parsed.events,
        })
    }
}

fn is_jsonl_file(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("jsonl"))
        && path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| !n.is_empty() && !n.chars().any(char::is_control))
}

fn collect_subdir_jsonl(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_symlink() && meta.is_file() && is_jsonl_file(&path) {
            out.push(path);
        }
    }
}

fn peek_header(path: &Path) -> Option<PiHeader> {
    let (file, _) = open_regular_source_file(path).ok()?;
    let mut reader = BufReader::new(file.take(u64::try_from(HEADER_PEEK_BYTES).unwrap_or(65536)));
    let mut line = Vec::new();
    loop {
        let n = read_line_bounded(&mut reader, &mut line, HEADER_PEEK_BYTES).ok()?;
        if n == 0 {
            return None;
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let Value::Object(record) = serde_json::from_slice::<Value>(&line).ok()? else {
            return None;
        };
        return parse_header_obj(&record);
    }
}

fn discover_file(path: &Path, limits: RolloutLimits) -> Option<DiscoveredSession> {
    let (file, len) = open_regular_source_file(path).ok()?;
    if len > limits.max_raw_bytes {
        return None;
    }
    let mut reader = BufReader::new(file.take(limits.max_stream_bytes.saturating_add(1)));
    let mut line = Vec::new();
    let mut header: Option<PiHeader> = None;
    let mut latest_title: Option<String> = None;
    let mut first_user: Option<String> = None;
    let mut updated_at = String::new();
    let mut stream_bytes = 0u64;

    loop {
        let n = read_line_bounded(&mut reader, &mut line, limits.max_line_bytes).ok()?;
        if n == 0 {
            break;
        }
        stream_bytes = stream_bytes.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if stream_bytes > limits.max_stream_bytes {
            return None;
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let Ok(Value::Object(record)) = serde_json::from_slice::<Value>(&line) else {
            header.as_ref()?;
            continue;
        };
        if header.is_none() {
            let parsed = parse_header_obj(&record)?;
            updated_at.clone_from(&parsed.timestamp);
            header = Some(parsed);
            continue;
        }
        if let Some(ts) = record
            .get("timestamp")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            ts.clone_into(&mut updated_at);
        }
        update_discovery_fields(&record, &mut latest_title, &mut first_user);
    }

    let header = header?;
    let title = latest_title
        .or(first_user)
        .unwrap_or_else(|| header.id.clone());
    let repo_id = header
        .cwd
        .as_deref()
        .and_then(crate::infer_repo_id_from_cwd)
        .filter(|id| !crate::has_unsafe_repo_path(id));

    Some(DiscoveredSession {
        source: SOURCE.to_owned(),
        native_id: header.id,
        title: truncate_chars(title.trim(), 200),
        cwd: header.cwd,
        repo_id,
        updated_at,
    })
}

fn update_discovery_fields(
    record: &Map<String, Value>,
    latest_title: &mut Option<String>,
    first_user: &mut Option<String>,
) {
    match record.get("type").and_then(Value::as_str).unwrap_or("") {
        "session_info" => {
            if let Some(name) = record
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                *latest_title = Some(name.to_owned());
            }
        }
        "message" if first_user.is_none() => {
            if let Some(msg) = record.get("message").and_then(Value::as_object)
                && msg.get("role").and_then(Value::as_str) == Some("user")
            {
                let text = extract_content_blocks(msg.get("content"));
                if !text.trim().is_empty() {
                    *first_user = Some(truncate_chars(text.trim(), 160));
                }
            }
        }
        _ => {}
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
                        "Pi session exceeds {} byte limit",
                        self.limits.max_raw_bytes
                    )));
                }
                Err(e) => {
                    return Err(AdapterError::SourceIo(format!(
                        "read Pi session failed: {e}"
                    )));
                }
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
        let next_total = self
            .total_bytes
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if next_total > self.limits.max_raw_bytes {
            self.oversized = true;
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "Pi session exceeds raw byte limit",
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

impl SourceAdapter for PiAdapter {
    fn source_name(&self) -> &'static str {
        SOURCE
    }

    fn discover(&self) -> Result<Vec<DiscoveredSession>, AdapterError> {
        let mut selected: BTreeMap<String, ((String, Reverse<PathBuf>), DiscoveredSession)> =
            BTreeMap::new();
        for path in self.collect_jsonl_files()? {
            let Some(summary) = discover_file(&path, self.rollout_limits) else {
                continue;
            };
            let rank = (summary.updated_at.clone(), Reverse(path));
            if selected
                .get(&summary.native_id)
                .is_none_or(|(current, _)| rank > *current)
            {
                selected.insert(summary.native_id.clone(), (rank, summary));
            }
        }
        let mut sessions: Vec<DiscoveredSession> =
            selected.into_values().map(|(_, item)| item).collect();
        sessions.sort_by(|a, b| {
            b.updated_at
                .cmp(&a.updated_at)
                .then_with(|| a.native_id.cmp(&b.native_id))
        });
        Ok(sessions)
    }

    fn load_session(&self, native_id: &str) -> Result<SourceSession, AdapterError> {
        let not_found = || AdapterError::NotFound(format!("Pi session not found: {native_id}"));
        if !valid_session_id(native_id) {
            return Err(not_found());
        }
        let mut best: Option<((String, Reverse<PathBuf>), PathBuf)> = None;
        for path in self.collect_jsonl_files()? {
            let Some(header) = peek_header(&path) else {
                continue;
            };
            if header.id != native_id {
                continue;
            }
            let updated = discover_file(&path, self.rollout_limits)
                .map_or(header.timestamp, |summary| summary.updated_at);
            let rank = (updated, Reverse(path.clone()));
            if best.as_ref().is_none_or(|(current, _)| rank > *current) {
                best = Some((rank, path));
            }
        }
        let (_, path) = best.ok_or_else(not_found)?;
        self.load_file(&path)
    }
}
