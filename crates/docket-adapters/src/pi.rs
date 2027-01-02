mod entry;
mod parse;

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};

use docket_spec::{Actor, OutcomeOrigin, SafeFilename};
use serde_json::Value;

use self::entry::{PiHeader, parse_header_obj, read_line_bounded, valid_session_id};
use self::parse::{discover_stream, parse_stream};
use docket_pipeline::RolloutLimits;
use docket_pipeline::hash::{safe_id_part, truncate_chars};
use docket_pipeline::spool::SpoolReader;
use docket_pipeline::{
    AdapterError, DiscoveredSession, RawArtifactPayload, SourceAdapter, SourceSession,
    open_regular_source_file, outcome_from_events,
};

const SOURCE: &str = "pi";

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
        let mut capture = SpoolReader::new(file, len, self.rollout_limits);
        let parsed = match parse_stream(&mut capture, self.rollout_limits) {
            Ok(parsed) => parsed,
            Err(_) if capture.is_oversized() => {
                return Err(AdapterError::OversizedRecord(format!(
                    "Pi session exceeds {} byte limit",
                    self.rollout_limits.max_raw_bytes
                )));
            }
            Err(err) => return Err(err),
        };
        capture.drain_remaining("Pi session")?;
        let (raw_data, raw_sha256) = capture.finish()?;

        let first_user_text = parsed
            .events
            .iter()
            .find(|e| e.actor == Actor::User && !e.raw_content.is_empty())
            .map_or_else(String::new, |e| e.raw_content.clone());
        let first_user_title = parsed
            .events
            .iter()
            .find(|e| e.actor == Actor::User && !e.raw_content.trim().is_empty())
            .map(|e| truncate_chars(e.raw_content.trim(), 160));
        let title = parsed
            .title
            .filter(|t| !t.trim().is_empty())
            .or(first_user_title)
            .unwrap_or_else(|| parsed.header.id.clone());
        let title = truncate_chars(title.trim(), 200);

        let cwd = parsed.header.cwd;
        let repo_id = cwd
            .as_deref()
            .and_then(docket_pipeline::infer_repo_id_from_cwd)
            .filter(|id| !docket_pipeline::has_unsafe_repo_path(id));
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
            extra_raw_artifacts: Vec::new(),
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

fn peek_header(path: &Path, limits: RolloutLimits) -> Option<PiHeader> {
    let (file, _) = open_regular_source_file(path).ok()?;
    let mut reader = BufReader::new(file.take(limits.max_stream_bytes.saturating_add(1)));
    let mut line = Vec::new();
    let mut read_bytes = 0u64;
    loop {
        let n = read_line_bounded(&mut reader, &mut line, limits.max_line_bytes).ok()?;
        if n == 0 {
            return None;
        }
        read_bytes = read_bytes.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if read_bytes > limits.max_stream_bytes {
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
    let summary = discover_stream(file, limits)?;
    let repo_id = summary
        .header
        .cwd
        .as_deref()
        .and_then(docket_pipeline::infer_repo_id_from_cwd)
        .filter(|id| !docket_pipeline::has_unsafe_repo_path(id));

    Some(DiscoveredSession {
        source: SOURCE.to_owned(),
        native_id: summary.header.id,
        title: summary.title,
        cwd: summary.header.cwd,
        repo_id,
        updated_at: summary.updated_at,
    })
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
        let mut matches = Vec::new();
        for path in self.collect_jsonl_files()? {
            let Some(header) = peek_header(&path, self.rollout_limits) else {
                continue;
            };
            if header.id == native_id {
                matches.push((path, header.timestamp));
            }
        }
        let path = match matches.len() {
            0 => return Err(not_found()),
            1 => matches
                .into_iter()
                .next()
                .map(|(path, _)| path)
                .ok_or_else(not_found)?,
            _ => {
                let mut best: Option<((String, Reverse<PathBuf>), PathBuf)> = None;
                for (path, header_ts) in matches {
                    let updated = discover_file(&path, self.rollout_limits)
                        .map_or(header_ts, |summary| summary.updated_at);
                    let rank = (updated, Reverse(path.clone()));
                    if best.as_ref().is_none_or(|(current, _)| rank > *current) {
                        best = Some((rank, path));
                    }
                }
                best.map(|(_, path)| path).ok_or_else(not_found)?
            }
        };
        self.load_file(&path)
    }
}
