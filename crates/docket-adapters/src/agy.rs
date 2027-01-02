mod summaries;
mod transcript;

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use docket_spec::{OutcomeOrigin, SafeFilename};

use self::summaries::{ConversationSummary, load_summaries_for_ids, load_summary_for_id};
use self::transcript::{TranscriptMeta, load_transcript, scan_transcript_meta};
use docket_pipeline::hash::{safe_id_part, truncate_chars};
use docket_pipeline::jsonl_stream::{compare_timestamps, newer_timestamp, valid_native_id};
use docket_pipeline::sqlite_snapshot::DEFAULT_BACKUP_MAX_BYTES;
use docket_pipeline::{
    AdapterError, DiscoveredSession, RawArtifactPayload, RolloutLimits, SourceAdapter,
    SourceSession, outcome_from_events,
};

const SOURCE: &str = "agy";

#[derive(Debug, Clone)]
pub struct AgyAdapter {
    roots: Vec<PathBuf>,
    strict_roots: bool,
    backup_max_bytes: u64,
    limits: RolloutLimits,
}

impl AgyAdapter {
    #[must_use]
    pub fn new(root_dir: PathBuf) -> Self {
        Self {
            roots: vec![root_dir],
            strict_roots: true,
            backup_max_bytes: DEFAULT_BACKUP_MAX_BYTES,
            limits: RolloutLimits::default(),
        }
    }

    #[must_use]
    pub fn from_roots(roots: Vec<PathBuf>) -> Self {
        Self {
            roots,
            strict_roots: false,
            backup_max_bytes: DEFAULT_BACKUP_MAX_BYTES,
            limits: RolloutLimits::default(),
        }
    }

    #[must_use]
    pub const fn with_backup_max_bytes(mut self, max_bytes: u64) -> Self {
        self.backup_max_bytes = max_bytes;
        self
    }

    #[must_use]
    pub const fn with_limits(mut self, limits: RolloutLimits) -> Self {
        self.limits = limits;
        self
    }

    #[must_use]
    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }
}

struct DiscoveredCandidate {
    summary: DiscoveredSession,
    transcript_path: PathBuf,
    db_summary: Option<ConversationSummary>,
}

fn check_regular_dir(path: &Path, strict: bool, label: &str) -> Result<bool, AdapterError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                if strict {
                    return Err(AdapterError::SourceIo(format!(
                        "{label} must be a regular non-symlink directory"
                    )));
                }
                return Ok(false);
            }
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => {
            if strict {
                Err(AdapterError::SourceIo(format!("stat {label} failed: {e}")))
            } else {
                Ok(false)
            }
        }
    }
}

fn locate_transcript_in_conv(
    conv_dir: &Path,
    strict: bool,
) -> Result<Option<PathBuf>, AdapterError> {
    let sys_dir = conv_dir.join(".system_generated");
    if !check_regular_dir(&sys_dir, strict, "Antigravity .system_generated")? {
        return Ok(None);
    }
    let logs_dir = sys_dir.join("logs");
    if !check_regular_dir(&logs_dir, strict, "Antigravity logs directory")? {
        return Ok(None);
    }
    for name in ["transcript.jsonl", "transcript_full.jsonl"] {
        let candidate = logs_dir.join(name);
        match fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    if strict {
                        return Err(AdapterError::SourceIo(
                            "refusing symlink or non-regular Antigravity transcript".to_owned(),
                        ));
                    }
                    return Ok(None);
                }
                return Ok(Some(candidate));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                if strict {
                    return Err(AdapterError::SourceIo(format!(
                        "stat Antigravity transcript failed: {e}"
                    )));
                }
            }
        }
    }
    Ok(None)
}

fn resolve_metadata(
    native_id: &str,
    db: Option<&ConversationSummary>,
    tr: &TranscriptMeta,
) -> (String, Option<PathBuf>, Option<String>, String, String) {
    let cwd = db.and_then(|s| s.cwd.clone());
    let repo_id = cwd
        .as_deref()
        .and_then(docket_pipeline::infer_repo_id_from_cwd);
    let title = db
        .map(|s| s.title.trim())
        .filter(|s| !s.is_empty())
        .map(|s| truncate_chars(s, 160))
        .or_else(|| {
            tr.first_user_text
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| truncate_chars(s, 160))
        })
        .unwrap_or_else(|| native_id.to_owned());
    let created_at = tr.created_at.clone().unwrap_or_default();
    let updated_at = newer_timestamp(
        tr.last_ts.as_deref(),
        db.map(|s| s.last_modified_time.as_str()),
    );
    (title, cwd, repo_id, created_at, updated_at)
}

fn is_better_candidate(candidate: &DiscoveredCandidate, current: &DiscoveredCandidate) -> bool {
    match compare_timestamps(&candidate.summary.updated_at, &current.summary.updated_at) {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => candidate.transcript_path < current.transcript_path,
    }
}

fn insert_dedup(
    selected: &mut BTreeMap<String, DiscoveredCandidate>,
    candidate: DiscoveredCandidate,
) {
    let id = candidate.summary.native_id.clone();
    let replace = selected
        .get(&id)
        .is_none_or(|current| is_better_candidate(&candidate, current));
    if replace {
        selected.insert(id, candidate);
    }
}

impl AgyAdapter {
    fn scan_root_for_all(
        &self,
        root: &Path,
        selected: &mut BTreeMap<String, DiscoveredCandidate>,
    ) -> Result<(), AdapterError> {
        if !check_regular_dir(root, self.strict_roots, "Antigravity root")? {
            return Ok(());
        }
        let brain = root.join("brain");
        if !check_regular_dir(&brain, self.strict_roots, "Antigravity brain directory")? {
            return Ok(());
        }
        let entries = fs::read_dir(&brain).map_err(|e| {
            AdapterError::SourceIo(format!("read Antigravity brain directory failed: {e}"))
        })?;
        let mut found = Vec::new();
        let mut ids = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| {
                AdapterError::SourceIo(format!("read Antigravity brain entry failed: {e}"))
            })?;
            let conv_dir = entry.path();
            let Ok(meta) = fs::symlink_metadata(&conv_dir) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            let Some(conv_id) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !valid_native_id(&conv_id) {
                continue;
            }
            let Some(transcript_path) = locate_transcript_in_conv(&conv_dir, false)? else {
                continue;
            };
            ids.push(conv_id.clone());
            found.push((conv_id, transcript_path));
        }
        let db_map = load_summaries_for_ids(root, &ids, self.backup_max_bytes)?;
        for (conv_id, transcript_path) in found {
            let tr_meta = match scan_transcript_meta(&transcript_path, self.limits) {
                Ok(meta) => meta,
                Err(AdapterError::OversizedRecord(_)) => TranscriptMeta::default(),
                Err(e) => return Err(e),
            };
            let db_summary = db_map.get(&conv_id).cloned();
            let (title, cwd, repo_id, _, updated_at) =
                resolve_metadata(&conv_id, db_summary.as_ref(), &tr_meta);
            insert_dedup(
                selected,
                DiscoveredCandidate {
                    summary: DiscoveredSession {
                        source: SOURCE.to_owned(),
                        native_id: conv_id,
                        title,
                        cwd,
                        repo_id,
                        updated_at,
                    },
                    transcript_path,
                    db_summary,
                },
            );
        }
        Ok(())
    }

    fn locate_candidate(&self, native_id: &str) -> Result<DiscoveredCandidate, AdapterError> {
        if !valid_native_id(native_id) {
            return Err(AdapterError::NotFound(format!(
                "Antigravity session not found: {native_id}"
            )));
        }
        let mut selected = BTreeMap::new();
        let mut rejected_err: Option<AdapterError> = None;
        for root in &self.roots {
            if !check_regular_dir(root, self.strict_roots, "Antigravity root")? {
                continue;
            }
            let brain = root.join("brain");
            if !check_regular_dir(&brain, self.strict_roots, "Antigravity brain directory")? {
                continue;
            }
            let conv_dir = brain.join(native_id);
            match fs::symlink_metadata(&conv_dir) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        let err = AdapterError::SourceIo(
                            "refusing symlink or non-directory Antigravity session".to_owned(),
                        );
                        if self.strict_roots {
                            return Err(err);
                        }
                        rejected_err.get_or_insert(err);
                        continue;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => {
                    let err =
                        AdapterError::SourceIo(format!("stat Antigravity session failed: {e}"));
                    if self.strict_roots {
                        return Err(err);
                    }
                    rejected_err.get_or_insert(err);
                    continue;
                }
            }
            let transcript_path = match locate_transcript_in_conv(&conv_dir, true) {
                Ok(Some(path)) => path,
                Ok(None) => continue,
                Err(err) => {
                    if self.strict_roots {
                        return Err(err);
                    }
                    rejected_err.get_or_insert(err);
                    continue;
                }
            };
            let db_summary = load_summary_for_id(root, native_id, self.backup_max_bytes)?;
            let tr_meta = match scan_transcript_meta(&transcript_path, self.limits) {
                Ok(meta) => meta,
                Err(AdapterError::OversizedRecord(_)) => TranscriptMeta::default(),
                Err(e) => return Err(e),
            };
            let (title, cwd, repo_id, _, updated_at) =
                resolve_metadata(native_id, db_summary.as_ref(), &tr_meta);
            insert_dedup(
                &mut selected,
                DiscoveredCandidate {
                    summary: DiscoveredSession {
                        source: SOURCE.to_owned(),
                        native_id: native_id.to_owned(),
                        title,
                        cwd,
                        repo_id,
                        updated_at,
                    },
                    transcript_path,
                    db_summary,
                },
            );
        }
        if let Some(candidate) = selected.remove(native_id) {
            return Ok(candidate);
        }
        if let Some(err) = rejected_err {
            return Err(err);
        }
        Err(AdapterError::NotFound(format!(
            "Antigravity session not found: {native_id}"
        )))
    }
}

fn derive_outcome(
    db: Option<&ConversationSummary>,
    events: &[docket_pipeline::RawAdapterEvent],
) -> (String, OutcomeOrigin) {
    if let Some(summary) = db
        && (summary.killed
            || summary.status.as_deref().is_some_and(|s| {
                matches!(
                    s.to_ascii_uppercase().as_str(),
                    "ERROR" | "FAILED" | "KILLED"
                )
            }))
    {
        return ("failed".to_owned(), OutcomeOrigin::SessionStatus);
    }
    (outcome_from_events(events), OutcomeOrigin::AdapterInferred)
}

impl SourceAdapter for AgyAdapter {
    fn source_name(&self) -> &'static str {
        SOURCE
    }

    fn discover(&self) -> Result<Vec<DiscoveredSession>, AdapterError> {
        let mut selected = BTreeMap::new();
        for root in &self.roots {
            self.scan_root_for_all(root, &mut selected)?;
        }
        let mut sessions: Vec<DiscoveredSession> =
            selected.into_values().map(|c| c.summary).collect();
        sessions.sort_by(|a, b| {
            compare_timestamps(&b.updated_at, &a.updated_at)
                .then_with(|| a.native_id.cmp(&b.native_id))
        });
        Ok(sessions)
    }

    fn load_session(&self, native_id: &str) -> Result<SourceSession, AdapterError> {
        let candidate = self.locate_candidate(native_id)?;
        let parsed = load_transcript(&candidate.transcript_path, self.limits)?;
        let (title, cwd, repo_id, created_at, updated_at) =
            resolve_metadata(native_id, candidate.db_summary.as_ref(), &parsed.meta);
        let first_user_text = parsed.meta.first_user_text.unwrap_or_default();
        let parent_raw = candidate
            .db_summary
            .as_ref()
            .and_then(|s| s.parent_conversation_id.as_deref())
            .filter(|id| valid_native_id(id) && *id != native_id);
        let parent_session_id = parent_raw.map(|id| format!("{SOURCE}:{id}"));
        let linked_native_ids = parent_raw
            .map(|id| (SOURCE.to_owned(), id.to_owned()))
            .into_iter()
            .collect();
        let (outcome, outcome_origin) =
            derive_outcome(candidate.db_summary.as_ref(), &parsed.events);
        let raw_filename = SafeFilename::parse(format!("agy_{}.jsonl", safe_id_part(native_id)))?;

        Ok(SourceSession {
            source: SOURCE.to_owned(),
            native_id: native_id.to_owned(),
            title,
            cwd,
            repo_id,
            branch: None,
            base_commit: None,
            final_commit: None,
            created_at,
            updated_at,
            models: parsed.meta.models,
            linked_native_ids,
            parent_session_id,
            first_user_text,
            outcome,
            outcome_origin,
            raw_artifact: RawArtifactPayload {
                artifact_id: format!("{SOURCE}:{native_id}"),
                source: SOURCE.to_owned(),
                storage_kind: "file".to_owned(),
                source_path: candidate.transcript_path,
                raw_filename,
                raw_data: parsed.raw_data,
                raw_sha256: parsed.raw_sha256,
            },
            extra_raw_artifacts: Vec::new(),
            events: parsed.events,
        })
    }
}
