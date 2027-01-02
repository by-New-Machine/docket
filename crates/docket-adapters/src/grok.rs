use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use bytes::Bytes;
use docket_spec::{Actor, OutcomeOrigin, SafeFilename};
use serde_json::Value;

use crate::acp::discover::{
    check_source_root, file_mtime_iso, is_valid_native_id, parse_timestamp_value,
    validate_cwd_values,
};
use crate::acp::stream::{
    MAX_DISTINCT_MODELS, MAX_MODEL_ID_CHARS, load_acp_stream, peek_acp_stream,
};
use docket_pipeline::RolloutLimits;
use docket_pipeline::hash::{safe_id_part, sha256_digest, sha256_hex_string, truncate_chars};
use docket_pipeline::{
    AdapterError, DiscoveredSession, RawArtifactData, RawArtifactPayload, SourceAdapter,
    SourceSession, open_regular_source_file, outcome_from_events,
};

const SOURCE: &str = "grok";
const MAX_GROK_METADATA_BYTES: u64 = 4 * 1024 * 1024;

/// Native read-only adapter for Grok Build sessions (`~/.grok/sessions`).
#[derive(Debug, Clone)]
pub struct GrokAdapter {
    root_dir: PathBuf,
    limits: RolloutLimits,
}

impl GrokAdapter {
    #[must_use]
    pub fn new(root_dir: PathBuf) -> Self {
        Self {
            root_dir,
            limits: RolloutLimits::default(),
        }
    }

    #[must_use]
    pub const fn with_limits(mut self, limits: RolloutLimits) -> Self {
        self.limits = limits;
        self
    }

    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }
}

struct GrokSummary {
    info_id: Option<String>,
    invalid_info_id: bool,
    cwd: Option<PathBuf>,
    invalid_cwd: bool,
    title: Option<String>,
    created_at: Option<String>,
    updated_at: Option<String>,
    current_model_id: Option<String>,
    head_branch: Option<String>,
    head_commit: Option<String>,
}

struct GrokSignals {
    models: Vec<String>,
}

struct SessionDirCandidate {
    dir: PathBuf,
    rel_key: String,
    dir_name: String,
}

fn non_blank(val: Option<&Value>) -> Option<&str> {
    val?.as_str().map(str::trim).filter(|s| !s.is_empty())
}

fn read_dir_sorted(dir: &Path) -> Result<Vec<PathBuf>, AdapterError> {
    let entries = fs::read_dir(dir)
        .map_err(|err| AdapterError::SourceIo(format!("read Grok dir failed: {err}")))?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry
            .map_err(|err| AdapterError::SourceIo(format!("read Grok entry failed: {err}")))?;
        paths.push(entry.path());
    }
    paths.sort();
    Ok(paths)
}

fn read_optional_metadata_json(
    path: &Path,
    label: &str,
    max_bytes: u64,
) -> Result<Option<(Bytes, Value)>, AdapterError> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(AdapterError::SourceIo(format!(
                "stat Grok {label} failed: {err}"
            )));
        }
    }
    let (file, len) = open_regular_source_file(path)
        .map_err(|err| AdapterError::SourceIo(format!("open Grok {label} failed: {err}")))?;
    if len > max_bytes {
        return Err(AdapterError::OversizedRecord(format!(
            "Grok {label} exceeds {max_bytes} byte limit"
        )));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(len).unwrap_or_default());
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| AdapterError::SourceIo(format!("read Grok {label} failed: {err}")))?;
    if bytes.len() as u64 > max_bytes {
        return Err(AdapterError::OversizedRecord(format!(
            "Grok {label} exceeds {max_bytes} byte limit"
        )));
    }
    let parsed: Value = serde_json::from_slice(&bytes)
        .map_err(|_| AdapterError::MalformedRecord(format!("invalid Grok {label} JSON")))?;
    Ok(Some((Bytes::from(bytes), parsed)))
}

fn parse_summary(value: &Value) -> GrokSummary {
    let raw_id = non_blank(value.pointer("/info/id")).or_else(|| non_blank(value.get("id")));
    let (info_id, invalid_info_id) = match raw_id {
        Some(id) if is_valid_native_id(id) => (Some(id.to_owned()), false),
        Some(_) => (None, true),
        None => (None, false),
    };
    let (cwd, invalid_cwd) = match validate_cwd_values([
        value.pointer("/info/cwd"),
        value.get("cwd"),
        value.get("git_root_dir"),
        value.pointer("/info/git_root_dir"),
    ]) {
        Ok(valid) => (valid, false),
        Err(_) => (None, true),
    };
    let title = non_blank(value.get("generated_title"))
        .or_else(|| non_blank(value.get("session_summary")))
        .or_else(|| non_blank(value.pointer("/info/title")))
        .map(|t| truncate_chars(t, 200));
    let created_at = parse_timestamp_value(value.get("created_at"))
        .or_else(|| parse_timestamp_value(value.pointer("/info/created_at")));
    let updated_at = parse_timestamp_value(value.get("last_active_at"))
        .or_else(|| parse_timestamp_value(value.get("updated_at")))
        .or_else(|| parse_timestamp_value(value.pointer("/info/last_active_at")))
        .or_else(|| parse_timestamp_value(value.pointer("/info/updated_at")))
        .or_else(|| created_at.clone());
    let current_model_id = non_blank(value.get("current_model_id"))
        .or_else(|| non_blank(value.pointer("/info/current_model_id")))
        .map(|m| truncate_chars(m, MAX_MODEL_ID_CHARS));
    let head_branch = non_blank(value.get("head_branch"))
        .or_else(|| non_blank(value.pointer("/info/head_branch")))
        .map(str::to_owned);
    let head_commit = non_blank(value.get("head_commit"))
        .or_else(|| non_blank(value.pointer("/info/head_commit")))
        .map(str::to_owned);

    GrokSummary {
        info_id,
        invalid_info_id,
        cwd,
        invalid_cwd,
        title,
        created_at,
        updated_at,
        current_model_id,
        head_branch,
        head_commit,
    }
}

fn parse_signals(value: &Value) -> GrokSignals {
    let mut models = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push = |model: &str| -> bool {
        if models.len() >= MAX_DISTINCT_MODELS {
            return false;
        }
        let trimmed = model.trim();
        if trimmed.is_empty() {
            return true;
        }
        let bounded = truncate_chars(trimmed, MAX_MODEL_ID_CHARS);
        if seen.insert(bounded.clone()) {
            models.push(bounded);
        }
        models.len() < MAX_DISTINCT_MODELS
    };
    if let Some(primary) =
        non_blank(value.get("primaryModelId")).or_else(|| non_blank(value.get("primary_model_id")))
    {
        let _ = push(primary);
    }
    match value.get("modelsUsed").or_else(|| value.get("models_used")) {
        Some(Value::Array(items)) => {
            for item in items {
                if let Some(model) = non_blank(Some(item))
                    && !push(model)
                {
                    break;
                }
            }
        }
        Some(Value::Object(map)) => {
            for key in map.keys() {
                if !push(key) {
                    break;
                }
            }
        }
        _ => {}
    }
    GrokSignals { models }
}

fn collect_session_dirs(root: &Path) -> Result<Vec<SessionDirCandidate>, AdapterError> {
    let mut out = Vec::new();
    for entry1 in read_dir_sorted(root)? {
        let Ok(meta1) = fs::symlink_metadata(&entry1) else {
            continue;
        };
        if meta1.file_type().is_symlink() || !meta1.is_dir() {
            continue;
        }
        // Support direct `<root>/<session-id>/updates.jsonl` as well as `<root>/<encoded-cwd>/<session-id>/updates.jsonl`.
        if fs::symlink_metadata(entry1.join("updates.jsonl")).is_ok() {
            if let Some(dir_name) = entry1
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_owned)
            {
                let rel_key = entry1
                    .strip_prefix(root)
                    .unwrap_or(&entry1)
                    .to_string_lossy()
                    .into_owned();
                out.push(SessionDirCandidate {
                    dir: entry1,
                    rel_key,
                    dir_name,
                });
            }
            continue;
        }
        let Ok(entries2) = read_dir_sorted(&entry1) else {
            continue;
        };
        for entry2 in entries2 {
            let Ok(meta2) = fs::symlink_metadata(&entry2) else {
                continue;
            };
            if meta2.file_type().is_symlink() || !meta2.is_dir() {
                continue;
            }
            if fs::symlink_metadata(entry2.join("updates.jsonl")).is_ok()
                && let Some(dir_name) = entry2
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(str::to_owned)
            {
                let rel_key = entry2
                    .strip_prefix(root)
                    .unwrap_or(&entry2)
                    .to_string_lossy()
                    .into_owned();
                out.push(SessionDirCandidate {
                    dir: entry2,
                    rel_key,
                    dir_name,
                });
            }
        }
    }
    Ok(out)
}

fn resolve_grok_updated_at(summary: Option<&GrokSummary>, updates_mtime: &str) -> String {
    summary
        .and_then(|s| s.updated_at.clone())
        .unwrap_or_else(|| updates_mtime.to_owned())
}

fn is_absent_or_regular_file(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) => !meta.file_type().is_symlink() && meta.is_file(),
        Err(err) => err.kind() == io::ErrorKind::NotFound,
    }
}

struct ResolvedGrokEntry {
    native_id: String,
    dir: PathBuf,
    summary: Option<GrokSummary>,
    updates_mtime: String,
}

fn scan_grok_entries(
    root: &Path,
    limits: RolloutLimits,
) -> Result<Vec<ResolvedGrokEntry>, AdapterError> {
    let Some(checked_root) = check_source_root(root, "Grok")? else {
        return Ok(Vec::new());
    };
    let candidates = collect_session_dirs(&checked_root)?;
    let mut grouped: BTreeMap<String, Vec<(SessionDirCandidate, Option<GrokSummary>, String)>> =
        BTreeMap::new();
    let meta_cap = MAX_GROK_METADATA_BYTES.min(limits.max_raw_bytes);

    for cand in candidates {
        let updates_path = cand.dir.join("updates.jsonl");
        let Ok((updates_file, _)) = open_regular_source_file(&updates_path) else {
            continue;
        };
        let updates_mtime = file_mtime_iso(&updates_file);
        drop(updates_file);

        let summary_path = cand.dir.join("summary.json");
        let signals_path = cand.dir.join("signals.json");
        if !is_absent_or_regular_file(&summary_path) || !is_absent_or_regular_file(&signals_path) {
            continue;
        }
        let summary = match read_optional_metadata_json(&summary_path, "summary.json", meta_cap) {
            Ok(Some((_, val))) => Some(parse_summary(&val)),
            Ok(None) => None,
            Err(_) => continue,
        };
        if summary.as_ref().is_some_and(|s| s.invalid_info_id) {
            continue;
        }
        let base_id = match summary.as_ref().and_then(|s| s.info_id.as_deref()) {
            Some(id) => id.to_owned(),
            None if is_valid_native_id(&cand.dir_name) => cand.dir_name.clone(),
            None => continue,
        };
        grouped
            .entry(base_id)
            .or_default()
            .push((cand, summary, updates_mtime));
    }

    let mut resolved = Vec::new();
    for (base_id, mut items) in grouped {
        items.sort_by(|a, b| a.0.rel_key.cmp(&b.0.rel_key));
        let collide = items.len() > 1;
        for (cand, summary, updates_mtime) in items {
            let native_id = if collide {
                let hash = sha256_hex_string(cand.rel_key.as_bytes());
                format!("{}_{}", safe_id_part(&base_id), &hash[..8])
            } else {
                base_id.clone()
            };
            resolved.push(ResolvedGrokEntry {
                native_id,
                dir: cand.dir,
                summary,
                updates_mtime,
            });
        }
    }
    Ok(resolved)
}

fn find_unresolved_dir_by_name(
    root: &Path,
    native_id: &str,
    resolved_dirs: &BTreeSet<PathBuf>,
    meta_cap: u64,
) -> Result<Option<PathBuf>, AdapterError> {
    let candidates = collect_session_dirs(root)?;
    for cand in candidates {
        if cand.dir_name != native_id || resolved_dirs.contains(&cand.dir) {
            continue;
        }
        let summary_path = cand.dir.join("summary.json");
        if is_absent_or_regular_file(&summary_path)
            && let Ok(Some((_, val))) =
                read_optional_metadata_json(&summary_path, "summary.json", meta_cap)
        {
            let parsed = parse_summary(&val);
            if parsed
                .info_id
                .as_deref()
                .is_some_and(|declared| declared != native_id)
            {
                continue;
            }
        }
        return Ok(Some(cand.dir));
    }
    Ok(None)
}

fn build_metadata_artifact(
    native_id: &str,
    kind: &str,
    source_path: PathBuf,
    raw_bytes: Bytes,
) -> Result<RawArtifactPayload, AdapterError> {
    let raw_sha256 = sha256_digest(&raw_bytes)?;
    let raw_filename =
        SafeFilename::parse(format!("grok_{}_{kind}.json", safe_id_part(native_id)))?;
    Ok(RawArtifactPayload {
        artifact_id: format!("{SOURCE}:{native_id}:{kind}"),
        source: SOURCE.to_owned(),
        storage_kind: "file".to_owned(),
        source_path,
        raw_filename,
        raw_data: RawArtifactData::Single(raw_bytes),
        raw_sha256,
    })
}

struct CompanionMetadata {
    summary: Option<GrokSummary>,
    signals: Option<GrokSignals>,
    extra_raw_artifacts: Vec<RawArtifactPayload>,
    remaining_raw_bytes: u64,
}

fn load_companion_metadata(
    session_dir: &Path,
    native_id: &str,
    max_raw_bytes: u64,
) -> Result<CompanionMetadata, AdapterError> {
    let summary_path = session_dir.join("summary.json");
    let signals_path = session_dir.join("signals.json");
    let mut extra_raw_artifacts = Vec::new();
    let mut remaining_raw_bytes = max_raw_bytes;

    let summary_cap = MAX_GROK_METADATA_BYTES.min(remaining_raw_bytes);
    let summary = if let Some((raw_bytes, val)) =
        read_optional_metadata_json(&summary_path, "summary.json", summary_cap)?
    {
        let parsed = parse_summary(&val);
        if parsed.invalid_info_id {
            return Err(AdapterError::MalformedRecord(
                "invalid Grok summary info.id".to_owned(),
            ));
        }
        if parsed.invalid_cwd {
            return Err(AdapterError::MalformedRecord(
                "invalid Grok session cwd".to_owned(),
            ));
        }
        remaining_raw_bytes = remaining_raw_bytes.saturating_sub(raw_bytes.len() as u64);
        extra_raw_artifacts.push(build_metadata_artifact(
            native_id,
            "summary",
            summary_path,
            raw_bytes,
        )?);
        Some(parsed)
    } else {
        None
    };

    let signals_cap = MAX_GROK_METADATA_BYTES.min(remaining_raw_bytes);
    let signals = if let Some((raw_bytes, val)) =
        read_optional_metadata_json(&signals_path, "signals.json", signals_cap)?
    {
        remaining_raw_bytes = remaining_raw_bytes.saturating_sub(raw_bytes.len() as u64);
        let parsed = parse_signals(&val);
        extra_raw_artifacts.push(build_metadata_artifact(
            native_id,
            "signals",
            signals_path,
            raw_bytes,
        )?);
        Some(parsed)
    } else {
        None
    };
    Ok(CompanionMetadata {
        summary,
        signals,
        extra_raw_artifacts,
        remaining_raw_bytes,
    })
}

fn collect_grok_models(
    signals: Option<GrokSignals>,
    summary: Option<&GrokSummary>,
    stream_models: Vec<String>,
) -> Vec<String> {
    let mut models = Vec::new();
    let mut seen_models = BTreeSet::new();
    let mut add_model = |model: String| {
        if models.len() >= MAX_DISTINCT_MODELS {
            return;
        }
        let trimmed = model.trim();
        if trimmed.is_empty() {
            return;
        }
        let bounded = truncate_chars(trimmed, MAX_MODEL_ID_CHARS);
        if seen_models.insert(bounded.clone()) {
            models.push(bounded);
        }
    };
    if let Some(sig) = signals {
        for model in sig.models {
            add_model(model);
        }
    }
    if let Some(model) = summary.and_then(|s| s.current_model_id.clone()) {
        add_model(model);
    }
    for model in stream_models {
        add_model(model);
    }
    models
}

impl SourceAdapter for GrokAdapter {
    fn source_name(&self) -> &'static str {
        SOURCE
    }

    fn discover(&self) -> Result<Vec<DiscoveredSession>, AdapterError> {
        let entries = scan_grok_entries(&self.root_dir, self.limits)?;
        let mut sessions: Vec<DiscoveredSession> = entries
            .into_iter()
            .filter_map(|entry| {
                if entry.summary.as_ref().is_some_and(|s| s.invalid_cwd) {
                    return None;
                }
                let updated_at =
                    resolve_grok_updated_at(entry.summary.as_ref(), &entry.updates_mtime);
                let mut cwd = entry.summary.as_ref().and_then(|s| s.cwd.clone());
                let mut title = entry.summary.as_ref().and_then(|s| s.title.clone());
                if (title.is_none() || cwd.is_none())
                    && let Ok(peek) = peek_acp_stream(&entry.dir.join("updates.jsonl"), self.limits)
                {
                    if peek.invalid_cwd {
                        return None;
                    }
                    if title.is_none() {
                        title = peek.title;
                    }
                    if cwd.is_none() {
                        cwd = peek.cwd;
                    }
                }
                let repo_id = cwd
                    .as_deref()
                    .and_then(docket_pipeline::infer_repo_id_from_cwd);
                Some(DiscoveredSession {
                    source: SOURCE.to_owned(),
                    native_id: entry.native_id.clone(),
                    title: title.unwrap_or(entry.native_id),
                    cwd,
                    repo_id,
                    updated_at,
                })
            })
            .collect();
        sessions.sort_by(|a, b| {
            b.updated_at
                .cmp(&a.updated_at)
                .then_with(|| a.native_id.cmp(&b.native_id))
        });
        Ok(sessions)
    }

    fn load_session(&self, native_id: &str) -> Result<SourceSession, AdapterError> {
        if !is_valid_native_id(native_id) {
            return Err(AdapterError::MalformedRecord(
                "invalid Grok session native_id".to_owned(),
            ));
        }
        let Some(checked_root) = check_source_root(&self.root_dir, "Grok")? else {
            return Err(AdapterError::NotFound("Grok session not found".to_owned()));
        };
        let entries = scan_grok_entries(&checked_root, self.limits)?;
        let resolved_dirs: BTreeSet<PathBuf> = entries.iter().map(|e| e.dir.clone()).collect();
        let meta_cap = MAX_GROK_METADATA_BYTES.min(self.limits.max_raw_bytes);
        let session_dir = entries
            .into_iter()
            .find(|entry| entry.native_id == native_id)
            .map(|entry| entry.dir)
            .map_or_else(
                || find_unresolved_dir_by_name(&checked_root, native_id, &resolved_dirs, meta_cap),
                |dir| Ok(Some(dir)),
            )?
            .ok_or_else(|| AdapterError::NotFound("Grok session not found".to_owned()))?;

        let CompanionMetadata {
            summary,
            signals,
            extra_raw_artifacts,
            remaining_raw_bytes,
        } = load_companion_metadata(&session_dir, native_id, self.limits.max_raw_bytes)?;
        let updates_path = session_dir.join("updates.jsonl");
        let stream_limits = RolloutLimits {
            max_raw_bytes: remaining_raw_bytes,
            ..self.limits
        };
        let parsed = load_acp_stream(&updates_path, SOURCE, stream_limits)?;
        let updated_at = resolve_grok_updated_at(summary.as_ref(), &parsed.file_mtime);
        let created_at = summary
            .as_ref()
            .and_then(|s| s.created_at.clone())
            .or(parsed.first_ts)
            .unwrap_or_else(|| updated_at.clone());
        let cwd = summary.as_ref().and_then(|s| s.cwd.clone()).or(parsed.cwd);
        let repo_id = cwd
            .as_deref()
            .and_then(docket_pipeline::infer_repo_id_from_cwd);
        let first_user_text = parsed
            .events
            .iter()
            .find(|ev| ev.actor == Actor::User && !ev.raw_content.is_empty())
            .map_or_else(String::new, |ev| ev.raw_content.clone());
        let title = summary
            .as_ref()
            .and_then(|s| s.title.clone())
            .or_else(|| {
                parsed
                    .title
                    .map(|t| truncate_chars(t.trim(), 200))
                    .filter(|t| !t.is_empty())
            })
            .or_else(|| {
                let trimmed = first_user_text.trim();
                (!trimmed.is_empty()).then(|| truncate_chars(trimmed, 160))
            })
            .unwrap_or_else(|| native_id.to_owned());
        let models = collect_grok_models(signals, summary.as_ref(), parsed.models);
        let outcome = outcome_from_events(&parsed.events);
        let raw_filename =
            SafeFilename::parse(format!("grok_{}_updates.jsonl", safe_id_part(native_id)))?;

        Ok(SourceSession {
            source: SOURCE.to_owned(),
            native_id: native_id.to_owned(),
            title,
            cwd,
            repo_id,
            branch: summary.as_ref().and_then(|s| s.head_branch.clone()),
            base_commit: summary.as_ref().and_then(|s| s.head_commit.clone()),
            final_commit: None,
            created_at,
            updated_at,
            models,
            linked_native_ids: Vec::new(),
            parent_session_id: None,
            first_user_text,
            outcome,
            outcome_origin: OutcomeOrigin::AdapterInferred,
            raw_artifact: RawArtifactPayload {
                artifact_id: format!("{SOURCE}:{native_id}"),
                source: SOURCE.to_owned(),
                storage_kind: "file".to_owned(),
                source_path: updates_path,
                raw_filename,
                raw_data: parsed.raw_data,
                raw_sha256: parsed.raw_sha256,
            },
            extra_raw_artifacts,
            events: parsed.events,
        })
    }
}
