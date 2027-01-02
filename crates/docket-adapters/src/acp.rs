mod capture;
pub(crate) mod discover;
mod extract;
pub(crate) mod stream;

use std::path::{Path, PathBuf};

use docket_spec::{Actor, OutcomeOrigin, SafeFilename};

use docket_pipeline::RolloutLimits;
use docket_pipeline::hash::{safe_id_part, truncate_chars};
use docket_pipeline::{
    AdapterError, DiscoveredSession, RawArtifactPayload, SourceAdapter, SourceSession,
    outcome_from_events,
};

use self::discover::{
    check_source_root, find_direct_nonregular_target, is_valid_native_id, scan_acp_sessions,
};
use self::stream::load_acp_stream;

const SOURCE: &str = "acp";

/// Universal read-only adapter for ACP JSON-RPC 2.0 `session/update` JSONL logs.
#[derive(Debug, Clone)]
pub struct AcpAdapter {
    root_dir: PathBuf,
    limits: RolloutLimits,
}

impl AcpAdapter {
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

impl SourceAdapter for AcpAdapter {
    fn source_name(&self) -> &'static str {
        SOURCE
    }

    fn discover(&self) -> Result<Vec<DiscoveredSession>, AdapterError> {
        let candidates = scan_acp_sessions(&self.root_dir, self.limits)?;
        Ok(candidates
            .into_iter()
            .filter(|item| !item.invalid_cwd)
            .map(|item| {
                let repo_id = item
                    .cwd
                    .as_deref()
                    .and_then(docket_pipeline::infer_repo_id_from_cwd);
                DiscoveredSession {
                    source: SOURCE.to_owned(),
                    native_id: item.native_id,
                    title: item.title,
                    cwd: item.cwd,
                    repo_id,
                    updated_at: item.updated_at,
                }
            })
            .collect())
    }

    fn load_session(&self, native_id: &str) -> Result<SourceSession, AdapterError> {
        if !is_valid_native_id(native_id) {
            return Err(AdapterError::MalformedRecord(
                "invalid ACP session native_id".to_owned(),
            ));
        }
        let Some(checked_root) = check_source_root(&self.root_dir, "ACP")? else {
            return Err(AdapterError::NotFound("ACP session not found".to_owned()));
        };
        if let Some(non_regular) = find_direct_nonregular_target(&checked_root, native_id) {
            // Delegate to open_regular_source_file so symlink/FIFO errors are surfaced consistently.
            let _ = docket_pipeline::open_regular_source_file(&non_regular)
                .map_err(|e| AdapterError::SourceIo(format!("open ACP stream failed: {e}")))?;
        }
        let candidates = scan_acp_sessions(&checked_root, self.limits)?;
        let Some(found) = candidates
            .into_iter()
            .find(|item| item.native_id == native_id)
        else {
            return Err(AdapterError::NotFound("ACP session not found".to_owned()));
        };

        let parsed = load_acp_stream(&found.path, SOURCE, self.limits)?;
        let updated_at = parsed.last_ts.unwrap_or_else(|| parsed.file_mtime.clone());
        let created_at = parsed.first_ts.unwrap_or_else(|| updated_at.clone());
        let first_user_text = parsed
            .events
            .iter()
            .find(|ev| ev.actor == Actor::User && !ev.raw_content.is_empty())
            .map_or_else(String::new, |ev| ev.raw_content.clone());
        let title = parsed
            .title
            .map(|t| truncate_chars(t.trim(), 200))
            .filter(|t| !t.is_empty())
            .or_else(|| {
                let trimmed = first_user_text.trim();
                (!trimmed.is_empty()).then(|| truncate_chars(trimmed, 160))
            })
            .unwrap_or_else(|| native_id.to_owned());
        let repo_id = parsed
            .cwd
            .as_deref()
            .and_then(docket_pipeline::infer_repo_id_from_cwd);
        let outcome = outcome_from_events(&parsed.events);
        let raw_filename = SafeFilename::parse(format!("acp_{}.jsonl", safe_id_part(native_id)))?;

        Ok(SourceSession {
            source: SOURCE.to_owned(),
            native_id: native_id.to_owned(),
            title,
            cwd: parsed.cwd,
            repo_id,
            branch: None,
            base_commit: None,
            final_commit: None,
            created_at,
            updated_at,
            models: parsed.models,
            linked_native_ids: Vec::new(),
            parent_session_id: None,
            first_user_text,
            outcome,
            outcome_origin: OutcomeOrigin::AdapterInferred,
            raw_artifact: RawArtifactPayload {
                artifact_id: format!("{SOURCE}:{native_id}"),
                source: SOURCE.to_owned(),
                storage_kind: "file".to_owned(),
                source_path: found.path,
                raw_filename,
                raw_data: parsed.raw_data,
                raw_sha256: parsed.raw_sha256,
            },
            extra_raw_artifacts: Vec::new(),
            events: parsed.events,
        })
    }
}
