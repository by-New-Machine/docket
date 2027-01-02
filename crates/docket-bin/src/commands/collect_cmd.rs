use std::collections::BTreeSet;

use chrono::{SecondsFormat, Utc};
use clap::Args;
use docket_adapters::{
    AcpAdapter, AgyAdapter, ClaudeAdapter, CodexAdapter, CopilotAdapter, GeminiCliAdapter,
    GrokAdapter, HermesAdapter, OpenCodeAdapter, PiAdapter, T3Adapter, ZedAdapter,
};
use docket_index::{
    DEFAULT_CACHE_MAX_BYTES, DistilledRevisionWrite, IndexReader, IndexedEventInput,
    MAX_INDEXED_EVENTS_PER_CASE, SecureCache, SqliteIndex,
};
use docket_pipeline::hash::sha256_digest;
use docket_pipeline::{
    AdapterError, PolicySessionTarget, SourceAdapter, StageOptions, find_heuristic_codex_match,
    link_sessions, stage_case,
};
use docket_spec::{ArchivePolicy, LinkConfidence, RevisionNumber};
use serde_json::json;

use super::{
    CliDataRights, CliSensitivity, CommandResult, SourcePaths, classification_label, failure,
    invalid_argument, staging,
};
use crate::paths::{VaultPaths, initialize, load_repo_policy, merge_repo_policies};
use docket_index::directory::{MissingDirectory, checked_directory};

#[cfg(test)]
mod tests;

/// One native session and any optional classification overrides.
#[derive(Debug, Args)]
pub struct CollectArgs {
    /// Collect a T3 thread and any linked Codex, Antigravity, `OpenCode`, Grok Build or Claude Code sessions (override default stores with --codex-dir, --agy-dir, --opencode-db, --grok-dir, --claude-dir).
    #[arg(long)]
    pub t3_thread: Option<String>,
    /// Collect a Codex thread by native ID.
    #[arg(long)]
    pub codex_thread: Option<String>,
    /// Collect a Claude Code session by native ID.
    #[arg(long)]
    pub claude_session: Option<String>,
    /// Collect a session from opencode.db by native ID.
    #[arg(long)]
    pub opencode_session: Option<String>,
    /// Collect a Gemini CLI session by native ID.
    #[arg(long)]
    pub gemini_session: Option<String>,
    /// Collect a Zed agent thread by native ID.
    #[arg(long)]
    pub zed_thread: Option<String>,
    /// Collect a Pi coding agent session by native ID.
    #[arg(long)]
    pub pi_session: Option<String>,
    /// Collect a Hermes agent session by native ID.
    #[arg(long)]
    pub hermes_session: Option<String>,
    /// Collect a GitHub Copilot CLI session by native ID.
    #[arg(long)]
    pub copilot_session: Option<String>,
    /// Collect an Antigravity session by native ID.
    #[arg(long)]
    pub agy_session: Option<String>,
    /// Collect a universal ACP session by native ID.
    #[arg(long)]
    pub acp_session: Option<String>,
    /// Collect a Grok Build session by native ID.
    #[arg(long)]
    pub grok_session: Option<String>,
    #[command(flatten)]
    pub plugin: super::discover_cmd::PluginArgs,
    /// Load this native session through the selected plugin.
    #[arg(long)]
    pub plugin_session: Option<String>,
    #[command(flatten)]
    pub inputs: SourcePaths,
    /// Set a rights floor. Existing restrictions still apply.
    #[arg(long, value_enum)]
    pub data_rights: Option<CliDataRights>,
    /// Raise sensitivity without relaxing prior restrictions.
    #[arg(long, value_enum)]
    pub sensitivity: Option<CliSensitivity>,
    /// Try matching a Codex session when a T3 link is missing.
    #[arg(long)]
    pub heuristic_link: bool,
}

enum SelectedSource<'a> {
    T3(&'a str),
    Codex(&'a str),
    Claude(&'a str),
    OpenCode(&'a str),
    GeminiCli(&'a str),
    Zed(&'a str),
    Pi(&'a str),
    Hermes(&'a str),
    Copilot(&'a str),
    Agy(&'a str),
    Acp(&'a str),
    Grok(&'a str),
    Plugin(&'a str),
}

fn select_source(args: &CollectArgs) -> Result<SelectedSource<'_>, (u8, String)> {
    const SOURCE_FLAGS: &str = "--t3-thread, --codex-thread, --claude-session, --opencode-session, \
                                --gemini-session, --zed-thread, --pi-session, --hermes-session, \
                                --copilot-session, --agy-session, --acp-session, --grok-session, \
                                or --plugin-*";
    let mut selected = None;
    for candidate in [
        args.t3_thread.as_deref().map(SelectedSource::T3),
        args.codex_thread.as_deref().map(SelectedSource::Codex),
        args.claude_session.as_deref().map(SelectedSource::Claude),
        args.opencode_session
            .as_deref()
            .map(SelectedSource::OpenCode),
        args.gemini_session
            .as_deref()
            .map(SelectedSource::GeminiCli),
        args.zed_thread.as_deref().map(SelectedSource::Zed),
        args.pi_session.as_deref().map(SelectedSource::Pi),
        args.hermes_session.as_deref().map(SelectedSource::Hermes),
        args.copilot_session.as_deref().map(SelectedSource::Copilot),
        args.agy_session.as_deref().map(SelectedSource::Agy),
        args.acp_session.as_deref().map(SelectedSource::Acp),
        args.grok_session.as_deref().map(SelectedSource::Grok),
    ]
    .into_iter()
    .flatten()
    {
        if selected.is_some() {
            return Err(invalid_argument(format!(
                "specify only one source flag at a time ({SOURCE_FLAGS})"
            )));
        }
        selected = Some(candidate);
    }
    if args.plugin.selected() || args.plugin_session.is_some() {
        if selected.is_some() {
            return Err(invalid_argument(format!(
                "specify only one source flag at a time ({SOURCE_FLAGS})"
            )));
        }
        let (Some(_), Some(_), Some(session)) = (
            &args.plugin.binary,
            &args.plugin.name,
            args.plugin_session.as_deref(),
        ) else {
            return Err(invalid_argument(
                "plugin collection requires --plugin-bin, --plugin-name, and --plugin-session",
            ));
        };
        selected = Some(SelectedSource::Plugin(session));
    }
    selected.ok_or_else(|| invalid_argument(format!("specify one source: {SOURCE_FLAGS}")))
}

fn resolve_linked_case(
    paths: &VaultPaths,
    args: &CollectArgs,
) -> Result<docket_pipeline::LinkedCase, (u8, String)> {
    let inputs = &args.inputs;
    let (source, id): (Box<dyn SourceAdapter>, &str) = match select_source(args)? {
        SelectedSource::T3(id) => (Box::new(T3Adapter::new(inputs.t3_db())), id),
        SelectedSource::Codex(id) => (Box::new(CodexAdapter::new(inputs.codex_dir())), id),
        SelectedSource::Claude(id) => (Box::new(ClaudeAdapter::new(inputs.claude_dir())), id),
        SelectedSource::OpenCode(id) => (Box::new(OpenCodeAdapter::new(inputs.opencode_db())), id),
        SelectedSource::GeminiCli(id) => (Box::new(GeminiCliAdapter::new(inputs.gemini_dir())), id),
        SelectedSource::Zed(id) => (Box::new(ZedAdapter::new(inputs.zed_db())), id),
        SelectedSource::Pi(id) => (Box::new(PiAdapter::new(inputs.pi_dir())), id),
        SelectedSource::Hermes(id) => (Box::new(HermesAdapter::new(inputs.hermes_db())), id),
        SelectedSource::Copilot(id) => {
            let (dir, _) = inputs.resolve_copilot_dir().map_err(invalid_argument)?;
            (Box::new(CopilotAdapter::new(dir)), id)
        }
        SelectedSource::Agy(id) => {
            let (adapter, _) = inputs.resolve_agy_adapter().map_err(invalid_argument)?;
            let adapter = adapter.unwrap_or_else(|| AgyAdapter::from_roots(Vec::new()));
            (Box::new(adapter), id)
        }
        SelectedSource::Acp(id) => {
            let (dir, _) = inputs.resolve_acp_dir().map_err(invalid_argument)?;
            (Box::new(AcpAdapter::new(dir)), id)
        }
        SelectedSource::Grok(id) => {
            let (dir, _) = inputs.resolve_grok_dir().map_err(invalid_argument)?;
            (Box::new(GrokAdapter::new(dir)), id)
        }
        SelectedSource::Plugin(session) => {
            (Box::new(args.plugin.adapter(paths, Vec::new())?), session)
        }
    };
    load_linked_case(source.as_ref(), id, inputs, args.heuristic_link, false)
        .map_err(LoadCaseError::into_collect_command)
}

pub(super) enum LoadCaseError {
    ExcludedPath,
    Skippable(&'static str),
    Fatal(String),
}

impl LoadCaseError {
    pub(super) fn into_message(self) -> String {
        match self {
            Self::ExcludedPath => "collection refused by exclude_paths".to_owned(),
            Self::Skippable(reason) => reason.to_owned(),
            Self::Fatal(message) => message,
        }
    }

    pub(super) fn into_collect_command(self) -> (u8, String) {
        match self {
            Self::ExcludedPath => failure("collection refused by exclude_paths"),
            other => invalid_argument(other.into_message()),
        }
    }
}

pub(super) enum CollectError {
    ExcludedPath,
    Skippable(&'static str),
    Command(u8, String),
}

impl From<AdapterError> for CollectError {
    fn from(error: AdapterError) -> Self {
        match error {
            AdapterError::InvalidPolicy(msg) => Self::Command(2, msg),
            AdapterError::Pseudonym(_) => Self::Skippable("case pseudonym limit exceeded"),
            AdapterError::ExcludedPath(_) => Self::ExcludedPath,
            AdapterError::MalformedRecord(_) => Self::Skippable("malformed source record"),
            AdapterError::OversizedRecord(_) => Self::Skippable("source record exceeds size limit"),
            other => Self::Command(1, other.to_string()),
        }
    }
}

impl CollectError {
    pub(super) fn into_command(self) -> (u8, String) {
        match self {
            Self::ExcludedPath => failure("collection refused by exclude_paths"),
            Self::Skippable(reason) => failure(reason),
            Self::Command(code, message) => (code, message),
        }
    }
}

fn linked_adapter_for_provider(
    provider: &str,
    inputs: &SourcePaths,
) -> Result<Option<Box<dyn SourceAdapter>>, String> {
    match provider {
        "codex" => {
            let dir = inputs.codex_dir();
            Ok(
                (inputs.codex_dir.is_some() || super::discover_cmd::codex_state(&dir))
                    .then(|| Box::new(CodexAdapter::new(dir)) as Box<dyn SourceAdapter>),
            )
        }
        "antigravity" | "agy" => inputs
            .resolve_agy_adapter()
            .map(|(adapter, _)| adapter.map(|a| Box::new(a) as Box<dyn SourceAdapter>)),
        "opencode" => {
            let db = inputs.opencode_db();
            Ok(
                (inputs.opencode_db.is_some() || super::discover_cmd::is_regular_file(&db))
                    .then(|| Box::new(OpenCodeAdapter::new(db)) as Box<dyn SourceAdapter>),
            )
        }
        "claude" | "claudeAgent" | "claude-code" => {
            let dir = inputs.claude_dir();
            Ok(
                (inputs.claude_dir.is_some() || super::discover_cmd::is_regular_dir(&dir))
                    .then(|| Box::new(ClaudeAdapter::new(dir)) as Box<dyn SourceAdapter>),
            )
        }
        "grok" | "grok-build" => {
            let (dir, explicit) = inputs.resolve_grok_dir()?;
            Ok((explicit || super::discover_cmd::is_regular_dir(&dir))
                .then(|| Box::new(GrokAdapter::new(dir)) as Box<dyn SourceAdapter>))
        }
        _ => Ok(None),
    }
}

pub(super) fn load_linked_case(
    source: &dyn SourceAdapter,
    id: &str,
    inputs: &SourcePaths,
    heuristic_link: bool,
    skip_malformed_linked: bool,
) -> Result<docket_pipeline::LinkedCase, LoadCaseError> {
    let session = source.load_session(id).map_err(|err| match err {
        AdapterError::MalformedRecord(_) => LoadCaseError::Skippable("malformed source record"),
        AdapterError::OversizedRecord(_) => {
            LoadCaseError::Skippable("source record exceeds size limit")
        }
        AdapterError::NotFound(_) => LoadCaseError::Skippable("session not found"),
        AdapterError::ExcludedPath(_) => LoadCaseError::ExcludedPath,
        other => LoadCaseError::Fatal(super::discover_cmd::adapter_error(other)),
    })?;
    if session.source != "t3" {
        return link_sessions(session, Vec::new(), LinkConfidence::Exact)
            .map_err(|e| LoadCaseError::Fatal(e.to_string()));
    }
    let mut linked_sessions = Vec::new();
    let mut seen_linked = BTreeSet::new();
    let mut confidence = LinkConfidence::Exact;
    for (src, cid) in &session.linked_native_ids {
        let adapter = match linked_adapter_for_provider(src, inputs) {
            Ok(Some(adapter)) => adapter,
            Ok(None) => continue,
            Err(msg) => {
                return Err(LoadCaseError::Fatal(format!(
                    "failed to load linked {src} session: {msg}"
                )));
            }
        };
        match adapter.load_session(cid) {
            Ok(linked) => {
                if seen_linked.insert((linked.source.clone(), linked.native_id.clone())) {
                    linked_sessions.push(linked);
                }
            }
            Err(AdapterError::NotFound(_)) => {}
            Err(AdapterError::MalformedRecord(_) | AdapterError::OversizedRecord(_))
                if skip_malformed_linked => {}
            Err(e) => {
                return Err(LoadCaseError::Fatal(format!(
                    "failed to load linked {src} session: {}",
                    super::discover_cmd::adapter_error(e)
                )));
            }
        }
    }
    if linked_sessions.is_empty() && heuristic_link {
        let codex = CodexAdapter::new(inputs.codex_dir());
        if let Ok(summaries) = codex.list_summaries()
            && let Some(matched_id) = find_heuristic_codex_match(&session, &summaries)
            && let Ok(cs) = codex.load_session(&matched_id)
        {
            linked_sessions.push(cs);
            confidence = LinkConfidence::Heuristic;
        }
    }
    link_sessions(session, linked_sessions, confidence)
        .map_err(|e| LoadCaseError::Fatal(e.to_string()))
}

fn load_effective_repo_policy(
    linked: &docket_pipeline::LinkedCase,
) -> Result<Option<ArchivePolicy>, String> {
    let mut seen_cwds = BTreeSet::new();
    let mut found = Vec::new();
    for sess in &linked.sessions {
        if let Some(cwd) = sess.cwd.as_deref().filter(|p| !p.as_os_str().is_empty())
            && seen_cwds.insert(cwd.to_path_buf())
            && let Some(policy) = load_repo_policy(Some(cwd))?
        {
            found.push(policy);
        }
    }
    merge_repo_policies(&found)
}

pub(super) async fn cmd_collect(
    paths: &VaultPaths,
    args: &CollectArgs,
    as_json: bool,
) -> Result<String, (u8, String)> {
    paths.load_validated_policy().map_err(invalid_argument)?;
    let linked = resolve_linked_case(paths, args)?;
    load_effective_repo_policy(&linked).map_err(invalid_argument)?;
    initialize(paths).await?;
    let index = SqliteIndex::open(&paths.index_db).map_err(failure)?;
    let (staged, effective) =
        collect_linked(paths, &index, &linked, args.data_rights, args.sensitivity)
            .map_err(CollectError::into_command)?;
    format_collect_output(&staged, effective, as_json)
}

pub(super) fn collect_linked(
    paths: &VaultPaths,
    index: &SqliteIndex,
    linked: &docket_pipeline::LinkedCase,
    rights: Option<CliDataRights>,
    sensitivity: Option<CliSensitivity>,
) -> Result<(docket_pipeline::StagedCase, docket_spec::Classification), CollectError> {
    let user_policy = match paths
        .load_validated_policy()
        .map_err(|e| CollectError::Command(2, e))?
    {
        Some((policy, rules)) => {
            let targets: Vec<PolicySessionTarget<'_>> = linked
                .sessions
                .iter()
                .map(|sess| {
                    PolicySessionTarget::new(
                        sess.repo_id.as_deref().filter(|s| !s.is_empty()),
                        sess.cwd.as_deref().filter(|p| !p.as_os_str().is_empty()),
                    )
                })
                .collect();
            Some(
                rules
                    .resolve_for_sessions(&policy, &targets)
                    .map_err(|e| CollectError::Command(2, e.to_string()))?,
            )
        }
        None => None,
    };
    let repo_policy =
        load_effective_repo_policy(linked).map_err(|e| CollectError::Command(2, e))?;
    let redactor = super::redactor(user_policy.as_ref(), repo_policy.as_ref())
        .map_err(|(code, msg)| CollectError::Command(code, msg))?;
    let existing = index
        .get_case(&linked.case_id)
        .map_err(|e| CollectError::Command(1, e.to_string()))?;
    let next_rev_u32 = existing
        .as_ref()
        .map_or(1, |c| c.latest_revision.get().saturating_add(1));
    let revision =
        RevisionNumber::new(next_rev_u32).map_err(|e| CollectError::Command(1, e.to_string()))?;

    let staged = stage_case(
        linked,
        &redactor,
        None,
        &StageOptions {
            repo_policy: repo_policy.as_ref(),
            user_policy: user_policy.as_ref(),
            cli_data_rights: rights.map(Into::into),
            cli_sensitivity: sensitivity.map(Into::into),
            existing_classification: existing.as_ref().map(|c| c.classification),
            existing_allow_export: existing.as_ref().map(|c| c.allow_export),
            ..StageOptions::new(&paths.staging_dir, revision)
        },
    )?;

    let purge_cache = || -> Result<(), CollectError> {
        let cache = SecureCache::new(paths.cache_dir.clone(), DEFAULT_CACHE_MAX_BYTES)
            .map_err(|e| CollectError::Command(1, e.to_string()))?;
        cache
            .purge_case(&linked.case_id)
            .map_err(|e| CollectError::Command(1, e.to_string()))
    };
    let should_purge_before_err = staged.manifest.classification().is_vault_only()
        || existing
            .as_ref()
            .is_some_and(|c| c.classification.is_vault_only());

    let effective = match record_staged(index, linked, &staged) {
        Ok(effective) => effective,
        Err(original) => {
            let committed_vault_only = should_purge_before_err
                || index
                    .get_case(&linked.case_id)
                    .ok()
                    .flatten()
                    .is_some_and(|c| c.classification.is_vault_only());
            if committed_vault_only {
                let _ = purge_cache();
            }
            let err = if let Err((_, cleanup)) = staging::rollback(paths, index, &staged) {
                failure(format!(
                    "{}; staging rollback failed: {cleanup}",
                    original.1
                ))
            } else {
                original
            };
            return Err(CollectError::Command(err.0, err.1));
        }
    };
    if effective.is_vault_only() {
        purge_cache()?;
    }
    Ok((staged, effective))
}

fn record_staged(
    index: &SqliteIndex,
    linked: &docket_pipeline::LinkedCase,
    staged: &docket_pipeline::StagedCase,
) -> CommandResult<docket_spec::Classification> {
    let dir = checked_directory(&staged.stage_dir, MissingDirectory::Reject).map_err(failure)?;
    let manifest_bytes = staging::read_file(
        &dir,
        &docket_spec::SafeRelPath::parse("manifest.json").map_err(failure)?,
    )?;
    let manifest_sha256 = sha256_digest(&manifest_bytes).map_err(|e| (1, e.to_string()))?;
    let excerpt = staged
        .events
        .iter()
        .take(12)
        .map(|e| e.content.chars().take(240).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n");
    let now = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let primary = linked
        .sessions
        .first()
        .ok_or_else(|| failure("linked case has no primary session"))?;
    let created_at = if primary.created_at.is_empty() {
        now.clone()
    } else {
        primary.created_at.clone()
    };
    let updated_at = if primary.updated_at.is_empty() {
        now
    } else {
        primary.updated_at.clone()
    };

    let indexed_events: Vec<IndexedEventInput> = if staged.manifest.classification().is_vault_only()
    {
        Vec::new()
    } else {
        staged
            .events
            .iter()
            .take(MAX_INDEXED_EVENTS_PER_CASE)
            .map(IndexedEventInput::from)
            .collect()
    };

    index
        .record_distilled_revision_with_events(
            &DistilledRevisionWrite {
                manifest: staged.manifest.clone(),
                manifest_sha256,
                card: staged.card.clone(),
                sanitized_excerpt: excerpt,
                created_at,
                updated_at,
            },
            &indexed_events,
        )
        .map_err(failure)
}

fn format_collect_output(
    staged: &docket_pipeline::StagedCase,
    effective: docket_spec::Classification,
    as_json: bool,
) -> CommandResult {
    if as_json {
        let payload = json!({
            "case_id": staged.manifest.case_id().as_str(),
            "revision": staged.manifest.revision().get(),
            "stage_dir": staged.stage_dir.display().to_string(),
            "data_rights": effective.data_rights(),
            "sensitivity": effective.sensitivity(),
            "link_confidence": staged.manifest.link_confidence(),
            "artifacts": staged.manifest.artifacts().len(),
            "events": staged.events.len(),
            "blobs": staged.blobs.len(),
            "redaction_counts": staged.redaction_counts,
        });
        super::json_output(&payload)
    } else {
        Ok(format!(
            "Collected {} rev-{} ({}, {} artifacts, {} events, {} blobs)",
            staged.manifest.case_id().as_str(),
            staged.manifest.revision().get(),
            classification_label(effective),
            staged.manifest.artifacts().len(),
            staged.events.len(),
            staged.blobs.len(),
        ))
    }
}
