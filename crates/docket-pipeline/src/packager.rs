use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use chrono::{DateTime, Utc};
use docket_redact::{CasePseudonymizer, PseudonymError, Redactor};
use docket_spec::{
    ArchivePolicy, CaseCard, CaseManifest, CaseManifestInit, CaseSignals, Classification,
    DataRights, EventSpan, HexDigest64, ManifestArtifactEntry, OTF_SCHEMA_VERSION, ProjectMetadata,
    ProvenanceMetadata, RevisionNumber, SafeRelPath, Sensitivity,
};

mod encode;
mod exclusions;
mod publish;

use encode::{check_size, pretty_json, write_event_to, write_pretty_json_to};
use exclusions::{ExcludedPaths, is_tool_event};

pub fn validate_exclude_patterns(patterns: &[String]) -> Result<(), AdapterError> {
    exclusions::validate_exclude_patterns(patterns)
}

use publish::StagedDir;

use crate::blobs::{
    BLOB_THRESHOLD_BYTES, OffloadOutcome, PREVIEW_EDGE_CHARS, offload_event_content,
};
use crate::distiller::{CardDistiller, DeterministicCardDistiller, DistillInput};
use crate::hash::sha256_hex_string;
use crate::linker::LinkedCase;
use crate::{
    AdapterError, DEFAULT_MAX_DECOMPRESSED_BYTES, RawAdapterEvent, RawArtifactData, SourceSession,
};

#[derive(Debug, Clone)]
pub struct StageOptions<'a> {
    pub staging_root: &'a Path,
    pub revision: RevisionNumber,
    pub repo_policy: Option<&'a ArchivePolicy>,
    pub user_policy: Option<&'a ArchivePolicy>,
    pub pseudonymize: bool,
    pub cli_data_rights: Option<DataRights>,
    pub cli_sensitivity: Option<Sensitivity>,
    pub existing_classification: Option<Classification>,
    pub existing_allow_export: Option<bool>,
    pub home_rules_sha: Option<String>,
    pub dotfiles_sha: Option<String>,
    pub refuse_existing_stage_dir: bool,
}

impl<'a> StageOptions<'a> {
    #[must_use]
    pub const fn new(staging_root: &'a Path, revision: RevisionNumber) -> Self {
        Self {
            staging_root,
            revision,
            repo_policy: None,
            user_policy: None,
            pseudonymize: false,
            cli_data_rights: None,
            cli_sensitivity: None,
            existing_classification: None,
            existing_allow_export: None,
            home_rules_sha: None,
            dotfiles_sha: None,
            refuse_existing_stage_dir: true,
        }
    }

    fn should_pseudonymize(&self) -> bool {
        self.pseudonymize
            || self.user_policy.is_some_and(ArchivePolicy::pseudonymize)
            || self.repo_policy.is_some_and(ArchivePolicy::pseudonymize)
    }

    fn resolve_policy(&self, secret: bool) -> (Classification, bool) {
        let resolved = Classification::resolve_layers(
            self.cli_data_rights,
            self.cli_sensitivity,
            self.repo_policy,
            self.user_policy,
            self.existing_classification,
        );
        let classification = if secret {
            Classification::new(resolved.data_rights(), Sensitivity::Secret)
        } else {
            resolved
        };
        let repo_export = self
            .repo_policy
            .and_then(ArchivePolicy::explicit_allow_export);
        let user_export = self
            .user_policy
            .and_then(ArchivePolicy::explicit_allow_export);
        let no_veto = repo_export != Some(false)
            && user_export != Some(false)
            && self.existing_allow_export != Some(false);
        let allow_export = classification.effective_allow_export(no_veto);
        (classification, allow_export)
    }
}

#[derive(Debug, Clone)]
pub struct StagedCase {
    pub stage_dir: PathBuf,
    pub manifest: CaseManifest,
    pub card: CaseCard,
    pub events: Vec<EventSpan>,
    pub blobs: BTreeMap<HexDigest64, Bytes>,
    pub redaction_counts: BTreeMap<String, usize>,
}

struct Redactions<'a> {
    redactor: &'a dyn Redactor,
    counts: BTreeMap<String, usize>,
    secret: bool,
    pseudonyms: Option<CasePseudonymizer>,
}

impl Redactions<'_> {
    fn redact_only(&mut self, value: &str) -> String {
        let redacted = self.redactor.redact(value);
        for (kind, count) in redacted.counts {
            *self.counts.entry(kind).or_default() += count;
        }
        self.secret |= redacted.escalated_secret;
        redacted.text
    }

    fn redact_and_pseudonymize(&mut self, value: &str) -> Result<String, PseudonymError> {
        let text = self.redact_only(value);
        if let Some(case) = &mut self.pseudonyms
            && let std::borrow::Cow::Owned(masked) = case.pseudonymize(&text, &mut self.counts)?
        {
            return Ok(masked);
        }
        Ok(text)
    }

    fn excluded(&mut self) -> String {
        self.secret = true;
        *self.counts.entry("EXCLUDED_PATH".to_owned()).or_default() += 1;
        "[REDACTED:EXCLUDED_PATH]".to_owned()
    }
}

struct OrderedEvent<'a> {
    raw: &'a RawAdapterEvent,
    session: usize,
    nanos: Option<i64>,
    excluded: bool,
}

fn collect_ordered_events<'a>(
    sessions: &'a [SourceSession],
    exclusions: &ExcludedPaths,
) -> Vec<OrderedEvent<'a>> {
    let mut flat = Vec::new();
    for (ordinal, session) in sessions.iter().enumerate() {
        let excluded = exclusions.event_ids(session);
        let start = flat.len();
        let mut last_seen = None;
        for raw in &session.events {
            let at = DateTime::parse_from_rfc3339(&raw.ts)
                .ok()
                .and_then(|dt| dt.with_timezone(&Utc).timestamp_nanos_opt());
            let first_dated = last_seen.is_none() && at.is_some();
            last_seen = at.or(last_seen);
            flat.push(OrderedEvent {
                raw,
                session: ordinal,
                nanos: last_seen,
                excluded: !excluded.is_empty()
                    && is_tool_event(raw)
                    && (excluded.contains(raw.span_id.as_str())
                        || raw
                            .parent_span_id
                            .as_deref()
                            .is_some_and(|id| excluded.contains(id))),
            });
            if first_dated && flat.len() > start + 1 {
                let group = &mut flat[start..];
                group.rotate_right(1);
                for leading in &mut group[1..] {
                    leading.nanos = at;
                }
            }
        }
    }
    flat.sort_by_key(|event| (event.nanos.is_none(), event.nanos));
    flat
}

struct RedactedEvents {
    events: Vec<EventSpan>,
    blobs: BTreeMap<HexDigest64, Bytes>,
    checks: crate::CheckObserver,
}

fn redact_and_offload_events(
    linked: &LinkedCase,
    redactions: &mut Redactions<'_>,
    exclusions: &ExcludedPaths,
    staged: &mut StagedDir,
) -> Result<RedactedEvents, AdapterError> {
    let ordered = collect_ordered_events(&linked.sessions, exclusions);
    let mut events = Vec::with_capacity(ordered.len());
    let mut blobs = BTreeMap::new();
    let mut checks = crate::CheckObserver::default();
    let mut jsonl_writer = staged.open_hashing_writer(
        SafeRelPath::parse("sanitized/events.jsonl")?,
        DEFAULT_MAX_DECOMPRESSED_BYTES,
    )?;

    for (idx, event) in ordered.into_iter().enumerate() {
        let raw = event.raw;
        let (content, reasoning) = if event.excluded {
            (redactions.excluded(), None)
        } else {
            (
                redactions.redact_and_pseudonymize(&raw.raw_content)?,
                raw.reasoning
                    .as_deref()
                    .map(|r| redactions.redact_and_pseudonymize(r))
                    .transpose()?,
            )
        };
        check_size("redacted event content", content.len())?;
        let seq =
            NonZeroU64::new(u64::try_from(idx + 1).unwrap_or(u64::MAX)).unwrap_or(NonZeroU64::MIN);
        let mut span = EventSpan {
            case_id: linked.case_id.clone(),
            seq,
            span_id: raw.span_id.clone(),
            parent_span_id: raw.parent_span_id.clone(),
            ts: raw.ts.clone(),
            source: raw.source.clone(),
            actor: raw.actor,
            event_type: raw.event_type,
            tool_name: raw
                .tool_name
                .as_deref()
                .map(|name| redactions.redact_and_pseudonymize(name))
                .transpose()?,
            exit_code: raw.exit_code,
            tokens: raw.tokens,
            duration_ms: raw.duration_ms,
            content,
            blob_ref: None,
            reasoning,
        };

        checks.observe(&span, event.session, raw.check_basis);
        if let OffloadOutcome::Offloaded { sha256, bytes } =
            offload_event_content(&mut span, BLOB_THRESHOLD_BYTES, PREVIEW_EDGE_CHARS)?
        {
            blobs.insert(sha256, bytes);
        }
        write_event_to(&mut jsonl_writer, &span)?;
        events.push(span);
    }

    jsonl_writer.finish()?;

    Ok(RedactedEvents {
        events,
        blobs,
        checks,
    })
}

fn build_project_and_provenance(
    sessions: &[SourceSession],
    redactions: &mut Redactions<'_>,
    opts: &StageOptions<'_>,
) -> Result<(ProjectMetadata, ProvenanceMetadata), PseudonymError> {
    let repo_id = sessions
        .iter()
        .rev()
        .find_map(|s| s.repo_id.as_deref())
        .map(str::to_owned)
        .or_else(|| {
            sessions
                .iter()
                .rev()
                .find_map(|s| s.cwd.as_deref().and_then(crate::infer_repo_id_from_cwd))
        })
        .map(|r| redactions.redact_only(&r));
    let parent_session_id = sessions
        .first()
        .and_then(|s| s.parent_session_id.as_deref())
        .map(|p| redactions.redact_only(p));
    let cwd_hash = sessions.iter().find_map(|s| s.cwd.as_ref()).map(|p| {
        let normalized = p.to_string_lossy();
        format!("sha256:{}", sha256_hex_string(normalized.as_bytes()))
    });

    let branch = sessions
        .iter()
        .find_map(|s| s.branch.as_deref())
        .map(|b| redactions.redact_and_pseudonymize(b))
        .transpose()?;
    let base_commit = sessions
        .iter()
        .find_map(|s| s.base_commit.as_deref())
        .map(|s| redactions.redact_only(s));
    let final_commit = sessions
        .iter()
        .find_map(|s| s.final_commit.as_deref())
        .map(|s| redactions.redact_only(s));

    let mut clients = Vec::new();
    let mut models = Vec::new();
    let mut seen_models = std::collections::BTreeSet::new();
    for s in sessions {
        if !clients.contains(&s.source) {
            clients.push(s.source.clone());
        }
        for m in &s.models {
            let model = redactions.redact_only(m);
            if seen_models.insert(model.clone()) {
                models.push(model);
            }
        }
    }

    Ok((
        ProjectMetadata {
            repo_id,
            cwd_hash,
            branch,
            base_commit,
            final_commit,
        },
        ProvenanceMetadata {
            clients,
            models: Some(models),
            home_rules_sha: opts
                .home_rules_sha
                .as_deref()
                .map(|s| redactions.redact_only(s)),
            dotfiles_sha: opts
                .dotfiles_sha
                .as_deref()
                .map(|s| redactions.redact_only(s)),
            parent_session_id,
        },
    ))
}

struct ValidatedRawArtifact<'a> {
    raw: &'a crate::RawArtifactPayload,
    paths: Vec<SafeRelPath>,
    entry: ManifestArtifactEntry,
}

fn validate_raw_artifacts(
    sessions: &[SourceSession],
) -> Result<Vec<ValidatedRawArtifact<'_>>, AdapterError> {
    let mut seen_artifact_ids = std::collections::BTreeSet::new();
    let mut seen_raw_stems = std::collections::BTreeSet::new();
    let mut seen_paths = std::collections::BTreeSet::new();
    let mut cumulative_raw_bytes = 0u64;
    let total_artifacts = sessions
        .iter()
        .map(|s| 1 + s.extra_raw_artifacts.len())
        .sum();
    let mut validated = Vec::with_capacity(total_artifacts);

    for session in sessions {
        for raw in session.all_raw_artifacts() {
            if raw.artifact_id.trim().is_empty() {
                return Err(AdapterError::MalformedRecord(
                    "raw artifact_id cannot be empty".to_owned(),
                ));
            }
            if !seen_artifact_ids.insert(raw.artifact_id.as_str()) {
                return Err(AdapterError::MalformedRecord(format!(
                    "duplicate raw artifact id: {}",
                    raw.artifact_id
                )));
            }
            let stem_key = raw.raw_filename.as_str().to_ascii_lowercase();
            if !seen_raw_stems.insert(stem_key) {
                return Err(AdapterError::MalformedRecord(format!(
                    "duplicate raw artifact filename: raw/{}",
                    raw.raw_filename.as_str()
                )));
            }
            let paths = raw.staged_paths()?;
            let size_bytes = raw.total_bytes();
            cumulative_raw_bytes =
                cumulative_raw_bytes
                    .checked_add(size_bytes)
                    .ok_or_else(|| {
                        AdapterError::OversizedRecord(
                            "cumulative raw artifacts exceeded the 64 GiB total raw artifact limit"
                                .to_owned(),
                        )
                    })?;
            if cumulative_raw_bytes > crate::DEFAULT_MAX_RAW_ARTIFACT_BYTES {
                return Err(AdapterError::OversizedRecord(
                    "cumulative raw artifacts exceeded the 64 GiB total raw artifact limit"
                        .to_owned(),
                ));
            }
            for rel in &paths {
                if !seen_paths.insert(rel.clone()) {
                    return Err(AdapterError::MalformedRecord(format!(
                        "duplicate raw artifact filename: {}",
                        rel.as_str()
                    )));
                }
            }
            validated.push(ValidatedRawArtifact {
                raw,
                paths,
                entry: ManifestArtifactEntry {
                    artifact_id: raw.artifact_id.clone(),
                    source: raw.source.clone(),
                    storage_kind: raw.storage_kind.clone(),
                    source_path: raw.source_path.to_string_lossy().into_owned(),
                    raw_sha256: raw.raw_sha256.clone(),
                    size_bytes,
                },
            });
        }
    }

    Ok(validated)
}

fn stream_raw_artifacts(
    validated: Vec<ValidatedRawArtifact<'_>>,
    staged: &mut StagedDir,
) -> Result<Vec<ManifestArtifactEntry>, AdapterError> {
    let mut artifacts = Vec::with_capacity(validated.len());
    for item in validated {
        match &item.raw.raw_data {
            RawArtifactData::Single(bytes) => {
                if let Some(rel) = item.paths.first() {
                    staged.write_bytes(rel, bytes)?;
                }
            }
            RawArtifactData::Chunked(parts) => {
                for (rel, part) in item.paths.iter().zip(parts.iter()) {
                    staged.write_bytes(rel, part)?;
                }
            }
            RawArtifactData::Spool(spool) => {
                for (idx, rel) in item.paths.iter().enumerate() {
                    staged.copy_spool_chunk(rel, spool, idx)?;
                }
            }
        }
        artifacts.push(item.entry);
    }
    Ok(artifacts)
}

fn write_blobs_and_card(
    staged: &mut StagedDir,
    blobs: &BTreeMap<HexDigest64, Bytes>,
    card: &CaseCard,
) -> Result<(), AdapterError> {
    for (digest, blob_bytes) in blobs {
        let rel = SafeRelPath::parse(format!("sanitized/blobs/{digest}.txt"))?;
        staged.write_bytes(&rel, blob_bytes)?;
    }
    let mut card_writer = staged.open_hashing_writer(
        SafeRelPath::parse("distilled/card.json")?,
        DEFAULT_MAX_DECOMPRESSED_BYTES,
    )?;
    write_pretty_json_to(&mut card_writer, card)?;
    card_writer.finish()
}

pub fn stage_case(
    linked: &LinkedCase,
    redactor: &dyn Redactor,
    distiller: Option<&dyn CardDistiller>,
    opts: &StageOptions<'_>,
) -> Result<StagedCase, AdapterError> {
    if linked.sessions.is_empty() {
        return Err(AdapterError::MalformedRecord(
            "cannot stage empty linked case".to_owned(),
        ));
    }
    let primary = &linked.sessions[0];
    let exclusions = ExcludedPaths::compile(opts)?;
    exclusions.check_cwds(&linked.sessions)?;
    let validated_raw = validate_raw_artifacts(&linked.sessions)?;

    let mut staged = StagedDir::create(
        opts.staging_root,
        linked.case_id.as_str(),
        opts.revision,
        opts.refuse_existing_stage_dir,
    )?;
    let artifacts = stream_raw_artifacts(validated_raw, &mut staged)?;

    let mut redactions = Redactions {
        redactor,
        counts: BTreeMap::new(),
        secret: false,
        pseudonyms: opts.should_pseudonymize().then(CasePseudonymizer::new),
    };
    let RedactedEvents {
        events,
        blobs,
        checks,
    } = redact_and_offload_events(linked, &mut redactions, &exclusions, &mut staged)?;
    let redacted_title = redactions.redact_and_pseudonymize(&primary.title)?;
    let outcome = redactions.redact_and_pseudonymize(&primary.outcome)?;
    let (project, provenance) =
        build_project_and_provenance(&linked.sessions, &mut redactions, opts)?;

    let default_distiller = DeterministicCardDistiller;
    let card_distiller = distiller.unwrap_or(&default_distiller);
    let models_slice = provenance.models.as_deref().unwrap_or(&[]);
    let mut card = card_distiller.distill(&DistillInput {
        case_id: &linked.case_id,
        title: &redacted_title,
        repo_id: project.repo_id.as_deref(),
        parent_session_id: provenance.parent_session_id.as_deref(),
        outcome: &outcome,
        models: models_slice,
        events: &events,
    });

    let evidence = checks.finish(primary.outcome_origin);
    let verification_ran = evidence.checks.passed > 0 || evidence.checks.failed > 0;
    let tests_passed = evidence.checks.tests_passed;
    card.evidence = Some(evidence);
    let (final_class, allow_export) = opts.resolve_policy(redactions.secret);
    write_blobs_and_card(&mut staged, &blobs, &card)?;

    let (files_sha256, files_blake3) = staged.take_hashes();

    let signals = CaseSignals {
        outcome,
        verification_ran,
        tests_passed,
        human_corrections: 0,
        benchmark_candidate: false,
    };

    let manifest = CaseManifest::new(CaseManifestInit {
        schema_version: OTF_SCHEMA_VERSION.to_owned(),
        case_id: linked.case_id.clone(),
        revision: opts.revision,
        data_rights: final_class.data_rights(),
        sensitivity: final_class.sensitivity(),
        allow_export,
        link_confidence: linked.link_confidence,
        project,
        provenance,
        signals,
        artifacts,
        files_sha256,
        files_blake3,
    })?;

    let manifest_json = pretty_json(&manifest)?;
    let stage_dir = staged.commit(&manifest_json)?;

    Ok(StagedCase {
        stage_dir,
        manifest,
        card,
        events,
        blobs,
        redaction_counts: redactions.counts,
    })
}
