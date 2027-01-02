mod publish;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use clap::{Args, Subcommand};
use docket_index::{
    DistilledRevisionWrite, IndexedEventInput, MAX_INDEXED_EVENTS_PER_CASE, RebuiltCasePolicy,
    RebuiltRevisionInput, RebuiltVerification, SqliteIndex, build_sanitized_excerpt,
};
use docket_pipeline::hash::{blake3_digest, sha256_digest};
use docket_spec::{
    Blake3Digest, CaseCard, CaseId, CaseManifest, EventSpan, HexDigest64, KeyDomain,
    RevisionNumber, SafeRelPath, SnapshotId,
};
use docket_vault::{
    AgeSanitizedKeyRing, DEFAULT_MAX_DECOMPRESSED_BYTES, MAX_CIPHERTEXT_BYTES, RefKey,
    SanitizedKeyRing, SanitizedVaultReader, VaultBackend, VaultError, domain_for_staged_path,
    open_sanitized_object,
};
use serde::{Deserialize, Serialize};
use tempfile::{Builder as TempDirBuilder, NamedTempFile};
use tokio::task::JoinSet;

use self::publish::{
    load_existing_policies, publish_rebuilt_snapshot, purge_vault_only_cache_entries,
    validate_target,
};
use super::revision::{validate_manifest_binding, verified_meta};
use super::{CommandResult, failure, invalid_argument, json_output, open_primary};
use crate::backend::Backend;
use crate::paths::VaultPaths;

const REFS_PAGE_SIZE: usize = 1_000;
const REBUILD_BATCH_SIZE: usize = 256;
const REBUILD_CONCURRENCY: usize = 8;

/// Rebuild the derived SQLite search index from the encrypted CAS vault.
#[derive(Debug, Args)]
pub struct IndexArgs {
    #[command(subcommand)]
    pub command: IndexCommand,
}

#[derive(Debug, Subcommand)]
pub enum IndexCommand {
    /// Rebuild a standalone SQLite index from encrypted CAS refs and sanitized objects.
    Rebuild {
        /// Write the rebuilt standalone SQLite snapshot to PATH.
        #[arg(long, value_name = "PATH", conflicts_with = "apply")]
        output: Option<PathBuf>,
        /// Atomically replace `<vault_home>/index.sqlite` with the rebuilt snapshot.
        #[arg(long, conflicts_with = "output")]
        apply: bool,
        /// Ignore local-only policy ratchets from an existing `index.sqlite`.
        #[arg(long)]
        fresh: bool,
    },
}

#[derive(Debug, Serialize)]
struct RebuildReport {
    target: String,
    applied: bool,
    cases: usize,
    revisions: usize,
    verified_revisions: usize,
    unverified_revisions: usize,
    vault_only_cases: usize,
    preserved_local_ratchets: usize,
}

#[derive(Default)]
struct RebuildStats {
    cases: usize,
    revisions: usize,
    verified_revisions: usize,
    unverified_revisions: usize,
    vault_only_cases: usize,
    preserved_local_ratchets: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredProof {
    case_id: CaseId,
    revision: RevisionNumber,
    snapshot_id: SnapshotId,
    verified_files: usize,
    verified_at: String,
}

pub(super) async fn run(paths: &VaultPaths, args: IndexArgs, as_json: bool) -> CommandResult {
    match args.command {
        IndexCommand::Rebuild {
            output,
            apply,
            fresh,
        } => {
            let target = match (output, apply) {
                (Some(path), false) => path,
                (None, true) => paths.index_db.clone(),
                _ => {
                    return Err(invalid_argument(
                        "specify either --output PATH or --apply for `docket index rebuild`",
                    ));
                }
            };
            let report = rebuild(paths, &target, apply, fresh).await?;
            if as_json {
                json_output(&report)
            } else {
                Ok(format!(
                    "Rebuilt index at {} ({} cases, {} revisions: {} verified, {} unverified, {} vault_only)",
                    report.target,
                    report.cases,
                    report.revisions,
                    report.verified_revisions,
                    report.unverified_revisions,
                    report.vault_only_cases
                ))
            }
        }
    }
}

async fn read_verified_sanitized(
    vault: &Backend,
    keys: &AgeSanitizedKeyRing,
    manifest: &CaseManifest,
    rel_str: &str,
) -> CommandResult<(Vec<u8>, Blake3Digest, HexDigest64)> {
    let rel = SafeRelPath::parse(rel_str).map_err(failure)?;
    let expected_b3 = manifest
        .files_blake3()
        .get(&rel)
        .ok_or_else(|| failure(format!("manifest missing {rel_str} blake3 digest")))?;
    let expected_sha = manifest
        .files_sha256()
        .get(&rel)
        .ok_or_else(|| failure(format!("manifest missing {rel_str} sha256 digest")))?;
    let ciphertext = vault
        .get_sanitized_object(expected_b3)
        .await
        .map_err(|e| failure(format!("read {rel_str} from vault failed: {e}")))?;
    let plaintext = open_sanitized_object(
        expected_b3,
        &ciphertext,
        keys,
        DEFAULT_MAX_DECOMPRESSED_BYTES,
    )
    .map_err(|e| failure(format!("verify {rel_str} failed: {e}")))?;
    let actual_sha = sha256_digest(&plaintext).map_err(failure)?;
    if actual_sha != *expected_sha {
        return Err(failure(format!(
            "{rel_str} sha256 mismatch: expected {}, got {}",
            expected_sha.as_str(),
            actual_sha.as_str()
        )));
    }
    Ok((
        plaintext.to_vec(),
        expected_b3.clone(),
        expected_sha.clone(),
    ))
}

async fn verify_remaining_sanitized_objects(
    vault: &Backend,
    keys: &AgeSanitizedKeyRing,
    manifest: &CaseManifest,
    already_verified: &mut BTreeSet<(Blake3Digest, HexDigest64)>,
) -> CommandResult<()> {
    for (rel, expected_b3) in manifest.files_blake3() {
        let domain = domain_for_staged_path(rel)
            .map_err(|err| failure(format!("invalid manifest path {}: {err}", rel.as_str())))?;
        if domain != KeyDomain::Sanitized {
            continue;
        }
        let expected_sha = manifest
            .files_sha256()
            .get(rel)
            .ok_or_else(|| failure(format!("manifest missing {} sha256 digest", rel.as_str())))?;
        let key = (expected_b3.clone(), expected_sha.clone());
        if already_verified.contains(&key) {
            continue;
        }
        let (bytes, b3, sha) = read_verified_sanitized(vault, keys, manifest, rel.as_str()).await?;
        drop(bytes);
        already_verified.insert((b3, sha));
    }
    Ok(())
}

async fn raw_objects_present(vault: &Backend, manifest: &CaseManifest) -> CommandResult<bool> {
    let mut checked = BTreeSet::new();
    for (rel, digest) in manifest.files_blake3() {
        let domain = domain_for_staged_path(rel)
            .map_err(|err| failure(format!("invalid manifest path {}: {err}", rel.as_str())))?;
        if domain != KeyDomain::Raw || !checked.insert(digest) {
            continue;
        }
        match vault.head_object(KeyDomain::Raw, digest).await {
            Ok(Some(len)) if (1..=MAX_CIPHERTEXT_BYTES).contains(&len) => {}
            Ok(None | Some(_)) | Err(VaultError::NotFound(_)) => return Ok(false),
            Err(err) => {
                return Err(failure(format!(
                    "check raw object {} failed: {err}",
                    digest.as_str()
                )));
            }
        }
    }
    Ok(true)
}

fn parse_events(case_id: &CaseId, bytes: &[u8]) -> CommandResult<Vec<EventSpan>> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| failure("sanitized/events.jsonl contains invalid UTF-8"))?;
    let mut events = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let span: EventSpan = serde_json::from_str(trimmed)
            .map_err(|_| failure("invalid event record in sanitized/events.jsonl"))?;
        if span.case_id != *case_id {
            return Err(failure(
                "event span case_id does not match manifest case_id",
            ));
        }
        events.push(span);
    }
    Ok(events)
}

async fn verify_proof(
    vault: &Backend,
    case_id: &CaseId,
    revision: RevisionNumber,
    expected_snapshot_id: &SnapshotId,
    expected_files: usize,
) -> CommandResult<Option<RebuiltVerification>> {
    let proof_bytes = match vault.get_proof(case_id, revision).await {
        Ok(bytes) => bytes,
        Err(VaultError::NotFound(_)) => return Ok(None),
        Err(err) => {
            return Err(failure(format!(
                "read proof for {case_id} rev-{} failed: {err}",
                revision.get()
            )));
        }
    };
    let Ok(proof) = serde_json::from_slice::<StoredProof>(&proof_bytes) else {
        return Ok(None);
    };
    if proof.case_id != *case_id
        || proof.revision != revision
        || proof.snapshot_id != *expected_snapshot_id
        || proof.verified_files == 0
        || proof.verified_files != expected_files
        || DateTime::parse_from_rfc3339(&proof.verified_at).is_err()
    {
        return Ok(None);
    }
    Ok(Some(RebuiltVerification {
        snapshot_id: proof.snapshot_id,
        verified_at: proof.verified_at,
    }))
}

fn fallback_timestamp(case_id: &CaseId, verified: Option<&RebuiltVerification>) -> String {
    if let Some(v) = verified {
        return v.verified_at.clone();
    }
    let raw = case_id.as_str();
    if raw.len() >= 10 {
        let prefix = &raw[..10];
        let candidate = format!("{prefix}T00:00:00Z");
        if DateTime::parse_from_rfc3339(&candidate).is_ok() {
            return candidate;
        }
    }
    "1970-01-01T00:00:00Z".to_owned()
}

fn derive_timestamps(
    case_id: &CaseId,
    events: &[EventSpan],
    verified: Option<&RebuiltVerification>,
) -> (String, String) {
    let mut min_ts: Option<(DateTime<Utc>, &str)> = None;
    let mut max_ts: Option<(DateTime<Utc>, &str)> = None;
    for event in events {
        let ts = event.ts.trim();
        let Ok(parsed) = DateTime::parse_from_rfc3339(ts) else {
            continue;
        };
        let instant = parsed.to_utc();
        if min_ts.is_none_or(|(best, _)| instant < best) {
            min_ts = Some((instant, ts));
        }
        if max_ts.is_none_or(|(best, _)| instant > best) {
            max_ts = Some((instant, ts));
        }
    }
    if let (Some((_, first)), Some((_, last))) = (min_ts, max_ts) {
        (first.to_owned(), last.to_owned())
    } else {
        let fallback = fallback_timestamp(case_id, verified);
        (fallback.clone(), fallback)
    }
}

async fn load_rebuilt_revision(
    vault: &Backend,
    keys: &AgeSanitizedKeyRing,
    case_id: &CaseId,
    revision: RevisionNumber,
    is_latest: bool,
) -> CommandResult<RebuiltRevisionInput> {
    let ref_ct = vault
        .get_ref(case_id, revision)
        .await
        .map_err(|e| failure(format!("read ref {case_id} rev-{}: {e}", revision.get())))?;
    let ref_plain = keys
        .decrypt_sanitized(&ref_ct)
        .map_err(|e| failure(format!("decrypt ref {case_id} rev-{}: {e}", revision.get())))?;
    let manifest_sha256 = sha256_digest(&ref_plain).map_err(failure)?;
    let manifest_b3 = blake3_digest(&ref_plain).map_err(failure)?;
    let expected_snapshot_id = SnapshotId::parse(&manifest_b3.as_str()[..16]).map_err(failure)?;
    let manifest: CaseManifest = serde_json::from_slice(&ref_plain).map_err(|_| {
        failure(format!(
            "invalid ref manifest {case_id} rev-{}",
            revision.get()
        ))
    })?;
    validate_manifest_binding(&manifest, case_id, revision)?;

    let mut verified_sanitized = BTreeSet::new();
    let (card_bytes, card_b3, card_sha) =
        read_verified_sanitized(vault, keys, &manifest, "distilled/card.json").await?;
    verified_sanitized.insert((card_b3, card_sha));
    let card: CaseCard = serde_json::from_slice(&card_bytes).map_err(|_| {
        failure(format!(
            "invalid card JSON for {case_id} rev-{}",
            revision.get()
        ))
    })?;
    if card.case_id != *case_id {
        return Err(failure("card case_id does not match manifest case_id"));
    }

    let (events_bytes, ev_b3, ev_sha) =
        read_verified_sanitized(vault, keys, &manifest, "sanitized/events.jsonl").await?;
    verified_sanitized.insert((ev_b3, ev_sha));
    let events = parse_events(case_id, &events_bytes)?;
    verify_remaining_sanitized_objects(vault, keys, &manifest, &mut verified_sanitized).await?;

    let verified = if raw_objects_present(vault, &manifest).await? {
        verify_proof(
            vault,
            case_id,
            revision,
            &expected_snapshot_id,
            manifest.files_blake3().len(),
        )
        .await?
    } else {
        None
    };
    let (created_at, updated_at) = derive_timestamps(case_id, &events, verified.as_ref());
    let sanitized_excerpt = build_sanitized_excerpt(&events);
    let indexed_events = if is_latest {
        events
            .iter()
            .take(MAX_INDEXED_EVENTS_PER_CASE)
            .map(IndexedEventInput::from)
            .collect()
    } else {
        Vec::new()
    };

    Ok(RebuiltRevisionInput {
        write: DistilledRevisionWrite {
            manifest,
            manifest_sha256,
            card,
            sanitized_excerpt,
            created_at,
            updated_at,
        },
        verified,
        events: indexed_events,
    })
}

async fn load_rebuilt_case(
    vault: &Backend,
    keys: &AgeSanitizedKeyRing,
    case_id: CaseId,
    mut revisions: Vec<RevisionNumber>,
) -> CommandResult<(CaseId, Vec<RebuiltRevisionInput>)> {
    revisions.sort_unstable();
    revisions.dedup();
    let last_idx = revisions.len().saturating_sub(1);
    let mut inputs = Vec::with_capacity(revisions.len());
    for (idx, rev) in revisions.into_iter().enumerate() {
        let input = load_rebuilt_revision(vault, keys, &case_id, rev, idx == last_idx).await?;
        inputs.push(input);
    }
    Ok((case_id, inputs))
}

async fn join_next_result<T: 'static>(
    join_set: &mut JoinSet<CommandResult<T>>,
) -> CommandResult<T> {
    match join_set.join_next().await {
        Some(Ok(result)) => result,
        Some(Err(err)) => Err(failure(format!("rebuild worker failed: {err}"))),
        None => Err(failure("rebuild worker set unexpectedly empty")),
    }
}

async fn flush_rebuild_batch(
    vault: &Arc<Backend>,
    san_keys: &Arc<AgeSanitizedKeyRing>,
    index: &SqliteIndex,
    existing_policies: &BTreeMap<CaseId, RebuiltCasePolicy>,
    batch: Vec<(CaseId, Vec<RevisionNumber>)>,
    stats: &mut RebuildStats,
) -> CommandResult<()> {
    if batch.is_empty() {
        return Ok(());
    }
    let batch_len = batch.len();
    let mut ordered: Vec<Option<(CaseId, Vec<RebuiltRevisionInput>)>> =
        Vec::with_capacity(batch_len);
    ordered.resize_with(batch_len, || None);

    let mut join_set = JoinSet::new();
    for (idx, (case_id, revisions)) in batch.into_iter().enumerate() {
        while join_set.len() >= REBUILD_CONCURRENCY {
            let (done_idx, loaded) = join_next_result(&mut join_set).await?;
            ordered[done_idx] = Some(loaded);
        }
        let vault = Arc::clone(vault);
        let san_keys = Arc::clone(san_keys);
        join_set.spawn(async move {
            let loaded = load_rebuilt_case(&vault, &san_keys, case_id, revisions).await?;
            Ok((idx, loaded))
        });
    }
    while !join_set.is_empty() {
        let (done_idx, loaded) = join_next_result(&mut join_set).await?;
        ordered[done_idx] = Some(loaded);
    }

    let loaded_cases: Vec<(CaseId, Vec<RebuiltRevisionInput>)> = ordered
        .into_iter()
        .map(|slot| slot.ok_or_else(|| failure("missing rebuilt case result")))
        .collect::<CommandResult<_>>()?;

    let mut batch_args = Vec::with_capacity(loaded_cases.len());
    for (case_id, inputs) in &loaded_cases {
        stats.cases += 1;
        for rev in inputs {
            stats.revisions += 1;
            if rev.verified.is_some() {
                stats.verified_revisions += 1;
            } else {
                stats.unverified_revisions += 1;
            }
        }
        let cas_policy = inputs
            .iter()
            .map(|rev| {
                RebuiltCasePolicy::new(
                    rev.write.manifest.classification(),
                    rev.write.manifest.allow_export(),
                )
            })
            .reduce(RebuiltCasePolicy::ratchet);
        let existing_floor = existing_policies.get(case_id).copied();
        if let (Some(cas), Some(floor)) = (cas_policy, existing_floor)
            && cas.ratchet(floor) != cas
        {
            stats.preserved_local_ratchets += 1;
        }
        batch_args.push((inputs.as_slice(), existing_floor));
    }

    let policies = index
        .record_rebuilt_cases_batch(&batch_args)
        .map_err(failure)?;
    for policy in policies {
        if policy.classification.is_vault_only() {
            stats.vault_only_cases += 1;
        }
    }
    Ok(())
}

async fn stream_refs_into_index(
    vault: &Arc<Backend>,
    san_keys: &Arc<AgeSanitizedKeyRing>,
    index: &SqliteIndex,
    existing_policies: &BTreeMap<CaseId, RebuiltCasePolicy>,
) -> CommandResult<RebuildStats> {
    let mut stats = RebuildStats::default();
    let mut cursor: Option<RefKey> = None;
    let mut last_seen: Option<RefKey> = None;
    let mut pending_case: Option<(CaseId, Vec<RevisionNumber>)> = None;
    let mut ready_cases: Vec<(CaseId, Vec<RevisionNumber>)> =
        Vec::with_capacity(REBUILD_BATCH_SIZE);

    loop {
        let page = vault
            .list_refs_page(None, cursor.as_ref(), REFS_PAGE_SIZE)
            .await
            .map_err(failure)?;
        for key in page.refs {
            if let Some(prev) = &last_seen {
                if key == *prev {
                    continue;
                }
                if key < *prev {
                    return Err(failure("vault ref pagination order violation"));
                }
            }
            last_seen = Some(key.clone());
            match pending_case.as_mut() {
                Some((curr_id, revs)) if *curr_id == key.case_id => revs.push(key.revision),
                Some(_) => {
                    if let Some(done) = pending_case.replace((key.case_id, vec![key.revision])) {
                        ready_cases.push(done);
                        if ready_cases.len() >= REBUILD_BATCH_SIZE {
                            let batch = std::mem::replace(
                                &mut ready_cases,
                                Vec::with_capacity(REBUILD_BATCH_SIZE),
                            );
                            flush_rebuild_batch(
                                vault,
                                san_keys,
                                index,
                                existing_policies,
                                batch,
                                &mut stats,
                            )
                            .await?;
                        }
                    }
                }
                None => pending_case = Some((key.case_id, vec![key.revision])),
            }
        }
        match page.next_cursor {
            Some(next) => {
                if let Some(prev_cursor) = &cursor
                    && next <= *prev_cursor
                {
                    return Err(failure("vault ref pagination cursor did not advance"));
                }
                cursor = Some(next);
            }
            None => break,
        }
    }

    if let Some(done) = pending_case {
        ready_cases.push(done);
    }
    if !ready_cases.is_empty() {
        flush_rebuild_batch(
            vault,
            san_keys,
            index,
            existing_policies,
            ready_cases,
            &mut stats,
        )
        .await?;
    }
    Ok(stats)
}

async fn rebuild(
    paths: &VaultPaths,
    target: &Path,
    apply: bool,
    fresh: bool,
) -> CommandResult<RebuildReport> {
    let (parent, resolved_target) = validate_target(target, apply)?;
    let (vault, san_keys) = open_primary(paths)?;
    let _meta = verified_meta(&vault, &san_keys).await?;
    let (existing_policies, watched) = load_existing_policies(paths, &resolved_target, fresh)?;
    let vault = Arc::new(vault);
    let san_keys = Arc::new(san_keys);

    // Build the WAL-backed temporary database inside a private 0700 directory on the target
    // filesystem so SQLite sidecars cannot be pre-created or read in shared directories.
    let mut work_dir_builder = TempDirBuilder::new();
    work_dir_builder.prefix(".docket-rebuild-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        work_dir_builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let work_dir = work_dir_builder.tempdir_in(&parent).map_err(failure)?;
    let temp = NamedTempFile::new_in(work_dir.path()).map_err(failure)?;
    let index = SqliteIndex::open(temp.path()).map_err(failure)?;

    let stats = stream_refs_into_index(&vault, &san_keys, &index, &existing_policies).await?;

    index.finalize_standalone().map_err(failure)?;
    publish_rebuilt_snapshot(&parent, &resolved_target, temp, &watched, apply)?;
    drop(work_dir);

    if apply && stats.vault_only_cases > 0 {
        purge_vault_only_cache_entries(paths, &resolved_target, REFS_PAGE_SIZE)?;
    }

    Ok(RebuildReport {
        target: resolved_target.display().to_string(),
        applied: apply,
        cases: stats.cases,
        revisions: stats.revisions,
        verified_revisions: stats.verified_revisions,
        unverified_revisions: stats.unverified_revisions,
        vault_only_cases: stats.vault_only_cases,
        preserved_local_ratchets: stats.preserved_local_ratchets,
    })
}
