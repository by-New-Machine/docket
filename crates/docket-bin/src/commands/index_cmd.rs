use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use chrono::DateTime;
use clap::{Args, Subcommand};
use docket_index::directory::{MissingDirectory, checked_directory};
use docket_index::{
    DEFAULT_CACHE_MAX_BYTES, DistilledRevisionWrite, IndexedEventInput,
    MAX_INDEXED_EVENTS_PER_CASE, PublicationLock, RebuiltCasePolicy, RebuiltRevisionInput,
    RebuiltVerification, SecureCache, SqliteIndex, build_sanitized_excerpt,
};
use docket_pipeline::hash::{blake3_digest, sha256_digest};
use docket_spec::{
    CaseCard, CaseId, CaseManifest, EventSpan, RevisionNumber, SafeRelPath, SnapshotId,
};
use docket_vault::{
    AgeSanitizedKeyRing, DEFAULT_MAX_DECOMPRESSED_BYTES, SanitizedKeyRing, SanitizedVaultReader,
    VaultError, open_sanitized_object,
};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use super::revision::{validate_manifest_binding, verified_meta};
use super::{CommandResult, failure, invalid_argument, json_output, open_primary};
use crate::backend::Backend;
use crate::paths::{VaultPaths, open_regular_file};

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

fn load_existing_policies(
    paths: &VaultPaths,
    fresh: bool,
) -> CommandResult<BTreeMap<CaseId, RebuiltCasePolicy>> {
    if fresh {
        return Ok(BTreeMap::new());
    }
    match paths.index_db.symlink_metadata() {
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(failure(
                "existing index.sqlite must be a regular non-symlink file",
            ));
        }
        Err(err) => return Err(failure(err)),
        Ok(_) => {}
    }
    let existing = SqliteIndex::open_readonly(&paths.index_db).map_err(|err| {
        failure(format!(
            "failed to read existing index.sqlite policies (pass --fresh to discard local ratchets): {err}"
        ))
    })?;
    existing.list_case_policies().map_err(|err| {
        failure(format!(
            "failed to load existing index.sqlite policies (pass --fresh to discard local ratchets): {err}"
        ))
    })
}

async fn read_verified_sanitized(
    vault: &Backend,
    keys: &AgeSanitizedKeyRing,
    manifest: &CaseManifest,
    rel_str: &str,
) -> CommandResult<Vec<u8>> {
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
    Ok(plaintext.to_vec())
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
    let mut min_ts: Option<&str> = None;
    let mut max_ts: Option<&str> = None;
    for event in events {
        let ts = event.ts.trim();
        if ts.is_empty() {
            continue;
        }
        min_ts = Some(min_ts.map_or(ts, |curr| curr.min(ts)));
        max_ts = Some(max_ts.map_or(ts, |curr| curr.max(ts)));
    }
    if let (Some(first), Some(last)) = (min_ts, max_ts) {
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

    let card_bytes = read_verified_sanitized(vault, keys, &manifest, "distilled/card.json").await?;
    let card: CaseCard = serde_json::from_slice(&card_bytes).map_err(|_| {
        failure(format!(
            "invalid card JSON for {case_id} rev-{}",
            revision.get()
        ))
    })?;
    if card.case_id != *case_id {
        return Err(failure("card case_id does not match manifest case_id"));
    }

    let events_bytes =
        read_verified_sanitized(vault, keys, &manifest, "sanitized/events.jsonl").await?;
    let events = parse_events(case_id, &events_bytes)?;
    let verified = verify_proof(
        vault,
        case_id,
        revision,
        &expected_snapshot_id,
        manifest.files_blake3().len(),
    )
    .await?;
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

fn validate_target(
    target: &Path,
    require_private_parent: bool,
) -> CommandResult<(PathBuf, PathBuf)> {
    let parent_raw = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| invalid_argument("rebuild target must have a parent directory"))?;
    let parent = checked_directory(parent_raw, MissingDirectory::Reject).map_err(failure)?;
    let name = target
        .file_name()
        .ok_or_else(|| invalid_argument("rebuild target must include a filename"))?;
    if require_private_parent {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if parent
                .symlink_metadata()
                .map_err(failure)?
                .permissions()
                .mode()
                & 0o077
                != 0
            {
                return Err(failure(
                    "index rebuild --apply requires a private vault home (0700)",
                ));
            }
        }
    }
    let resolved = parent.join(name);
    match resolved.symlink_metadata() {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(failure("refusing symlink or non-regular rebuild target"));
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(failure(err)),
    }
    Ok((parent, resolved))
}

fn remove_stale_sidecar(target: &Path, suffix: &str) -> CommandResult<()> {
    let mut raw = target.as_os_str().to_owned();
    raw.push(suffix);
    let sidecar = PathBuf::from(raw);
    match fs::symlink_metadata(&sidecar) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => Err(failure(format!(
            "refusing non-regular SQLite sidecar: {}",
            sidecar.display()
        ))),
        Ok(_) => match fs::remove_file(&sidecar) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(failure(err)),
        },
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(failure(err)),
    }
}

#[cfg(unix)]
fn same_entry(opened: &File, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (opened.metadata(), path.symlink_metadata()) {
        (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
        _ => false,
    }
}

fn publish_rebuilt_snapshot(
    parent: &Path,
    target: &Path,
    temp: NamedTempFile,
    apply: bool,
) -> CommandResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o600)).map_err(failure)?;
    }
    temp.as_file().sync_all().map_err(failure)?;
    #[cfg(unix)]
    let directory = File::open(parent).map_err(failure)?;
    let _guard = PublicationLock::acquire(parent).map_err(failure)?;
    let existing = open_regular_file(target, "index.sqlite", apply).map_err(failure)?;
    if let Some(ref file) = existing {
        file.try_lock()
            .map_err(|_| failure("target index is in use; retry after active operations finish"))?;
    }
    #[cfg(unix)]
    if !same_entry(&directory, parent) || !same_entry(temp.as_file(), temp.path()) {
        let mut temp = temp;
        temp.disable_cleanup(true);
        return Err(failure("rebuilt snapshot changed before publication"));
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        remove_stale_sidecar(target, suffix)?;
    }
    let replace = existing.is_some();
    #[cfg(windows)]
    drop(existing);
    if replace {
        temp.persist(target).map_err(|e| failure(e.error))?;
    } else {
        temp.persist_noclobber(target)
            .map_err(|e| failure(e.error))?;
    }
    #[cfg(unix)]
    directory.sync_all().map_err(failure)?;
    #[cfg(not(windows))]
    drop(existing);
    Ok(())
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
    let existing_policies = load_existing_policies(paths, fresh)?;

    let refs = vault.list_refs(None).await.map_err(failure)?;
    let mut by_case: BTreeMap<CaseId, Vec<RevisionNumber>> = BTreeMap::new();
    for key in refs {
        by_case.entry(key.case_id).or_default().push(key.revision);
    }

    let temp = NamedTempFile::new_in(&parent).map_err(failure)?;
    let index = SqliteIndex::open(temp.path()).map_err(failure)?;
    let total_cases = by_case.len();
    let mut total_revisions = 0usize;
    let mut verified_revisions = 0usize;
    let mut unverified_revisions = 0usize;
    let mut vault_only_cases: Vec<CaseId> = Vec::new();
    let mut preserved_local_ratchets = 0usize;

    for (case_id, mut revisions) in by_case {
        revisions.sort_unstable();
        revisions.dedup();
        let last_idx = revisions.len().saturating_sub(1);
        let mut inputs = Vec::with_capacity(revisions.len());
        for (idx, rev) in revisions.into_iter().enumerate() {
            let input =
                load_rebuilt_revision(&vault, &san_keys, &case_id, rev, idx == last_idx).await?;
            total_revisions += 1;
            if input.verified.is_some() {
                verified_revisions += 1;
            } else {
                unverified_revisions += 1;
            }
            inputs.push(input);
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
        let existing_floor = existing_policies.get(&case_id).copied();
        if let (Some(cas), Some(floor)) = (cas_policy, existing_floor)
            && cas.ratchet(floor) != cas
        {
            preserved_local_ratchets += 1;
        }
        let effective = index
            .record_rebuilt_case(&inputs, existing_floor)
            .map_err(failure)?;
        if effective.is_vault_only() {
            vault_only_cases.push(case_id);
        }
    }

    index.finalize_standalone().map_err(failure)?;
    publish_rebuilt_snapshot(&parent, &resolved_target, temp, apply)?;

    if apply && !vault_only_cases.is_empty() && paths.cache_dir.try_exists().map_err(failure)? {
        let cache =
            SecureCache::new(paths.cache_dir.clone(), DEFAULT_CACHE_MAX_BYTES).map_err(failure)?;
        for id in &vault_only_cases {
            cache.purge_case(id).map_err(failure)?;
        }
    }

    Ok(RebuildReport {
        target: resolved_target.display().to_string(),
        applied: apply,
        cases: total_cases,
        revisions: total_revisions,
        verified_revisions,
        unverified_revisions,
        vault_only_cases: vault_only_cases.len(),
        preserved_local_ratchets,
    })
}
