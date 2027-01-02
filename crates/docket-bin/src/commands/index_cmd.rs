use std::collections::{BTreeMap, BTreeSet};
use std::fs;
#[cfg(unix)]
use std::fs::File;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use chrono::{DateTime, Utc};
use clap::{Args, Subcommand};
use docket_index::directory::{MissingDirectory, checked_directory};
use docket_index::{
    DEFAULT_CACHE_MAX_BYTES, DistilledRevisionWrite, IndexedEventInput,
    MAX_INDEXED_EVENTS_PER_CASE, PublicationLock, RebuiltCasePolicy, RebuiltRevisionInput,
    RebuiltVerification, SecureCache, SqliteIndex, build_sanitized_excerpt,
};
use docket_pipeline::hash::{blake3_digest, sha256_digest};
use docket_spec::{
    Blake3Digest, CaseCard, CaseId, CaseManifest, EventSpan, HexDigest64, KeyDomain,
    RevisionNumber, SafeRelPath, SnapshotId,
};
use docket_vault::{
    AgeSanitizedKeyRing, DEFAULT_MAX_DECOMPRESSED_BYTES, MAX_CIPHERTEXT_BYTES, SanitizedKeyRing,
    SanitizedVaultReader, VaultBackend, VaultError, open_sanitized_object,
};
use serde::{Deserialize, Serialize};
use tempfile::{Builder as TempDirBuilder, NamedTempFile};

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

#[derive(Debug, PartialEq, Eq)]
struct SidecarStamp {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    len: u64,
    modified: SystemTime,
}

#[derive(Debug, PartialEq, Eq)]
struct IndexFileStamp {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    len: u64,
    modified: SystemTime,
    wal: Option<SidecarStamp>,
    journal: Option<SidecarStamp>,
}

struct WatchedIndex {
    path: PathBuf,
    stamp: Option<IndexFileStamp>,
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

fn sidecar_path(target: &Path, suffix: &str) -> PathBuf {
    let mut raw = target.as_os_str().to_owned();
    raw.push(suffix);
    PathBuf::from(raw)
}

fn capture_sidecar_stamp(target: &Path, suffix: &str) -> CommandResult<Option<SidecarStamp>> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    let sidecar = sidecar_path(target, suffix);
    let meta = match fs::symlink_metadata(&sidecar) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(failure(format!(
                "refusing non-regular SQLite sidecar: {}",
                sidecar.display()
            )));
        }
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(failure(err)),
    };
    if meta.len() == 0 {
        return Ok(None);
    }
    Ok(Some(SidecarStamp {
        #[cfg(unix)]
        dev: meta.dev(),
        #[cfg(unix)]
        ino: meta.ino(),
        len: meta.len(),
        modified: meta.modified().map_err(failure)?,
    }))
}

fn capture_index_stamp(path: &Path) -> CommandResult<Option<IndexFileStamp>> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    let _ = capture_sidecar_stamp(path, "-shm")?;
    let wal = capture_sidecar_stamp(path, "-wal")?;
    let journal = capture_sidecar_stamp(path, "-journal")?;
    let meta = match path.symlink_metadata() {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if wal.is_some() || journal.is_some() {
                return Err(failure(format!(
                    "unexpected SQLite journal sidecar without database: {}",
                    path.display()
                )));
            }
            return Ok(None);
        }
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(failure(format!(
                "existing index must be a regular non-symlink file: {}",
                path.display()
            )));
        }
        Err(err) => return Err(failure(err)),
        Ok(meta) => meta,
    };
    Ok(Some(IndexFileStamp {
        #[cfg(unix)]
        dev: meta.dev(),
        #[cfg(unix)]
        ino: meta.ino(),
        len: meta.len(),
        modified: meta.modified().map_err(failure)?,
        wal,
        journal,
    }))
}

fn merge_policies_from_file(
    path: &Path,
    policies: &mut BTreeMap<CaseId, RebuiltCasePolicy>,
) -> CommandResult<()> {
    let existing = SqliteIndex::open_readonly(path).map_err(|err| {
        failure(format!(
            "failed to read existing index policies at {} (pass --fresh to discard local ratchets): {err}",
            path.display()
        ))
    })?;
    let loaded = existing.list_case_policies().map_err(|err| {
        failure(format!(
            "failed to load existing index policies at {} (pass --fresh to discard local ratchets): {err}",
            path.display()
        ))
    })?;
    for (case_id, policy) in loaded {
        policies
            .entry(case_id)
            .and_modify(|curr| *curr = curr.ratchet(policy))
            .or_insert(policy);
    }
    Ok(())
}

fn load_existing_policies(
    paths: &VaultPaths,
    resolved_target: &Path,
    fresh: bool,
) -> CommandResult<(BTreeMap<CaseId, RebuiltCasePolicy>, Vec<WatchedIndex>)> {
    let target_stamp = capture_index_stamp(resolved_target)?;
    if target_stamp.as_ref().is_some_and(|s| s.journal.is_some()) {
        return Err(failure(
            "refusing rebuild over target index with active rollback journal",
        ));
    }
    let mut watched = vec![WatchedIndex {
        path: resolved_target.to_path_buf(),
        stamp: target_stamp,
    }];
    if fresh {
        return Ok((BTreeMap::new(), watched));
    }

    let mut policies = BTreeMap::new();
    let home_same_as_target = paths
        .index_db
        .parent()
        .and_then(|p| checked_directory(p, MissingDirectory::Allow).ok())
        .zip(paths.index_db.file_name())
        .map(|(dir, name)| dir.join(name))
        .is_some_and(|canonical_home| canonical_home == resolved_target);

    if !home_same_as_target {
        let home_stamp = capture_index_stamp(&paths.index_db)?;
        if home_stamp.as_ref().is_some_and(|s| s.journal.is_some()) {
            return Err(failure(
                "refusing rebuild while vault home index has an active rollback journal",
            ));
        }
        if home_stamp.is_some() {
            merge_policies_from_file(&paths.index_db, &mut policies)?;
        }
        watched.push(WatchedIndex {
            path: paths.index_db.clone(),
            stamp: home_stamp,
        });
    }
    if watched[0].stamp.is_some() {
        merge_policies_from_file(resolved_target, &mut policies)?;
    }
    Ok((policies, watched))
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
        if !rel.is_agent_readable_layer() {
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
        if rel.is_agent_readable_layer() || !checked.insert(digest) {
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

fn validate_target(
    target: &Path,
    require_private_parent: bool,
) -> CommandResult<(PathBuf, PathBuf)> {
    let parent_raw = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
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
    let sidecar = sidecar_path(target, suffix);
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

fn acquire_publication_locks(
    parent: &Path,
    watched: &[WatchedIndex],
) -> CommandResult<Vec<PublicationLock>> {
    let mut dirs = BTreeSet::new();
    dirs.insert(parent.to_path_buf());
    for entry in watched {
        if let Some(dir) = entry.path.parent().filter(|p| !p.as_os_str().is_empty())
            && dir.try_exists().map_err(failure)?
        {
            dirs.insert(checked_directory(dir, MissingDirectory::Reject).map_err(failure)?);
        }
    }
    let mut locks = Vec::with_capacity(dirs.len());
    for dir in dirs {
        locks.push(PublicationLock::acquire(&dir).map_err(failure)?);
    }
    Ok(locks)
}

fn publish_rebuilt_snapshot(
    parent: &Path,
    target: &Path,
    temp: NamedTempFile,
    watched: &[WatchedIndex],
    apply: bool,
) -> CommandResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(failure)?;
    }
    temp.as_file().sync_all().map_err(failure)?;
    #[cfg(unix)]
    let directory = File::open(parent).map_err(failure)?;
    let _locks = acquire_publication_locks(parent, watched)?;
    let label = if apply {
        "index.sqlite"
    } else {
        "rebuild target"
    };
    let existing = open_regular_file(target, label, apply).map_err(failure)?;
    if let Some(ref file) = existing {
        file.try_lock()
            .map_err(|_| failure("target index is in use; retry after active operations finish"))?;
    }
    for entry in watched {
        if capture_index_stamp(&entry.path)? != entry.stamp {
            return Err(failure("index changed during rebuild; retry"));
        }
    }
    if capture_sidecar_stamp(target, "-journal")?.is_some() {
        return Err(failure(
            "refusing rebuild over target index with active rollback journal",
        ));
    }
    #[cfg(unix)]
    if !same_entry(&directory, parent) || !same_entry(temp.as_file(), temp.path()) {
        let mut temp = temp;
        temp.disable_cleanup(true);
        return Err(failure("rebuilt snapshot changed before publication"));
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
    // Clean up stale sidecars only after the standalone DELETE-mode snapshot is in place so a
    // crash or persist error can never strip live WAL frames from the prior database.
    for suffix in ["-wal", "-shm", "-journal"] {
        remove_stale_sidecar(target, suffix)?;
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
    let (existing_policies, watched) = load_existing_policies(paths, &resolved_target, fresh)?;

    let refs = vault.list_refs(None).await.map_err(failure)?;
    let mut by_case: BTreeMap<CaseId, Vec<RevisionNumber>> = BTreeMap::new();
    for key in refs {
        by_case.entry(key.case_id).or_default().push(key.revision);
    }

    // Build the WAL-backed temporary database inside a private 0700 directory on the target
    // filesystem so SQLite sidecars cannot be pre-created or read in shared directories.
    let mut work_dir_builder = TempDirBuilder::new();
    work_dir_builder.prefix(".docket-rebuild-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        work_dir_builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let work_dir = work_dir_builder.tempdir_in(&parent).map_err(failure)?;
    let temp = NamedTempFile::new_in(work_dir.path()).map_err(failure)?;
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
    publish_rebuilt_snapshot(&parent, &resolved_target, temp, &watched, apply)?;
    drop(work_dir);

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
