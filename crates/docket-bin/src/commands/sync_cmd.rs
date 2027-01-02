use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::sync::Arc;

use chrono::{DateTime, Duration, NaiveDate, Utc};
use clap::Args;
use docket_index::{IndexReader, IndexedRevisionRecord, SqliteIndex};
use docket_pipeline::{DiscoveredSession, LinkedCase, SourceAdapter, hash::sha256_hex_string};
use docket_spec::{CaseId, RevisionNumber};
use docket_vault::AgeSanitizedKeyRing;
use docket_vault_raw::AgeRawKeyRing;
use serde::Serialize;
use tokio::task::JoinSet;

use super::collect_cmd::{CollectError, LoadCaseError, collect_linked, load_linked_case};
use super::discover_cmd::discover;
use super::replicate_cmd::replicate_with_handles;
use super::revision::{indexed_revision, upload_with_handles, verify_vault_split_keys};
use super::{
    CommandResult, DiscoverArgs, SecondaryArgs, adapter_error, failure, invalid_argument,
    json_output, open_primary, staging,
};
use crate::backend::Backend;
use crate::paths::{VaultPaths, initialize};

const WATERMARK_PAGE_CASES: usize = 1_000;
const BACKUP_CONCURRENCY: usize = 4;

/// Filters and optional backup actions for a daily archive update.
#[derive(Debug, Args)]
pub struct SyncArgs {
    #[command(flatten)]
    pub discovery: DiscoverArgs,
    /// Only sessions updated since a UTC date, RFC 3339 instant or day count such as 7d.
    #[arg(long, value_name = "DATE|Nd")]
    pub since: Option<String>,
    /// Skip sessions updated less than N minutes ago (0 disables; recommended for background sync).
    #[arg(long, value_name = "N")]
    pub min_idle_minutes: Option<u64>,
    /// Skip malformed, oversized or missing sessions and those exceeding pseudonymization limits.
    #[arg(long)]
    pub skip_errors: bool,
    /// Upload pending revisions and verify a complete restore.
    #[arg(long)]
    pub upload: bool,
    /// Remove verified staging copies after backup (requires upload).
    #[arg(long)]
    pub purge_staging: bool,
    /// A secondary destination also enables upload and verification.
    #[command(flatten)]
    pub secondary: SecondaryArgs,
}

impl SyncArgs {
    fn adapters(&self, paths: &VaultPaths) -> CommandResult<Vec<Box<dyn SourceAdapter>>> {
        let protected = self
            .secondary
            .secondary_dir
            .iter()
            .chain(&self.secondary.secondary_token_file)
            .cloned()
            .collect();
        self.discovery.adapters(paths, protected)
    }
}

#[derive(Default, Serialize)]
struct Summary {
    discovered: usize,
    filtered: usize,
    collected: usize,
    skipped: usize,
    errored: usize,
    uploaded: usize,
    replicated: usize,
    purged: usize,
}

enum CollectOutcome {
    Collected(CaseId),
    Skipped(CaseId),
    Filtered,
    Errored(&'static str),
}

fn instant(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .map(|d| d.with_timezone(&Utc))
        .ok()
        .or_else(|| {
            NaiveDate::parse_from_str(value, "%Y-%m-%d")
                .ok()?
                .and_hms_opt(0, 0, 0)
                .map(|d| d.and_utc())
        })
}

fn since(value: &str) -> CommandResult<DateTime<Utc>> {
    let time = if let Some(days) = value.strip_suffix('d') {
        days.parse::<i64>()
            .ok()
            .filter(|n| *n >= 0)
            .and_then(Duration::try_days)
            .and_then(|span| Utc::now().checked_sub_signed(span))
    } else {
        instant(value)
    };
    time.ok_or_else(|| {
        invalid_argument(
            "invalid --since. Use YYYY-MM-DD, an RFC 3339 timestamp or a duration such as 7d.",
        )
    })
}

#[derive(Default)]
struct Watermarks {
    by_key: BTreeMap<(String, String), CaseId>,
    linked_cases: BTreeSet<CaseId>,
}

impl Watermarks {
    fn get(&self, key: &(String, String)) -> Option<&CaseId> {
        self.by_key.get(key)
    }

    fn is_linked(&self, case_id: &CaseId) -> bool {
        self.linked_cases.contains(case_id)
    }

    fn insert(&mut self, key: (String, String), case_id: CaseId, artifact_count: usize) {
        if artifact_count > 1 {
            self.linked_cases.insert(case_id.clone());
        } else {
            self.linked_cases.remove(&case_id);
        }
        self.by_key.insert(key, case_id);
    }
}

fn watermarks(index: &SqliteIndex) -> CommandResult<Watermarks> {
    let mut result = Watermarks::default();
    let mut cursor: Option<CaseId> = None;
    loop {
        let page = index
            .list_latest_artifact_watermarks_after(cursor.as_ref(), WATERMARK_PAGE_CASES)
            .map_err(failure)?;
        if page.is_empty() {
            break;
        }
        let mut page_cases = 0usize;
        let mut idx = 0usize;
        while idx < page.len() {
            let case_id = &page[idx].case_id;
            let mut end = idx + 1;
            while end < page.len() && page[end].case_id == *case_id {
                end += 1;
            }
            page_cases += 1;
            if end - idx > 1 {
                result.linked_cases.insert(case_id.clone());
            }
            for item in &page[idx..end] {
                // A linked Codex artifact in a T3 case is not a standalone Codex watermark.
                let digest = sha256_hex_string(item.artifact_id.as_bytes());
                let suffix = format!("_{}_{}", item.source, &digest[..8]);
                if item.case_id.as_str().ends_with(&suffix) {
                    result.by_key.insert(
                        (item.artifact_id.clone(), item.updated_at.clone()),
                        item.case_id.clone(),
                    );
                    break;
                }
            }
            idx = end;
        }
        cursor = page.last().map(|row| row.case_id.clone());
        if page_cases < WATERMARK_PAGE_CASES {
            break;
        }
    }
    Ok(result)
}

fn artifact_multiset_matches<'a>(
    indexed: impl IntoIterator<Item = (&'a str, &'a str)>,
    expected: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> bool {
    let mut indexed_counts: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for pair in indexed {
        *indexed_counts.entry(pair).or_insert(0) += 1;
    }
    let mut expected_counts: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for pair in expected {
        *expected_counts.entry(pair).or_insert(0) += 1;
    }
    indexed_counts == expected_counts
}

fn same_payload(index: &SqliteIndex, linked: &LinkedCase) -> CommandResult<bool> {
    let Some(case) = index.get_case(&linked.case_id).map_err(failure)? else {
        return Ok(false);
    };
    let items = index
        .list_artifacts(&linked.case_id, case.latest_revision)
        .map_err(failure)?;
    let expected: Vec<&docket_pipeline::RawArtifactPayload> = linked
        .sessions
        .iter()
        .flat_map(docket_pipeline::SourceSession::all_raw_artifacts)
        .collect();
    Ok(artifact_multiset_matches(
        items
            .iter()
            .map(|item| (item.artifact_id.as_str(), item.raw_sha256.as_str())),
        expected
            .into_iter()
            .map(|artifact| (artifact.artifact_id.as_str(), artifact.raw_sha256.as_str())),
    ))
}

fn collect_session(
    paths: &VaultPaths,
    index: &SqliteIndex,
    args: &SyncArgs,
    adapter: &dyn SourceAdapter,
    session: &DiscoveredSession,
    known: &mut Watermarks,
) -> CommandResult<CollectOutcome> {
    let key = (
        format!("{}:{}", session.source, session.native_id),
        session.updated_at.clone(),
    );
    if !session.updated_at.is_empty()
        && session.source != "t3"
        && let Some(id) = known.get(&key)
        && !known.is_linked(id)
    {
        return Ok(CollectOutcome::Skipped(id.clone()));
    }
    let linked = match load_linked_case(
        adapter,
        &session.native_id,
        &args.discovery.inputs,
        false,
        args.skip_errors,
    ) {
        Ok(linked) => linked,
        Err(LoadCaseError::ExcludedPath) => return Ok(CollectOutcome::Filtered),
        Err(LoadCaseError::Skippable(reason)) if args.skip_errors => {
            return Ok(CollectOutcome::Errored(reason));
        }
        Err(err) => return Err(failure(err.into_message())),
    };
    let artifact_count = linked
        .sessions
        .iter()
        .flat_map(docket_pipeline::SourceSession::all_raw_artifacts)
        .count();
    if same_payload(index, &linked)? {
        return Ok(CollectOutcome::Skipped(linked.case_id));
    }
    match collect_linked(paths, index, &linked, None, None) {
        Ok(_) => {
            known.insert(key, linked.case_id.clone(), artifact_count);
            Ok(CollectOutcome::Collected(linked.case_id))
        }
        Err(CollectError::ExcludedPath) => Ok(CollectOutcome::Filtered),
        Err(CollectError::Skippable(reason)) if args.skip_errors => {
            Ok(CollectOutcome::Errored(reason))
        }
        Err(err) => Err(err.into_command()),
    }
}

struct BackupWorkItem {
    record: IndexedRevisionRecord,
    needs_upload: bool,
    needs_replicate: bool,
    needs_purge: bool,
}

struct BackupOutcome {
    case_id: CaseId,
    revision: RevisionNumber,
    uploaded: bool,
    replicated: bool,
    purged: bool,
}

struct BackupHandles {
    paths: Arc<VaultPaths>,
    index: Arc<SqliteIndex>,
    primary: Arc<Backend>,
    san_keys: Arc<AgeSanitizedKeyRing>,
    raw_keys: Option<Arc<AgeRawKeyRing>>,
    secondary: Option<Arc<Backend>>,
    secondary_backend_id: Arc<str>,
}

async fn run_backup_item(
    handles: Arc<BackupHandles>,
    item: BackupWorkItem,
) -> CommandResult<BackupOutcome> {
    let mut record = item.record;
    let case_id = record.case_id.clone();
    let revision = record.revision;
    let mut uploaded = false;
    let mut replicated = false;

    if item.needs_upload {
        let raw_keys = handles
            .raw_keys
            .as_deref()
            .ok_or_else(|| failure("raw key ring unavailable for upload"))?;
        upload_with_handles(
            &handles.paths,
            &handles.index,
            &handles.primary,
            &handles.san_keys,
            raw_keys,
            &record,
            false,
        )
        .await?;
        uploaded = true;
        if item.needs_replicate {
            record = indexed_revision(&handles.index, &case_id, Some(revision.get()))?;
        }
    }
    if item.needs_replicate && record.state.is_replicable() {
        let secondary = handles
            .secondary
            .as_deref()
            .ok_or_else(|| failure("secondary backend unavailable for replication"))?;
        replicate_with_handles(
            &handles.index,
            &handles.primary,
            secondary,
            &handles.san_keys,
            &record,
            &handles.secondary_backend_id,
        )
        .await?;
        replicated = true;
    }
    let purged =
        item.needs_purge && staging::purge_one(&handles.paths, &handles.index, &case_id, revision)?;
    Ok(BackupOutcome {
        case_id,
        revision,
        uploaded,
        replicated,
        purged,
    })
}

async fn join_next_backup(
    join_set: &mut JoinSet<CommandResult<(usize, BackupOutcome)>>,
) -> CommandResult<(usize, BackupOutcome)> {
    match join_set.join_next().await {
        Some(Ok(result)) => result,
        Some(Err(err)) => Err(failure(format!("backup worker failed: {err}"))),
        None => Err(failure("backup worker set unexpectedly empty")),
    }
}

fn record_backup_outcomes(
    ordered: Vec<Option<BackupOutcome>>,
    summary: &mut Summary,
    as_json: bool,
) -> CommandResult<()> {
    for slot in ordered {
        let outcome = slot.ok_or_else(|| failure("missing backup worker result"))?;
        if outcome.uploaded {
            summary.uploaded += 1;
            if !as_json {
                let _ = writeln!(
                    io::stderr().lock(),
                    "Verified {} rev-{}",
                    outcome.case_id,
                    outcome.revision.get()
                );
            }
        }
        if outcome.replicated {
            summary.replicated += 1;
            if !as_json {
                let _ = writeln!(
                    io::stderr().lock(),
                    "Replicated {} rev-{}",
                    outcome.case_id,
                    outcome.revision.get()
                );
            }
        }
        if outcome.purged {
            summary.purged += 1;
        }
    }
    Ok(())
}

async fn backup(
    paths: &VaultPaths,
    index: &Arc<SqliteIndex>,
    args: &SyncArgs,
    cases: &BTreeSet<CaseId>,
    summary: &mut Summary,
    as_json: bool,
) -> CommandResult<()> {
    let staged_cases = if args.purge_staging {
        staging::staged_case_ids(paths)?
    } else {
        BTreeSet::new()
    };
    let replicate_enabled = args.secondary.selected();
    let mut work_items = Vec::new();
    let mut any_upload = false;
    let mut any_replicate = false;

    for id in cases {
        for row in index.list_revisions_for_case(id).map_err(failure)? {
            let needs_upload = !staging::verified(row.state);
            let needs_replicate = replicate_enabled && (needs_upload || row.state.is_replicable());
            let needs_purge = args.purge_staging
                && (needs_upload || staged_cases.contains(&id.as_str().to_ascii_lowercase()));
            if !needs_upload && !needs_replicate && !needs_purge {
                continue;
            }
            if needs_upload || needs_replicate {
                let record = indexed_revision(index, id, Some(row.revision.get()))?;
                any_upload |= needs_upload;
                any_replicate |= needs_replicate;
                work_items.push(BackupWorkItem {
                    record,
                    needs_upload,
                    needs_replicate,
                    needs_purge,
                });
            } else if staging::purge_one(paths, index, id, row.revision)? {
                summary.purged += 1;
            }
        }
    }

    if work_items.is_empty() {
        return Ok(());
    }

    let (primary, san_keys) = open_primary(paths)?;
    let raw_keys = if any_upload {
        let keys = AgeRawKeyRing::load_file(&paths.raw_key).map_err(failure)?;
        verify_vault_split_keys(&primary, &san_keys, &keys).await?;
        Some(Arc::new(keys))
    } else {
        None
    };
    let secondary = if any_replicate {
        Some(Arc::new(args.secondary.open(&primary)?))
    } else {
        None
    };
    let handles = Arc::new(BackupHandles {
        paths: Arc::new(paths.clone()),
        index: Arc::clone(index),
        primary: Arc::new(primary),
        san_keys: Arc::new(san_keys),
        raw_keys,
        secondary,
        secondary_backend_id: Arc::from(args.secondary.secondary_backend_id.as_str()),
    });

    let item_count = work_items.len();
    let mut ordered: Vec<Option<BackupOutcome>> = Vec::with_capacity(item_count);
    ordered.resize_with(item_count, || None);

    let mut join_set = JoinSet::new();
    for (idx, item) in work_items.into_iter().enumerate() {
        while join_set.len() >= BACKUP_CONCURRENCY {
            let (done_idx, outcome) = join_next_backup(&mut join_set).await?;
            ordered[done_idx] = Some(outcome);
        }
        let handles = Arc::clone(&handles);
        join_set.spawn(async move {
            let outcome = run_backup_item(handles, item).await?;
            Ok((idx, outcome))
        });
    }
    while !join_set.is_empty() {
        let (done_idx, outcome) = join_next_backup(&mut join_set).await?;
        ordered[done_idx] = Some(outcome);
    }

    record_backup_outcomes(ordered, summary, as_json)
}

fn idle_cutoff(minutes: Option<u64>) -> CommandResult<Option<DateTime<Utc>>> {
    let Some(mins) = minutes.filter(|&n| n > 0) else {
        return Ok(None);
    };
    let signed = i64::try_from(mins).map_err(|_| {
        invalid_argument("invalid --min-idle-minutes: value exceeds supported duration range")
    })?;
    let span = Duration::try_minutes(signed).ok_or_else(|| {
        invalid_argument("invalid --min-idle-minutes: value exceeds supported duration range")
    })?;
    Utc::now()
        .checked_sub_signed(span)
        .ok_or_else(|| {
            invalid_argument("invalid --min-idle-minutes: value exceeds supported timestamp range")
        })
        .map(Some)
}

fn strict_rfc3339(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|d| d.with_timezone(&Utc))
}

struct SyncFilters {
    cutoff: Option<DateTime<Utc>>,
    min_idle_cutoff: Option<DateTime<Utc>>,
    as_json: bool,
}

struct SyncState {
    known: Watermarks,
    summary: Summary,
    cases: BTreeSet<CaseId>,
}

fn sync_adapter(
    paths: &VaultPaths,
    index: &SqliteIndex,
    args: &SyncArgs,
    adapter: &dyn SourceAdapter,
    filters: &SyncFilters,
    state: &mut SyncState,
) -> CommandResult<()> {
    let batched = adapter.prepare_batch().map_err(|error| {
        failure(format!(
            "{} discovery failed: {}",
            adapter.source_name(),
            adapter_error(error)
        ))
    })?;
    let active: &dyn SourceAdapter = batched.as_deref().unwrap_or(adapter);
    let sessions = discover(active)?;
    state.summary.discovered += sessions.len();
    if !filters.as_json {
        let _ = writeln!(
            io::stderr().lock(),
            "{} · {} sessions",
            active.source_name(),
            sessions.len()
        );
    }
    for session in sessions {
        if filters
            .cutoff
            .is_some_and(|start| instant(&session.updated_at).is_none_or(|t| t < start))
        {
            state.summary.filtered += 1;
            continue;
        }
        if filters.min_idle_cutoff.is_some_and(|idle_before| {
            strict_rfc3339(&session.updated_at).is_none_or(|t| t > idle_before)
        }) {
            state.summary.filtered += 1;
            continue;
        }
        match collect_session(paths, index, args, active, &session, &mut state.known)? {
            CollectOutcome::Collected(id) => {
                state.summary.collected += 1;
                if !filters.as_json {
                    let _ = writeln!(io::stderr().lock(), "Collected {id}");
                }
                state.cases.insert(id);
            }
            CollectOutcome::Skipped(id) => {
                state.summary.skipped += 1;
                state.cases.insert(id);
            }
            CollectOutcome::Filtered => state.summary.filtered += 1,
            CollectOutcome::Errored(reason) => {
                state.summary.errored += 1;
                if !filters.as_json {
                    let _ = writeln!(
                        io::stderr().lock(),
                        "Skipped {} {}: {reason}",
                        crate::terminal_field(&session.source),
                        crate::terminal_field(&session.native_id),
                    );
                }
            }
        }
    }
    Ok(())
}

pub(super) async fn run(paths: &VaultPaths, args: &SyncArgs, as_json: bool) -> CommandResult {
    let filters = SyncFilters {
        cutoff: args.since.as_deref().map(since).transpose()?,
        min_idle_cutoff: idle_cutoff(args.min_idle_minutes)?,
        as_json,
    };
    let upload = args.upload || args.secondary.selected();
    if args.purge_staging && !upload {
        return Err(invalid_argument(
            "--purge-staging requires --upload or a secondary destination",
        ));
    }
    if args.secondary.selected() {
        args.secondary.validate()?;
    }
    paths.load_validated_policy().map_err(invalid_argument)?;
    let adapters = args.adapters(paths)?;
    let _sync_lock = paths.acquire_sync_lock()?;
    initialize(paths).await?;
    let index = Arc::new(SqliteIndex::open(&paths.index_db).map_err(failure)?);
    let mut state = SyncState {
        known: watermarks(&index)?,
        summary: Summary::default(),
        cases: BTreeSet::new(),
    };
    for adapter in adapters {
        sync_adapter(paths, &index, args, adapter.as_ref(), &filters, &mut state)?;
    }
    if upload {
        backup(
            paths,
            &index,
            args,
            &state.cases,
            &mut state.summary,
            as_json,
        )
        .await?;
    }
    let summary = state.summary;
    if as_json {
        json_output(&summary)
    } else {
        let errored_suffix = if summary.errored > 0 {
            format!(" · {} errored", summary.errored)
        } else {
            String::new()
        };
        Ok(format!(
            "Synced {} sessions · {} collected · {} unchanged · {} filtered{errored_suffix} · {} verified · {} replicated · {} purged",
            summary.discovered,
            summary.collected,
            summary.skipped,
            summary.filtered,
            summary.uploaded,
            summary.replicated,
            summary.purged
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::artifact_multiset_matches;

    #[test]
    fn artifact_multiset_matches_rejects_duplicates_masking_changes() {
        let indexed = [("a1", "h1"), ("a2", "h2")];
        let duplicate_masking = [("a1", "h1"), ("a1", "h1")];
        assert!(!artifact_multiset_matches(indexed, duplicate_masking));
        assert!(!artifact_multiset_matches(duplicate_masking, indexed));

        let reordered = [("a2", "h2"), ("a1", "h1")];
        assert!(artifact_multiset_matches(indexed, reordered));
    }
}
