use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

use chrono::{DateTime, Duration, NaiveDate, Utc};
use clap::Args;
use docket_index::{IndexReader, SqliteIndex};
use docket_pipeline::{DiscoveredSession, LinkedCase, SourceAdapter, hash::sha256_hex_string};
use docket_spec::CaseId;
use serde::Serialize;

use super::collect_cmd::{CollectError, LoadCaseError, collect_linked, load_linked_case};
use super::discover_cmd::discover;
use super::replicate_cmd::replicate;
use super::revision::{indexed_revision, upload};
use super::{
    CommandResult, DiscoverArgs, SecondaryArgs, failure, invalid_argument, json_output, staging,
};
use crate::paths::{VaultPaths, initialize};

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
    let mut matched_cases = BTreeSet::new();
    let mut artifact_counts: BTreeMap<CaseId, usize> = BTreeMap::new();
    let rows = index.list_latest_artifact_watermarks().map_err(failure)?;
    for item in &rows {
        *artifact_counts.entry(item.case_id.clone()).or_insert(0) += 1;
    }
    for (case_id, count) in artifact_counts {
        if count > 1 {
            result.linked_cases.insert(case_id);
        }
    }
    for item in rows {
        if matched_cases.contains(&item.case_id) {
            continue;
        }
        // A linked Codex artifact in a T3 case is not a standalone Codex watermark.
        let digest = sha256_hex_string(item.artifact_id.as_bytes());
        let suffix = format!("_{}_{}", item.source, &digest[..8]);
        if item.case_id.as_str().ends_with(&suffix) {
            matched_cases.insert(item.case_id.clone());
            result
                .by_key
                .insert((item.artifact_id, item.updated_at), item.case_id);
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
    if (session.updated_at.is_empty() || session.source == "t3" || known.is_linked(&linked.case_id))
        && same_payload(index, &linked)?
    {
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

async fn backup(
    paths: &VaultPaths,
    index: &SqliteIndex,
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
    for row in index.list_all_revisions().map_err(failure)? {
        let id = &row.case_id;
        if !cases.contains(id) {
            continue;
        }
        let needs_upload = !staging::verified(row.state);
        let needs_replicate = replicate_enabled && (needs_upload || row.state.is_replicable());
        let needs_purge = args.purge_staging
            && (needs_upload || staged_cases.contains(&id.as_str().to_ascii_lowercase()));
        if !needs_upload && !needs_replicate && !needs_purge {
            continue;
        }
        let revision = row.revision.get();
        if needs_upload || needs_replicate {
            let mut record = indexed_revision(index, id, Some(revision))?;
            if needs_upload {
                upload(paths, index, &record, false).await?;
                summary.uploaded += 1;
                if !as_json {
                    let _ = writeln!(io::stderr().lock(), "Verified {id} rev-{revision}");
                }
                if replicate_enabled {
                    record = indexed_revision(index, id, Some(revision))?;
                }
            }
            if replicate_enabled && record.state.is_replicable() {
                replicate(paths, index, &record, &args.secondary).await?;
                summary.replicated += 1;
                if !as_json {
                    let _ = writeln!(io::stderr().lock(), "Replicated {id} rev-{revision}");
                }
            }
        }
        if needs_purge && staging::purge_one(paths, index, id, row.revision)? {
            summary.purged += 1;
        }
    }
    Ok(())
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

pub(super) async fn run(paths: &VaultPaths, args: &SyncArgs, as_json: bool) -> CommandResult {
    let cutoff = args.since.as_deref().map(since).transpose()?;
    let min_idle_cutoff = idle_cutoff(args.min_idle_minutes)?;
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
    let index = SqliteIndex::open(&paths.index_db).map_err(failure)?;
    let mut known = watermarks(&index)?;
    let mut summary = Summary::default();
    let mut cases = BTreeSet::new();
    for adapter in adapters {
        let sessions = discover(adapter.as_ref())?;
        summary.discovered += sessions.len();
        if !as_json {
            let _ = writeln!(
                io::stderr().lock(),
                "{} · {} sessions",
                adapter.source_name(),
                sessions.len()
            );
        }
        for session in sessions {
            if cutoff.is_some_and(|start| instant(&session.updated_at).is_none_or(|t| t < start)) {
                summary.filtered += 1;
                continue;
            }
            if min_idle_cutoff.is_some_and(|idle_before| {
                strict_rfc3339(&session.updated_at).is_none_or(|t| t > idle_before)
            }) {
                summary.filtered += 1;
                continue;
            }
            match collect_session(paths, &index, args, adapter.as_ref(), &session, &mut known)? {
                CollectOutcome::Collected(id) => {
                    summary.collected += 1;
                    if !as_json {
                        let _ = writeln!(io::stderr().lock(), "Collected {id}");
                    }
                    cases.insert(id);
                }
                CollectOutcome::Skipped(id) => {
                    summary.skipped += 1;
                    cases.insert(id);
                }
                CollectOutcome::Filtered => {
                    summary.filtered += 1;
                }
                CollectOutcome::Errored(reason) => {
                    summary.errored += 1;
                    if !as_json {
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
    }
    if upload {
        backup(paths, &index, args, &cases, &mut summary, as_json).await?;
    }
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
