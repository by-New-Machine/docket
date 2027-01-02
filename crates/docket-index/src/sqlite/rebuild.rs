use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;

use docket_spec::{ArtifactState, CaseId, Classification, EventSpan, RevisionNumber, SnapshotId};
use rusqlite::{Statement, params};

use super::reader::clamp_keyset_limit;
use super::{
    ReadOnlySqliteIndex, SqliteIndex, classification, data_rights_to_str, fts, link_conf_to_str,
    sensitivity_to_str,
};
use crate::schema::EFFECTIVE_POLICY;
use crate::{DistilledRevisionWrite, IndexError, IndexedEventInput};

/// Monotonic case policy floor preserved across index rebuilds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RebuiltCasePolicy {
    pub classification: Classification,
    pub allow_export: bool,
}

impl RebuiltCasePolicy {
    #[must_use]
    pub fn new(classification: Classification, allow_export: bool) -> Self {
        Self {
            classification,
            allow_export: allow_export && !classification.is_vault_only(),
        }
    }

    #[must_use]
    pub fn ratchet(self, incoming: Self) -> Self {
        let classification = self.classification.ratchet(incoming.classification);
        Self {
            classification,
            allow_export: self.allow_export
                && incoming.allow_export
                && !classification.is_vault_only(),
        }
    }
}

/// Verified restore metadata recovered from a CAS proof object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebuiltVerification {
    pub snapshot_id: SnapshotId,
    pub verified_at: String,
}

/// One verified revision recovered from CAS for rebuilding `index.sqlite`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebuiltRevisionInput {
    pub write: DistilledRevisionWrite,
    pub verified: Option<RebuiltVerification>,
    pub events: Vec<IndexedEventInput>,
}

/// Builds the bounded case excerpt used in `cases.sanitized_excerpt` and `cases_fts`.
#[must_use]
pub fn build_sanitized_excerpt(events: &[EventSpan]) -> String {
    events
        .iter()
        .take(12)
        .map(|e| e.content.chars().take(240).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n")
}

fn sidecar_path(path: &std::path::Path, suffix: &str) -> PathBuf {
    let mut sidecar = path.as_os_str().to_owned();
    sidecar.push(suffix);
    PathBuf::from(sidecar)
}

fn remove_empty_sidecar(path: &std::path::Path, suffix: &str) -> Result<(), IndexError> {
    let sidecar = sidecar_path(path, suffix);
    let meta = match fs::symlink_metadata(&sidecar) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(IndexError::Storage(err.to_string())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(IndexError::Storage(format!(
            "refusing non-regular SQLite sidecar: {}",
            sidecar.display()
        )));
    }
    if meta.len() != 0 {
        return Err(IndexError::Storage(format!(
            "non-empty SQLite sidecar remained after checkpoint: {}",
            sidecar.display()
        )));
    }
    match fs::remove_file(&sidecar) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(IndexError::Storage(err.to_string())),
    }
}

fn validate_and_ratchet(
    revisions: &[RebuiltRevisionInput],
    existing_policy: Option<RebuiltCasePolicy>,
) -> Result<
    (
        &RebuiltRevisionInput,
        &RebuiltRevisionInput,
        RebuiltCasePolicy,
    ),
    IndexError,
> {
    let first = revisions.first().ok_or_else(|| {
        IndexError::Storage("rebuilt case must contain at least one revision".into())
    })?;
    let latest = revisions.last().ok_or_else(|| {
        IndexError::Storage("rebuilt case must contain at least one revision".into())
    })?;
    let case_id = first.write.manifest.case_id();
    for pair in revisions.windows(2) {
        if pair[1].write.manifest.case_id() != case_id {
            return Err(IndexError::Storage(
                "rebuilt case revisions have mismatched case_id".into(),
            ));
        }
        if pair[0].write.manifest.revision() >= pair[1].write.manifest.revision() {
            return Err(IndexError::Storage(
                "rebuilt case revisions must be strictly ascending".into(),
            ));
        }
    }
    let mut policy = RebuiltCasePolicy::new(
        first.write.manifest.classification(),
        first.write.manifest.allow_export(),
    );
    for rev in &revisions[1..] {
        policy = policy.ratchet(RebuiltCasePolicy::new(
            rev.write.manifest.classification(),
            rev.write.manifest.allow_export(),
        ));
    }
    if let Some(existing) = existing_policy {
        policy = policy.ratchet(existing);
    }
    Ok((first, latest, policy))
}

fn insert_rebuilt_case_row(
    case_stmt: &mut Statement<'_>,
    first: &RebuiltRevisionInput,
    latest: &RebuiltRevisionInput,
    latest_verified_revision: Option<u32>,
    policy: RebuiltCasePolicy,
) -> Result<(), IndexError> {
    let latest_manifest = &latest.write.manifest;
    let case_id = latest_manifest.case_id();
    let (title, card_json, error_tags_json, excerpt, parent_session_id) =
        if policy.classification.is_vault_only() {
            ("[vault_only]", "{}".to_owned(), "[]".to_owned(), "", None)
        } else {
            (
                latest.write.card.title.as_str(),
                serde_json::to_string(&latest.write.card)?,
                serde_json::to_string(&latest.write.card.error_tags)?,
                latest.write.sanitized_excerpt.as_str(),
                latest_manifest.provenance().parent_session_id.as_deref(),
            )
        };
    let inserted = case_stmt.execute(params![
        case_id.as_str(),
        latest_manifest.revision().get(),
        latest_verified_revision,
        data_rights_to_str(policy.classification.data_rights()),
        sensitivity_to_str(policy.classification.sensitivity()),
        policy.allow_export,
        latest_manifest.signals().benchmark_candidate,
        parent_session_id,
        link_conf_to_str(latest_manifest.link_confidence()),
        latest_manifest.project().repo_id,
        latest.write.card.outcome,
        title,
        first.write.created_at,
        latest.write.updated_at,
        card_json,
        error_tags_json,
        excerpt,
    ])?;
    if inserted == 0 {
        return Err(IndexError::ImmutableRevision(format!(
            "{case_id} already recorded in rebuilt index"
        )));
    }
    Ok(())
}

fn insert_rebuilt_revisions(
    rev_stmt: &mut Statement<'_>,
    art_stmt: &mut Statement<'_>,
    case_id: &CaseId,
    revisions: &[RebuiltRevisionInput],
    policy: RebuiltCasePolicy,
) -> Result<(), IndexError> {
    for rev in revisions {
        let manifest = &rev.write.manifest;
        let rev_num: RevisionNumber = manifest.revision();
        let sanitized = manifest
            .files_blake3()
            .iter()
            .filter(|(rel, _)| rel.is_agent_readable_layer())
            .collect::<BTreeMap<_, _>>();
        let (state, snapshot_id, verified_at) = match &rev.verified {
            Some(v) => (
                ArtifactState::RestoredVerified,
                Some(v.snapshot_id.as_str()),
                Some(v.verified_at.as_str()),
            ),
            None => (ArtifactState::UploadedPrimary, None, None),
        };
        rev_stmt.execute(params![
            case_id.as_str(),
            rev_num.get(),
            data_rights_to_str(policy.classification.data_rights()),
            sensitivity_to_str(policy.classification.sensitivity()),
            policy.allow_export,
            data_rights_to_str(manifest.data_rights()),
            sensitivity_to_str(manifest.sensitivity()),
            link_conf_to_str(manifest.link_confidence()),
            state.as_str(),
            snapshot_id,
            rev.write.manifest_sha256.as_str(),
            serde_json::to_string(&sanitized)?,
            rev.write.created_at,
            verified_at,
        ])?;
        for art in manifest.artifacts() {
            art_stmt.execute(params![
                art.artifact_id,
                case_id.as_str(),
                rev_num.get(),
                art.source,
                art.storage_kind,
                art.source_path,
                art.raw_sha256.as_str(),
                i64::try_from(art.size_bytes).map_err(|_| IndexError::Storage(
                    "artifact size exceeds SQLite integer range".into()
                ))?,
                state.as_str(),
            ])?;
        }
    }
    Ok(())
}

impl ReadOnlySqliteIndex {
    /// Reads the strictest effective policy recorded for every case in the index.
    pub fn list_case_policies(&self) -> Result<BTreeMap<CaseId, RebuiltCasePolicy>, IndexError> {
        let conn = self.lock_conn()?;
        let sql = format!(
            "SELECT c.case_id, {EFFECTIVE_POLICY}
             FROM cases c
             LEFT JOIN revisions h ON h.case_id = c.case_id
             GROUP BY c.case_id"
        );
        let mut stmt = conn.prepare(&sql)?;
        let mut policies = BTreeMap::new();
        for row in stmt.query_and_then([], |row| {
            let case_id = CaseId::parse(row.get::<_, String>(0)?)?;
            let class = classification(row, 1)?;
            let allow_export = row.get::<_, Option<bool>>(3)? == Some(true);
            Ok::<_, IndexError>((case_id, RebuiltCasePolicy::new(class, allow_export)))
        })? {
            let (case_id, policy) = row?;
            policies.insert(case_id, policy);
        }
        Ok(policies)
    }

    /// Keyset-paginated case policy scan ordered deterministically by `case_id ASC`.
    ///
    /// `limit` is clamped to `1..=5_000`.
    pub fn list_case_policies_after(
        &self,
        after: Option<&CaseId>,
        limit: usize,
    ) -> Result<BTreeMap<CaseId, RebuiltCasePolicy>, IndexError> {
        let conn = self.lock_conn()?;
        let limit = clamp_keyset_limit(limit);
        let map_row = |row: &rusqlite::Row<'_>| -> Result<(CaseId, RebuiltCasePolicy), IndexError> {
            let case_id = CaseId::parse(row.get::<_, String>(0)?)?;
            let class = classification(row, 1)?;
            let allow_export = row.get::<_, Option<bool>>(3)? == Some(true);
            Ok((case_id, RebuiltCasePolicy::new(class, allow_export)))
        };
        let mut policies = BTreeMap::new();
        if let Some(after) = after {
            let sql = format!(
                "SELECT c.case_id, {EFFECTIVE_POLICY}
                 FROM (
                     SELECT case_id, data_rights, sensitivity, allow_export
                     FROM cases
                     WHERE case_id > ?1
                     ORDER BY case_id ASC
                     LIMIT ?2
                 ) c
                 LEFT JOIN revisions h ON h.case_id = c.case_id
                 GROUP BY c.case_id
                 ORDER BY c.case_id ASC"
            );
            let mut stmt = conn.prepare(&sql)?;
            for row in stmt.query_and_then(params![after.as_str(), limit], map_row)? {
                let (case_id, policy) = row?;
                policies.insert(case_id, policy);
            }
        } else {
            let sql = format!(
                "SELECT c.case_id, {EFFECTIVE_POLICY}
                 FROM (
                     SELECT case_id, data_rights, sensitivity, allow_export
                     FROM cases
                     ORDER BY case_id ASC
                     LIMIT ?1
                 ) c
                 LEFT JOIN revisions h ON h.case_id = c.case_id
                 GROUP BY c.case_id
                 ORDER BY c.case_id ASC"
            );
            let mut stmt = conn.prepare(&sql)?;
            for row in stmt.query_and_then(params![limit], map_row)? {
                let (case_id, policy) = row?;
                policies.insert(case_id, policy);
            }
        }
        Ok(policies)
    }
}

impl SqliteIndex {
    /// Inserts a batch of complete cases with all of their CAS revisions inside a single
    /// publication lock and `IMMEDIATE` transaction.
    ///
    /// Computes the monotonic cross-revision policy ratchet (including any preserved
    /// local policy floor) for every case BEFORE writing any rows, so `vault_only` cases
    /// never touch FTS5 tables or store unblanked searchable fields even transiently.
    pub fn record_rebuilt_cases_batch(
        &self,
        cases: &[(&[RebuiltRevisionInput], Option<RebuiltCasePolicy>)],
    ) -> Result<Vec<RebuiltCasePolicy>, IndexError> {
        if cases.is_empty() {
            return Ok(Vec::new());
        }
        let mut prepared = Vec::with_capacity(cases.len());
        for &(revisions, existing_policy) in cases {
            let (first, latest, policy) = validate_and_ratchet(revisions, existing_policy)?;
            let latest_verified_revision = revisions
                .iter()
                .filter(|rev| rev.verified.is_some())
                .map(|rev| rev.write.manifest.revision().get())
                .max();
            prepared.push((first, latest, revisions, latest_verified_revision, policy));
        }

        self.write(|tx| {
            let mut case_stmt = tx.prepare(
                "INSERT INTO cases (case_id, latest_revision, latest_verified_revision,
                    data_rights, sensitivity, allow_export, benchmark_candidate,
                    parent_session_id, link_confidence, repo_id, outcome, title,
                    created_at, updated_at, card_json, error_tags_json, sanitized_excerpt)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
                 ON CONFLICT(case_id) DO NOTHING",
            )?;
            let mut rev_stmt = tx.prepare(
                "INSERT INTO revisions (case_id, revision, data_rights, sensitivity, allow_export,
                    original_data_rights, original_sensitivity, link_confidence, state,
                    snapshot_id, manifest_sha256, sanitized_objects_json, created_at, verified_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            )?;
            let mut art_stmt = tx.prepare(
                "INSERT INTO artifacts (artifact_id, case_id, revision, source, storage_kind,
                    source_path, raw_sha256, size_bytes, state)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )?;
            let mut policies = Vec::with_capacity(prepared.len());
            for (first, latest, revisions, latest_verified_revision, policy) in prepared {
                let case_id = first.write.manifest.case_id();
                insert_rebuilt_case_row(
                    &mut case_stmt,
                    first,
                    latest,
                    latest_verified_revision,
                    policy,
                )?;
                insert_rebuilt_revisions(&mut rev_stmt, &mut art_stmt, case_id, revisions, policy)?;
                if !policy.classification.is_vault_only() {
                    fts::insert_search_data(tx, &latest.write)?;
                    let _ = fts::insert_event_search_data(tx, case_id, &latest.events)?;
                }
                policies.push(policy);
            }
            Ok(policies)
        })
    }

    /// Inserts a complete case with all of its CAS revisions in a single transaction.
    ///
    /// Computes the monotonic cross-revision policy ratchet (including any preserved
    /// local policy floor) BEFORE writing any rows, so `vault_only` cases never touch
    /// FTS5 tables or store unblanked searchable fields even transiently.
    pub fn record_rebuilt_case(
        &self,
        revisions: &[RebuiltRevisionInput],
        existing_policy: Option<RebuiltCasePolicy>,
    ) -> Result<Classification, IndexError> {
        let policies = self.record_rebuilt_cases_batch(&[(revisions, existing_policy)])?;
        policies
            .into_iter()
            .next()
            .map(|policy| policy.classification)
            .ok_or_else(|| IndexError::Storage("rebuilt batch returned no case policy".into()))
    }

    /// Flushes WAL frames, switches to standalone `DELETE` journal mode, verifies integrity,
    /// closes the connection, and ensures no active journal sidecars remain.
    pub fn finalize_standalone(self) -> Result<(), IndexError> {
        let path = self.inner.path.clone();
        let conn = self
            .inner
            .conn
            .into_inner()
            .map_err(|_| IndexError::Storage("index mutex poisoned".into()))?;
        let (busy, _, _): (i64, i64, i64) =
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?;
        if busy != 0 {
            return Err(IndexError::Storage(
                "index checkpoint blocked by another reader".into(),
            ));
        }
        let mode: String =
            conn.pragma_update_and_check(None, "journal_mode", "DELETE", |row| row.get(0))?;
        if !mode.eq_ignore_ascii_case("delete") {
            return Err(IndexError::Storage(format!(
                "expected DELETE journal mode for standalone snapshot, got {mode}"
            )));
        }
        let check: String = conn.pragma_query_value(None, "integrity_check", |row| row.get(0))?;
        if check != "ok" {
            return Err(IndexError::Storage(format!(
                "standalone index integrity check failed: {check}"
            )));
        }
        conn.close()
            .map_err(|(_, err)| IndexError::Storage(err.to_string()))?;
        remove_empty_sidecar(&path, "-wal")?;
        remove_empty_sidecar(&path, "-shm")?;
        remove_empty_sidecar(&path, "-journal")?;
        Ok(())
    }
}
