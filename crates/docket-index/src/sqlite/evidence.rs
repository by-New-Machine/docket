use docket_spec::{Blake3Digest, CaseId, HexDigest64, RevisionNumber};
use rusqlite::{Connection, Row, params};
use serde::Deserialize;

use super::{MigrationState, ReadOnlySqliteIndex};
use crate::IndexError;
use crate::schema::EFFECTIVE_POLICY;

const EVIDENCE_CASE_BATCH: i64 = 2_000;
const MAX_OBJECT_MAP_BYTES: usize = 16 * 1024 * 1024;

/// Sanitized object bindings for a verified revision that passed the index read policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceRevision {
    pub case_id: CaseId,
    pub revision: RevisionNumber,
    pub manifest_sha256: HexDigest64,
    pub card: Blake3Digest,
    pub events: Blake3Digest,
    /// The current case summary's repository for additional policy checks by callers.
    pub repo_id: Option<String>,
}

#[derive(Deserialize)]
struct EvidenceObjects {
    #[serde(rename = "distilled/card.json")]
    card: Blake3Digest,
    #[serde(rename = "sanitized/events.jsonl")]
    events: Blake3Digest,
}

fn evidence_query_with_bounds(bounds: &str) -> String {
    format!(
        "WITH policy AS MATERIALIZED (
             SELECT c.case_id, {EFFECTIVE_POLICY}
             FROM cases c
             JOIN revisions latest ON latest.case_id = c.case_id AND latest.revision = c.latest_revision
             JOIN revisions h ON h.case_id = c.case_id
             {bounds}
             GROUP BY c.case_id
         )
         SELECT r.case_id, r.revision, r.manifest_sha256, r.sanitized_objects_json, c.repo_id, r.verified_at
         FROM policy p
         JOIN cases c USING (case_id)
         JOIN revisions r USING (case_id)
         WHERE p.effective_rights IN ('own_open', 'own_private')
             AND p.effective_sensitivity = 'normal'
             AND typeof(r.verified_at) = 'text'
             AND r.state IN ('restored_verified', 'replicated_secondary', 'cleanup_eligible',
                             'quarantined', 'cleaned')"
    )
}

#[cfg(test)]
fn evidence_query() -> String {
    evidence_query_with_bounds("")
}

fn evidence_row(row: &Row<'_>) -> Result<EvidenceRevision, IndexError> {
    let invalid_objects = || IndexError::Storage("invalid evidence object map in index".into());
    let json = row.get_ref(3)?.as_str().map_err(|_| invalid_objects())?;
    if json.len() > MAX_OBJECT_MAP_BYTES || !json.trim_start().starts_with('{') {
        return Err(invalid_objects());
    }
    let objects: EvidenceObjects = serde_json::from_str(json).map_err(|_| invalid_objects())?;
    let invalid_identity =
        |_| IndexError::Storage("invalid evidence revision identity in index".into());
    Ok(EvidenceRevision {
        case_id: CaseId::parse(row.get::<_, String>(0)?).map_err(invalid_identity)?,
        revision: RevisionNumber::new(row.get(1)?).map_err(invalid_identity)?,
        manifest_sha256: HexDigest64::parse("sha256", row.get::<_, String>(2)?)
            .map_err(invalid_identity)?,
        card: objects.card,
        events: objects.events,
        repo_id: row.get(4)?,
    })
}

fn next_case_window(
    conn: &Connection,
    after: Option<&str>,
) -> Result<Option<(String, i64)>, IndexError> {
    let (max_id, count): (Option<String>, i64) = if let Some(after) = after {
        conn.query_row(
            "SELECT max(case_id), count(*)
             FROM (SELECT case_id FROM cases WHERE case_id > ?1 ORDER BY case_id ASC LIMIT ?2)",
            params![after, EVIDENCE_CASE_BATCH],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?
    } else {
        conn.query_row(
            "SELECT max(case_id), count(*)
             FROM (SELECT case_id FROM cases ORDER BY case_id ASC LIMIT ?1)",
            params![EVIDENCE_CASE_BATCH],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?
    };
    Ok(max_id.filter(|_| count > 0).map(|id| (id, count)))
}

impl ReadOnlySqliteIndex {
    /// Counts all revisions and returns readable verified revisions ordered by case and revision.
    ///
    /// The count, all-history policy and object bindings come from the same read snapshot.
    /// Missing or invalid required bindings return an error.
    pub fn evidence_revisions(&self) -> Result<(usize, Vec<EvidenceRevision>), IndexError> {
        let conn = self.lock_conn()?;
        Self::evidence_snapshot(&conn)
    }

    /// Streams readable verified revisions in deterministic `(case_id ASC, revision ASC)` order
    /// from a single read snapshot, returning the total revision count in the index.
    pub fn for_each_evidence_revision(
        &self,
        visit: impl FnMut(EvidenceRevision) -> Result<(), IndexError>,
    ) -> Result<usize, IndexError> {
        let conn = self.lock_conn()?;
        Self::for_each_evidence_snapshot(&conn, visit)
    }

    /// Read a checked read-only snapshot, including an already active WAL transaction.
    pub fn evidence_snapshot(
        conn: &Connection,
    ) -> Result<(usize, Vec<EvidenceRevision>), IndexError> {
        let mut revisions = Vec::new();
        let total = Self::for_each_evidence_snapshot(conn, |rev| {
            revisions.push(rev);
            Ok(())
        })?;
        Ok((total, revisions))
    }

    /// Streams readable verified revisions from a checked read-only snapshot in bounded
    /// keyset batches of cases, returning the total revision count in the index.
    pub fn for_each_evidence_snapshot(
        conn: &Connection,
        mut visit: impl FnMut(EvidenceRevision) -> Result<(), IndexError>,
    ) -> Result<usize, IndexError> {
        if !conn.is_readonly("main")? {
            return Err(IndexError::Storage(
                "evidence requires a read-only index".into(),
            ));
        }
        let tx = conn
            .is_autocommit()
            .then(|| conn.unchecked_transaction())
            .transpose()?;
        if !matches!(
            MigrationState::detect(conn)?,
            MigrationState::LegacyV2 | MigrationState::CurrentV3
        ) {
            return Err(IndexError::Storage(
                "evidence requires a complete v2 or v3 index".into(),
            ));
        }
        let total_i64: i64 =
            conn.query_row("SELECT count(*) FROM revisions", [], |row| row.get(0))?;
        let total = usize::try_from(total_i64)
            .map_err(|_| IndexError::Storage("evidence revision count is out of range".into()))?;
        {
            let first_sql = evidence_query_with_bounds("WHERE c.case_id <= ?1");
            let next_sql = evidence_query_with_bounds("WHERE c.case_id > ?1 AND c.case_id <= ?2");
            let mut first_stmt = conn.prepare(&first_sql)?;
            let mut next_stmt = conn.prepare(&next_sql)?;
            let mut after: Option<String> = None;
            let mut batch = Vec::new();

            while let Some((hi, count)) = next_case_window(conn, after.as_deref())? {
                batch.clear();
                let mut rows = if let Some(lo) = after.as_deref() {
                    next_stmt.query(params![lo, hi.as_str()])?
                } else {
                    first_stmt.query(params![hi.as_str()])?
                };
                while let Some(row) = rows.next()? {
                    if !row.get::<_, String>(5)?.trim().is_empty() {
                        batch.push(evidence_row(row)?);
                    }
                }
                drop(rows);
                batch.sort_unstable_by(|a, b| {
                    (&a.case_id, a.revision.get()).cmp(&(&b.case_id, b.revision.get()))
                });
                for rev in batch.drain(..) {
                    visit(rev)?;
                }
                if count < EVIDENCE_CASE_BATCH {
                    break;
                }
                after = Some(hi);
            }
        }
        if let Some(tx) = tx {
            tx.commit()?;
        }
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use rusqlite::{Connection, StatementStatus};

    use super::evidence_query;
    use crate::schema::SCHEMA_SQL;

    #[test]
    fn evidence_plan_uses_revision_keys_and_work_scales_with_history()
    -> Result<(), Box<dyn std::error::Error>> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(SCHEMA_SQL)?;
        db.execute_batch(
            "WITH RECURSIVE numbers(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM numbers WHERE n < 501)
             INSERT INTO cases (case_id, latest_revision, data_rights, sensitivity,
                 link_confidence, outcome, title, created_at, updated_at, card_json,
                 error_tags_json, sanitized_excerpt)
             SELECT 'tv-' || n, 1, 'own_open', 'normal', 'exact', 'success', '', '1', '1',
                 '{}', '[]', '' FROM numbers;",
        )?;
        let sql = evidence_query();
        let plan = db
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?
            .query_map([], |row| row.get::<_, String>(3))?
            .collect::<Result<Vec<_>, _>>()?;
        for alias in ["h", "latest"] {
            assert!(
                plan.iter()
                    .any(|line| line.starts_with(&format!("SEARCH {alias} "))
                        && line.contains("(case_id=?")),
                "{plan:?}"
            );
        }
        assert!(
            !plan.iter().any(|line| line.contains("CORRELATED")),
            "{plan:?}"
        );

        let measure = |history| -> Result<i32, Box<dyn std::error::Error>> {
            db.execute(
                "WITH RECURSIVE numbers(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM numbers WHERE n < ?1)
                 INSERT OR IGNORE INTO revisions (case_id, revision, data_rights, sensitivity,
                     link_confidence, state, manifest_sha256, created_at, verified_at)
                 SELECT c.case_id, n, 'own_open', 'normal', 'exact', 'restored_verified', '', '1', '2'
                 FROM cases c JOIN numbers ON n = 1 OR c.case_id = 'tv-1'",
                [history],
            )?;
            let mut stmt = db.prepare(&sql)?;
            let mut rows = stmt.query([])?;
            let mut found = 0;
            while rows.next()?.is_some() {
                found += 1;
            }
            assert_eq!(found, 500 + history);
            drop(rows);
            Ok(stmt.get_status(StatementStatus::VmStep))
        };
        let short = measure(1_000)?;
        let long = measure(4_000)?;
        assert!(
            long > short && long < short * 4,
            "{short} -> {long} steps; {plan:?}"
        );
        Ok(())
    }
}
