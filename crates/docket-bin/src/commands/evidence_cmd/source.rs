use bytes::Bytes;
use docket_index::{EvidenceRevision, ReadOnlySqliteIndex};
use docket_pipeline::{CheckObserver, CompiledPolicyRules, with_readonly_sqlite_snapshot};
use docket_spec::{
    ArchivePolicy, Blake3Digest, CaseCard, CaseEvidence, DataRights, EventSpan, OutcomeOrigin,
};
use docket_vault::{
    AgeSanitizedKeyRing, DEFAULT_MAX_DECOMPRESSED_BYTES, SanitizedVaultReader,
    open_sanitized_object,
};

use super::store::Record;
use crate::commands::{CommandResult, failure, invalid_argument};
use crate::paths::VaultPaths;

const READ_RIGHTS: &[DataRights] = &[DataRights::OwnOpen, DataRights::OwnPrivate];

pub(super) struct Source<'a> {
    paths: &'a VaultPaths,
    backend: Box<dyn SanitizedVaultReader>,
    pub keys: AgeSanitizedKeyRing,
    policy: Option<(ArchivePolicy, CompiledPolicyRules)>,
    pub total: usize,
    pub rows: Vec<EvidenceRevision>,
}

fn read_index(paths: &VaultPaths) -> CommandResult<(usize, Vec<EvidenceRevision>)> {
    let unavailable = || failure("cannot enumerate verified local revisions");
    let path = ReadOnlySqliteIndex::checked_path(&paths.index_db).map_err(|_| unavailable())?;
    // A regular read-only open can create -wal and -shm beside an idle index.
    // A zero copy budget uses an immutable checked read or the existing live WAL.
    with_readonly_sqlite_snapshot(&path, 0, |conn| {
        Ok(ReadOnlySqliteIndex::evidence_snapshot(conn))
    })
    .map_err(|_| unavailable())?
    .map_err(|_| unavailable())
}

impl<'a> Source<'a> {
    pub fn open(paths: &'a VaultPaths) -> CommandResult<Self> {
        // Resolve once to avoid following a concurrent switch to remote storage.
        let backend = paths.options.open_local(paths)?;
        let policy = paths
            .load_validated_policy()
            .map_err(|_| invalid_argument("invalid local read policy"))?;
        let (total, rows) = read_index(paths)?;
        let keys = AgeSanitizedKeyRing::load_file(&paths.sanitized_key)
            .map_err(|_| failure("cannot open the sanitized key"))?;
        Ok(Self {
            paths,
            backend,
            keys,
            policy,
            total,
            rows,
        })
    }

    pub fn recheck(&self) -> CommandResult<()> {
        let (total, rows) = read_index(self.paths)?;
        if total != self.total
            || rows != self.rows
            || !self.paths.options.is_local(self.paths)?
            || AgeSanitizedKeyRing::load_file(&self.paths.sanitized_key)
                .map_err(|_| failure("cannot recheck the sanitized key"))?
                .recipient_string()
                != self.keys.recipient_string()
            || self
                .paths
                .load_policy()
                .map_err(|_| failure("cannot recheck read policy"))?
                .as_ref()
                != self.policy.as_ref().map(|(policy, _)| policy)
        {
            return Err(failure(
                "archive or policy changed during evidence processing, retry",
            ));
        }
        Ok(())
    }

    fn allows(&self, repo_id: Option<&str>) -> bool {
        self.policy.as_ref().is_none_or(|(policy, rules)| {
            !rules.vetoes_repo_read_for_rights(policy, repo_id, READ_RIGHTS)
        })
    }

    async fn object(&self, key: &Blake3Digest) -> CommandResult<Bytes> {
        let encrypted = self
            .backend
            .get_sanitized_object(key)
            .await
            .map_err(|_| failure("cannot read an eligible sanitized object"))?;
        open_sanitized_object(key, &encrypted, &self.keys, DEFAULT_MAX_DECOMPRESSED_BYTES)
            .map_err(|_| failure("cannot verify an eligible sanitized object"))
    }

    // The historical card and current summary can refer to different repositories.
    pub async fn card(&self, row: &EvidenceRevision) -> CommandResult<Option<CaseCard>> {
        if !self.allows(row.repo_id.as_deref()) {
            return Ok(None);
        }
        let manifest =
            docket_export::verified_evidence_manifest(self.backend.as_ref(), &self.keys, row)
                .await
                .map_err(|_| failure("revision manifest or sanitized object binding mismatch"))?;
        if manifest.classification().is_vault_only()
            || !self.allows(manifest.project().repo_id.as_deref())
        {
            return Ok(None);
        }
        let card: CaseCard = serde_json::from_slice(&self.object(&row.card).await?)
            .map_err(|_| failure("invalid sanitized card"))?;
        if card.case_id != row.case_id {
            return Err(failure("sanitized card identity mismatch"));
        }
        Ok(self.allows(card.repo_id.as_deref()).then_some(card))
    }

    pub async fn derive(&self, row: &EvidenceRevision, card: CaseCard) -> CommandResult<Record> {
        let events = self.object(&row.events).await?;
        let evidence = derive_checks(&card, &events)?;
        Record::new(row, evidence)
    }
}

fn derive_checks(card: &CaseCard, events: &[u8]) -> CommandResult<CaseEvidence> {
    let mut references = match &card.evidence {
        Some(evidence) if super::validate::consistent(&evidence.checks) => {
            super::validate::References::new(&evidence.checks)
        }
        Some(_) => return Err(failure("inconsistent check observations")),
        None => super::validate::References::default(),
    };
    let mut previous = 0;
    let mut count = 0;
    let mut observer = CheckObserver::default();
    for line in events.split(|c| *c == b'\n') {
        if line.is_empty() || line == b"\r" {
            continue;
        }
        let span: EventSpan =
            serde_json::from_slice(line).map_err(|_| failure("invalid sanitized event"))?;
        if span.case_id != card.case_id || span.seq.get() <= previous {
            return Err(failure("sanitized event identity or order mismatch"));
        }
        count += 1;
        previous = span.seq.get();
        if card.evidence.is_none() {
            observer.observe_legacy(&span);
        } else {
            references.observe(span);
        }
    }
    if count != card.metrics.event_count
        || card.evidence.as_ref().is_some_and(|e| {
            e.checks.attempts > count || e.checks.recent.iter().any(|a| !references.matches(a))
        })
    {
        return Err(failure("sanitized event count or reference mismatch"));
    }
    Ok(card
        .evidence
        .clone()
        .unwrap_or_else(|| observer.finish(OutcomeOrigin::Unknown)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use docket_spec::CheckResult;
    use serde_json::json;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn observations() -> Result<CaseCard, Box<dyn std::error::Error>> {
        let mut card: CaseCard = serde_json::from_str(include_str!(
            "../../../../../fixtures/t3-codex-basic/expected/card.json"
        ))?;
        card.metrics.event_count = 2;
        card.evidence = Some(serde_json::from_value(json!({
            "outcome_origin":"plugin_reported",
            "checks":{"attempts":1,"passed":1,"failed":0,"unknown":0,"retries":0,"recoveries":0,
                "last_result":"passed","tests_passed":true,
                "recent":[{"call_seq":1,"result_seq":2,"basis":"plugin_exit_code","result":"passed","retry_of":null}]}
        }))?);
        Ok(card)
    }

    fn events(card: &CaseCard, kind: &str, parent: &str, exit: i32) -> Vec<u8> {
        let first = json!({"case_id":card.case_id,"seq":1,"span_id":"call","source":"probe",
            "actor":"assistant","type":kind,"ts":"2026-01-01T00:00:00Z","tool_name":"shell","content":"cargo test"});
        let second = json!({"case_id":card.case_id,"seq":2,"span_id":"response","source":"probe","parent_span_id":parent,
            "actor":"tool","type":"tool_result","ts":"2026-01-01T00:00:01Z","tool_name":"shell","content":"","exit_code":exit});
        format!("{first}\n{second}\n").into_bytes()
    }

    #[test]
    fn stored_attempts_must_link_real_calls_and_agree_with_exit_status() -> TestResult {
        let card = observations()?;
        let valid =
            derive_checks(&card, &events(&card, "tool_call", "call", 0)).map_err(|e| e.1)?;
        assert_eq!(valid.checks.last_result, Some(CheckResult::Passed));
        for (kind, parent, exit) in [
            ("message", "call", 0),
            ("tool_call", "other", 0),
            ("tool_call", "call", 1),
        ] {
            assert!(
                derive_checks(&card, &events(&card, kind, parent, exit)).is_err(),
                "{kind} {parent} {exit}"
            );
        }
        Ok(())
    }

    #[test]
    fn stored_attempt_counts_must_cover_their_recent_results() -> TestResult {
        let mut card = observations()?;
        let checks = &mut card.evidence.as_mut().ok_or("missing fixture")?.checks;
        checks.passed = 0;
        checks.failed = 1;
        assert!(derive_checks(&card, &events(&card, "tool_call", "call", 0)).is_err());
        Ok(())
    }
    #[test]
    fn one_result_cannot_satisfy_two_calls_with_the_same_span_id() -> TestResult {
        let mut card = observations()?;
        card.metrics.event_count = 3;
        let c = &mut card.evidence.as_mut().ok_or("missing fixture")?.checks;
        c.attempts = 2;
        c.passed = 2;
        c.recent[0].result_seq = std::num::NonZeroU64::new(3);
        let mut copy = c.recent[0].clone();
        copy.call_seq = std::num::NonZeroU64::new(2).ok_or("invalid sequence")?;
        c.recent.push(copy);
        let stream = String::from_utf8(events(&card, "tool_call", "call", 0))?;
        let (first, result) = stream.split_once('\n').ok_or("fixture")?;
        let mut second: serde_json::Value = serde_json::from_str(first)?;
        second["seq"] = json!(2);
        let mut reply: serde_json::Value = serde_json::from_str(result)?;
        reply["seq"] = json!(3);
        let stream = format!("{first}\n{second}\n{reply}\n");
        assert!(derive_checks(&card, stream.as_bytes()).is_err());
        Ok(())
    }
}
