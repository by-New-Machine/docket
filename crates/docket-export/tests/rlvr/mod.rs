use std::fs;
#[cfg(unix)]
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use docket_export::{
    Acceptance, AssessmentSet, ExportError, ExportFilter, ExportFormat, VaultTrajectoryExporter,
    Verification,
};
use docket_index::{IndexReader, IndexWriter, SqliteIndex};
use docket_spec::{CaseId, HexDigest64, RevisionNumber};
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::support::{EscalatingKeys, Fixture, OPEN, PRIVATE, Result, Seed, SplitIndex, Veto};
use crate::{enabled, explicit, request};

fn record(case_id: &str, revision: u32) -> Value {
    json!({ "case_id": case_id, "revision": revision, "manifest_sha256": "a".repeat(64) })
}

fn assessed(case_id: &str, revision: u32, verification: Verification) -> Value {
    let mut value = record(case_id, revision);
    value["verification"] = json!(verification);
    value
}

fn assessments(records: &[Value]) -> Result<AssessmentSet> {
    let lines = records.iter().map(Value::to_string).collect::<Vec<_>>();
    Ok(AssessmentSet::parse_jsonl(&lines.join("\n"))?)
}

fn bound(fixture: &Fixture, id: &str, verification: Verification) -> Result<Value> {
    let mut record = assessed(id, 1, verification);
    let revision = fixture
        .index
        .get_revision(&CaseId::parse(id)?, Some(RevisionNumber::new(1)?))?
        .ok_or("missing test revision")?;
    record["manifest_sha256"] = json!(revision.manifest_sha256);
    Ok(record)
}

pub(super) fn fixture_assessments(fixture: &Fixture) -> Result<AssessmentSet> {
    let mut records = vec![bound(fixture, OPEN, Verification::Passed)?];
    if fixture.index.get_case(&CaseId::parse(PRIVATE)?)?.is_some() {
        records.push(bound(fixture, PRIVATE, Verification::Failed)?);
    }
    assessments(&records)
}

#[test]
fn strict_objects_are_bound_to_case_revision_and_manifest() -> Result {
    let id = CaseId::parse(OPEN)?;
    let revision = RevisionNumber::new(1)?;
    let newer_revision = revision.next()?;
    let sha = HexDigest64::parse("sha256", "a".repeat(64))?;
    let mut second = assessed(OPEN, 2, Verification::Failed);
    second["acceptance"] = json!(Acceptance::Rejected);
    second["human_corrections"] = json!(0);
    let set = AssessmentSet::parse_jsonl(&format!("{}\r\n{second}\n", record(OPEN, 1)))?;
    let first = set.get(&id, revision, &sha).ok_or("missing assessment")?;
    assert_eq!(
        (
            first.verification,
            first.acceptance,
            first.human_corrections
        ),
        (Verification::Unknown, Acceptance::Unknown, None)
    );
    let second = set
        .get(&id, newer_revision, &sha)
        .ok_or("missing assessment")?;
    assert_eq!(
        (
            second.verification,
            second.acceptance,
            second.human_corrections
        ),
        (Verification::Failed, Acceptance::Rejected, Some(0))
    );
    let other_sha = HexDigest64::parse("sha256", "b".repeat(64))?;
    assert!(set.get(&id, revision, &other_sha).is_none());
    assert!(set.get(&CaseId::parse(PRIVATE)?, revision, &sha).is_none());
    assert!(
        AssessmentSet::parse_jsonl("")?
            .get(&id, revision, &sha)
            .is_none()
    );
    Ok(())
}

#[test]
fn rejects_malformed_records_without_echoing_private_text() -> Result {
    let mut base = record(OPEN, 1).to_string();
    assert_eq!(base.pop(), Some('}'));
    let canary = "assessment-canary";
    let mut malformed = vec![
        format!(r#"["{canary}",1,"{}"]"#, "a".repeat(64)),
        format!(r#"{{"case_id":"{canary}"}}"#),
        format!(r#""{canary}""#),
        format!(r#"{base},"case_id":"{canary}"}}"#),
        format!(r#"{base},"revision":"{canary}"}}"#),
        format!(r#"{base},"verification":"{canary}"}}"#),
        format!(r#"{base},"acceptance":"{canary}"}}"#),
        format!(r#"{base},"human_corrections":"{canary}"}}"#),
        format!(r#"{base},"unexpected":"{canary}"}}"#),
        format!(r#"{base},"human_corrections":null,"human_corrections":0}}"#),
        format!(r#"{base},"verification":null}}"#),
        format!(r#"{base},"verification":{{"passed":null}}}}"#),
        format!(r#"{base},"acceptance":{{"accepted":null}}}}"#),
        format!(r#"{base},"human_corrections":4294967296}}"#),
        format!(r#"{base},"human_corrections":-1}}"#),
        format!("{base}}} {{}}"),
        format!("{base}}}\n\n"),
        record(OPEN, 0).to_string(),
        record(OPEN, 1).to_string().replace(&"a".repeat(64), "bad"),
        "\n".into(),
    ];
    let record = record(OPEN, 1).to_string();
    malformed.push(format!("{record}\n{record}"));
    malformed.push(format!(
        "{record}\n{}",
        record.replace(&"a".repeat(64), &"b".repeat(64))
    ));
    for input in malformed {
        let err = AssessmentSet::parse_jsonl(&input)
            .err()
            .ok_or("malformed assessment accepted")?;
        assert!(matches!(err, ExportError::InvalidAssessments(_)));
        assert!(!err.to_string().contains(canary));
    }
    Ok(())
}

#[test]
fn assessment_parser_enforces_byte_and_record_limits() -> Result {
    let record = record(OPEN, 1).to_string();
    let max_line = format!("{record:1024}");
    AssessmentSet::parse_jsonl(&max_line)?;
    assert!(matches!(
        AssessmentSet::parse_jsonl(&format!("{max_line} ")),
        Err(ExportError::InvalidAssessments("record exceeds 1024 bytes"))
    ));

    let mut large_file = String::new();
    for index in 0..4_500 {
        use std::fmt::Write as _;
        let line = record.replace(OPEN, &format!("case-{index}"));
        writeln!(large_file, "{line:1023}")?;
    }
    assert!(large_file.len() > 4 * 1024 * 1024);
    AssessmentSet::parse_jsonl(&large_file)?;
    AssessmentSet::parse_reader(std::io::Cursor::new(large_file.as_bytes()))?;

    let many_records = (1..=20_005_u32)
        .map(|revision| record.replace("\"revision\":1", &format!("\"revision\":{revision}")))
        .collect::<Vec<_>>()
        .join("\n");
    let parsed = AssessmentSet::parse_jsonl(&many_records)?;
    assert!(
        parsed
            .get(
                &CaseId::parse(OPEN)?,
                RevisionNumber::new(20_005)?,
                &HexDigest64::parse("sha256", "a".repeat(64))?,
            )
            .is_some()
    );
    assert!(matches!(
        AssessmentSet::parse_jsonl(&format!("{many_records}\n{record}")),
        Err(ExportError::InvalidAssessments(
            "duplicate case and revision"
        ))
    ));
    Ok(())
}

#[tokio::test]
async fn declared_success_and_verification_claims_do_not_produce_rewards() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    fixture.seed(Seed::open(OPEN)).await?;
    let (exporter, _) = fixture.exporter()?;
    let req = request(&dir, ExportFormat::RlvrJsonl);
    let report = exporter.with_filter(enabled()).export_report(&req).await?;
    assert_eq!((report.exported_cases, report.skipped_cases), (0, 1));
    assert_eq!(report.skipped_unassessed, Some(1));
    assert_eq!(fs::read(&req.output_path)?, b"");
    Ok(())
}

#[tokio::test]
async fn only_exact_verification_counts_and_unassessed_rows_do_not_consume_the_limit() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    for (id, revision, outcome) in [
        ("case-a-accepted", 1, "success"),
        ("case-b-other-manifest", 1, "success"),
        ("case-c-old-revision", 1, "success"),
        ("case-c-old-revision", 2, "success"),
        ("case-d-excluded", 1, "filtered"),
        ("case-e-failed", 1, "success"),
        ("case-f-passed", 1, "failure"),
        ("case-g-later", 1, "success"),
    ] {
        fixture
            .seed(Seed {
                revision,
                outcome,
                ..Seed::open(id)
            })
            .await?;
    }
    let mut acceptance = record("case-a-accepted", 1);
    acceptance["acceptance"] = json!(Acceptance::Accepted);
    acceptance["human_corrections"] = json!(7);
    let mut other_manifest = assessed("case-b-other-manifest", 1, Verification::Passed);
    other_manifest["manifest_sha256"] = json!("b".repeat(64));
    let decisions = assessments(&[
        acceptance,
        other_manifest,
        assessed("case-c-old-revision", 1, Verification::Passed),
        bound(&fixture, "case-e-failed", Verification::Failed)?,
        bound(&fixture, "case-f-passed", Verification::Passed)?,
    ])?;
    let (exporter, mut cases) = fixture.exporter()?;
    cases.sort_by(|a, b| a.case_id.cmp(&b.case_id));
    let exporter = exporter.with_assessments(decisions);
    let req = request(&dir, ExportFormat::RlvrJsonl);
    for (outcome, reward, id, skipped, limit) in [
        ("success", 0.0, "case-e-failed", 3, 1),
        ("failure", 1.0, "case-f-passed", 0, 1),
    ] {
        let filter = ExportFilter {
            outcome: Some(outcome.into()),
            limit: Some(limit),
            ..enabled()
        };
        let req = docket_export::ExportRequest {
            output_path: dir.path().join(outcome),
            ..req.clone()
        };
        let report = exporter.export_filtered(&req, &cases, &filter).await?;
        assert_eq!((report.exported_cases, report.exported_events), (1, 2));
        assert_eq!(
            (report.skipped_cases, report.skipped_unassessed),
            (skipped, Some(skipped))
        );
        let row: Value = serde_json::from_slice(&fs::read(&req.output_path)?)?;
        assert_eq!(row["case_id"], id);
        assert_eq!(row["reward"], reward);
        assert!(row.get("acceptance").is_none());
        assert!(row.get("human_corrections").is_none());
    }
    Ok(())
}

#[tokio::test]
async fn historical_repo_veto_precedes_missing_assessments_and_other_omissions() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    fixture
        .seed(Seed {
            repo: Some("historical"),
            ..Seed::open(OPEN)
        })
        .await?;
    fixture
        .seed(Seed {
            repo: Some("current"),
            revision: 2,
            verified: false,
            ..Seed::open(OPEN)
        })
        .await?;
    let (exporter, cases) = fixture.exporter()?;
    assert_eq!(cases[0].repo_id.as_deref(), Some("current"));
    let exporter = exporter.with_repo_export_veto(|repo| repo == Some("historical"));
    let req = request(&dir, ExportFormat::RlvrJsonl);
    for (limit, repo_id) in [(None, None), (Some(0), Some("excluded".into()))] {
        let filter = ExportFilter {
            limit,
            repo_id,
            ..explicit(OPEN)?
        };
        assert!(matches!(
            exporter.export_filtered(&req, &cases, &filter).await,
            Err(ExportError::RightsViolation)
        ));
        assert!(!req.output_path.exists());
    }
    let report = exporter.export_filtered(&req, &cases, &enabled()).await?;
    assert_eq!(
        (report.skipped_cases, report.skipped_unassessed),
        (1, Some(0))
    );
    Ok(())
}

#[tokio::test]
async fn historical_repo_policy_is_checked_again_after_writing() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    fixture
        .seed(Seed {
            repo: Some("historical"),
            ..Seed::open(OPEN)
        })
        .await?;
    fixture
        .seed(Seed {
            repo: Some("current"),
            revision: 2,
            verified: false,
            ..Seed::open(OPEN)
        })
        .await?;
    let decisions = fixture_assessments(&fixture)?;
    let (exporter, _) = fixture.exporter()?;
    let checks = Arc::new(AtomicUsize::new(0));
    let exporter = exporter
        .with_assessments(decisions)
        .with_filter(explicit(OPEN)?)
        .with_repo_export_veto({
            let checks = Arc::clone(&checks);
            move |repo| repo == Some("historical") && checks.fetch_add(1, Ordering::Relaxed) != 0
        });
    let req = request(&dir, ExportFormat::RlvrJsonl);
    assert!(matches!(
        exporter.export_report(&req).await,
        Err(ExportError::RightsViolation)
    ));
    assert!(!req.output_path.exists());
    assert_eq!(checks.load(Ordering::Relaxed), 2);
    Ok(())
}

#[tokio::test]
async fn changed_manifest_blocks_publication_even_with_unchanged_objects() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    fixture.seed(Seed::open(OPEN)).await?;
    let cases = fixture.index.list_cases(10)?;
    let decisions = fixture_assessments(&fixture)?;
    let exporter = VaultTrajectoryExporter::new(
        SplitIndex {
            index: fixture.index,
            veto: Veto::ChangedManifest(
                AtomicUsize::new(0),
                HexDigest64::parse("sha256", "b".repeat(64))?,
            ),
        },
        fixture.vault,
        fixture.keys,
    )
    .with_assessments(decisions);
    let req = request(&dir, ExportFormat::RlvrJsonl);
    assert!(matches!(
        exporter
            .export_filtered(&req, &cases, &explicit(OPEN)?)
            .await,
        Err(ExportError::RightsViolation)
    ));
    assert!(!req.output_path.exists());
    Ok(())
}

#[tokio::test]
async fn live_policy_guard_refuses_publication_with_or_without_rows() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    fixture.seed(Seed::open(OPEN)).await?;
    let checks = Arc::new(AtomicUsize::new(0));
    let req = request(&dir, ExportFormat::RlvrJsonl);
    let decisions = fixture_assessments(&fixture)?;
    let (exporter, cases) = fixture.exporter()?;
    let exporter = exporter
        .with_assessments(decisions)
        .with_publication_guard({
            let checks = Arc::clone(&checks);
            move || {
                checks.fetch_add(1, Ordering::Relaxed);
                false
            }
        });
    for (index, limit) in [None, Some(0)].into_iter().enumerate() {
        let filter = ExportFilter { limit, ..enabled() };
        assert!(matches!(
            exporter.export_filtered(&req, &cases, &filter).await,
            Err(ExportError::RightsViolation)
        ));
        assert!(!req.output_path.exists());
        assert_eq!(checks.load(Ordering::Relaxed), index + 1);
    }
    Ok(())
}

#[tokio::test]
async fn destination_created_at_publication_is_preserved() -> Result {
    let dir = TempDir::new()?;
    let (exporter, _) = Fixture::empty(&dir)?.exporter()?;
    let req = request(&dir, ExportFormat::RlvrJsonl);
    let exporter = exporter.with_filter(enabled()).with_publication_guard({
        let destination = req.output_path.clone();
        move || fs::write(&destination, b"concurrent output").is_ok()
    });
    assert!(matches!(
        exporter.export_report(&req).await,
        Err(ExportError::Io(_))
    ));
    assert_eq!(fs::read(&req.output_path)?, b"concurrent output");
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn replacing_output_parent_during_export_refuses_publication() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    fixture.seed(Seed::open(OPEN)).await?;
    let parent = dir.path().join("output");
    fs::create_dir(&parent)?;
    let mut req = request(&dir, ExportFormat::RlvrJsonl);
    req.output_path = parent.join("export");
    let calls = AtomicUsize::new(0);
    let move_directory = |parent: &std::path::Path| -> io::Result<()> {
        fs::rename(parent, parent.with_extension("old"))?;
        fs::create_dir(parent)
    };
    let decisions = fixture_assessments(&fixture)?;
    let (exporter, _) = fixture.exporter()?;
    let exporter = exporter
        .with_filter(explicit(OPEN)?)
        .with_assessments(decisions)
        .with_repo_export_veto({
            let parent = parent.clone();
            move |_| {
                // The second call authorizes the loaded historical card, after staging begins.
                if calls.fetch_add(1, Ordering::Relaxed) == 1 {
                    let result = move_directory(&parent);
                    assert!(result.is_ok(), "{result:?}");
                }
                false
            }
        });
    assert!(matches!(
        exporter.export_report(&req).await,
        Err(ExportError::Io(_))
    ));
    assert!(!req.output_path.exists());
    assert!(!parent.with_extension("old").join("export").exists());
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn staging_replacement_is_neither_published_nor_removed() -> Result {
    fn replace_staging(parent: &std::path::Path) -> io::Result<()> {
        let entry = fs::read_dir(parent)?
            .next()
            .transpose()?
            .ok_or_else(|| io::Error::other("staged file is missing"))?;
        let path = entry.path();
        fs::rename(&path, parent.join("moved"))?;
        fs::write(&path, b"replacement")
    }

    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    fixture.seed(Seed::open(OPEN)).await?;
    let parent = dir.path().join("output");
    fs::create_dir(&parent)?;
    let mut req = request(&dir, ExportFormat::RlvrJsonl);
    req.output_path = parent.join("export");
    let decisions = fixture_assessments(&fixture)?;
    let (exporter, _) = fixture.exporter()?;
    let calls = AtomicUsize::new(0);
    let exporter = exporter
        .with_filter(explicit(OPEN)?)
        .with_assessments(decisions)
        .with_repo_export_veto({
            let parent = parent.clone();
            move |_| {
                if calls.fetch_add(1, Ordering::Relaxed) == 1 {
                    let result = replace_staging(&parent);
                    assert!(result.is_ok(), "{result:?}");
                }
                false
            }
        });
    assert!(matches!(
        exporter.export_report(&req).await,
        Err(ExportError::Io(_))
    ));
    assert!(!req.output_path.exists());
    let candidates = fs::read_dir(parent)?.collect::<std::result::Result<Vec<_>, _>>()?;
    assert_eq!(candidates.len(), 2);
    for candidate in candidates {
        if candidate.file_name() == "moved" {
            assert_eq!(fs::read(candidate.path())?, b"");
        } else {
            assert_eq!(fs::read(candidate.path())?, b"replacement");
        }
    }
    Ok(())
}

#[tokio::test]
async fn rlvr_preserves_an_existing_destination_even_with_zero_rows() -> Result {
    let dir = TempDir::new()?;
    let (exporter, _) = Fixture::empty(&dir)?.exporter()?;
    let req = request(&dir, ExportFormat::RlvrJsonl);
    fs::write(&req.output_path, b"previous")?;
    assert!(matches!(
        exporter.with_filter(enabled()).export_report(&req).await,
        Err(ExportError::Io(_))
    ));
    assert_eq!(fs::read(&req.output_path)?, b"previous");
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn staging_is_still_checked_after_the_last_publication_callback() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    fixture.seed(Seed::open(OPEN)).await?;
    let parent = dir.path().join("publication");
    fs::create_dir(&parent)?;
    let mut req = request(&dir, ExportFormat::RlvrJsonl);
    req.output_path = parent.join("export");
    let decisions = fixture_assessments(&fixture)?;
    let (exporter, _) = fixture.exporter()?;
    let outputs = parent.clone();
    let exporter = exporter
        .with_filter(explicit(OPEN)?)
        .with_assessments(decisions)
        .with_publication_guard(move || {
            let swap = || -> io::Result<()> {
                let entry = fs::read_dir(&outputs)?
                    .next()
                    .transpose()?
                    .ok_or_else(|| io::Error::other("missing staged output"))?;
                fs::rename(entry.path(), outputs.join("saved"))?;
                fs::write(entry.path(), b"keep")
            };
            let result = swap();
            assert!(result.is_ok(), "{result:?}");
            true
        });
    assert!(matches!(
        exporter.export_report(&req).await,
        Err(ExportError::Io(_))
    ));
    assert!(!req.output_path.exists());
    assert_eq!(fs::metadata(parent.join("saved"))?.len(), 0);
    assert_eq!(fs::read_dir(parent)?.count(), 2);
    Ok(())
}

#[tokio::test]
async fn explicit_unassessed_selection_is_rechecked_after_reading_the_card() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::new(&dir).await?;
    let reader = SqliteIndex::open_readonly(&dir.path().join("index.sqlite"))?;
    let keys = EscalatingKeys {
        keys: fixture.keys,
        index: fixture.index,
        id: CaseId::parse(OPEN)?,
    };
    let req = request(&dir, ExportFormat::RlvrJsonl);
    let exporter =
        VaultTrajectoryExporter::new(reader, fixture.vault, keys).with_filter(explicit(OPEN)?);
    assert!(matches!(
        exporter.export_report(&req).await,
        Err(ExportError::RightsViolation)
    ));
    assert!(!req.output_path.exists());
    Ok(())
}

#[tokio::test]
async fn revocation_inside_the_final_guard_prevents_publication() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::new(&dir).await?;
    let req = request(&dir, ExportFormat::RlvrJsonl);
    let writer = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let id = CaseId::parse(OPEN)?;
    let decisions = fixture_assessments(&fixture)?;
    let (exporter, _) = fixture.exporter()?;
    let exporter = exporter
        .with_filter(explicit(OPEN)?)
        .with_assessments(decisions)
        .with_publication_guard(move || {
            let new = docket_spec::Classification::new(
                docket_spec::DataRights::OwnOpen,
                docket_spec::Sensitivity::Secret,
            );
            let write = writer.ratchet_classification(&id, new);
            // The final guard runs inside the publication lock. An attempted revocation
            // can now be rejected itself, in which case this caller must veto publication.
            if let Err(docket_index::IndexError::Storage(message)) = &write {
                assert!(message.contains("publication"), "{message}");
            }
            write.is_ok()
        });
    assert!(matches!(
        exporter.export_report(&req).await,
        Err(ExportError::RightsViolation)
    ));
    assert!(!req.output_path.exists());
    Ok(())
}

#[tokio::test]
async fn a_changed_assessment_during_the_final_sql_recheck_prevents_publication() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::new(&dir).await?;
    let req = request(&dir, ExportFormat::RlvrJsonl);
    let decisions = fixture_assessments(&fixture)?;
    let (exporter, _) = fixture.exporter()?;
    let file = dir.path().join("assessment");
    fs::write(&file, b"original")?;
    let calls = AtomicUsize::new(0);
    let source = file.clone();
    let exporter = exporter
        .with_filter(explicit(OPEN)?)
        .with_assessments(decisions)
        .with_repo_export_veto(move |_| {
            // The first two calls cover the current summary and historical card.
            if calls.fetch_add(1, Ordering::Relaxed) == 2 {
                let change = fs::write(&source, b"changed");
                assert!(change.is_ok(), "{change:?}");
            }
            false
        })
        .with_publication_guard(move || fs::read(&file).is_ok_and(|bytes| bytes == b"original"));
    assert!(matches!(
        exporter.export_report(&req).await,
        Err(ExportError::RightsViolation)
    ));
    assert!(!req.output_path.exists());
    Ok(())
}
