use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use arrow_array::{Array, StringArray};
use docket_export::{
    AssessmentSet, ExportError, ExportFilter, ExportFormat, ExportRequest, ExportSplit,
    SplitConfig, TrainingReviewSet, VaultTrajectoryExporter, Verification,
};
use docket_index::{IndexReader, SqliteIndex};
use docket_spec::{
    CaseId, DataRights, HexDigest64, RevisionNumber, Sensitivity, TrainingEligibility,
};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use serde_json::{Value, json};
use tempfile::TempDir;

#[cfg(unix)]
use crate::request;
use crate::support::{
    EscalatingKeys, Fixture, NDA, OPEN, PRIVATE, Result, SECRET, Seed, SplitIndex, Veto,
};
use crate::{enabled, explicit};

type ParquetRow = BTreeMap<String, Option<String>>;
type ParquetSnapshot = (Vec<String>, Vec<ParquetRow>);

fn review_record(case_id: &str, revision: u32) -> Value {
    json!({
        "case_id": case_id,
        "revision": revision,
        "manifest_sha256": "a".repeat(64)
    })
}

fn bound_review(
    fixture: &Fixture,
    id: &str,
    revision: u32,
    eligibility: TrainingEligibility,
    provider: Option<&str>,
    terms_reference: Option<&str>,
) -> Result<Value> {
    let rev = fixture
        .index
        .get_revision(&CaseId::parse(id)?, Some(RevisionNumber::new(revision)?))?
        .ok_or("missing test revision")?;
    let mut value = json!({
        "case_id": id,
        "revision": revision,
        "manifest_sha256": rev.manifest_sha256,
        "training_eligibility": eligibility,
    });
    if let Some(p) = provider {
        value["provider"] = json!(p);
    }
    if let Some(t) = terms_reference {
        value["terms_reference"] = json!(t);
    }
    Ok(value)
}

fn parse_reviews(records: &[Value]) -> Result<TrainingReviewSet> {
    let lines: Vec<_> = records.iter().map(Value::to_string).collect();
    Ok(TrainingReviewSet::parse_jsonl(&lines.join("\n"))?)
}

fn bound_assessment(fixture: &Fixture, id: &str, verification: Verification) -> Result<Value> {
    let rev = fixture
        .index
        .get_revision(&CaseId::parse(id)?, Some(RevisionNumber::new(1)?))?
        .ok_or("missing test revision")?;
    Ok(json!({
        "case_id": id,
        "revision": 1,
        "manifest_sha256": rev.manifest_sha256,
        "verification": verification,
    }))
}

fn event_line(case_id: &str, seq: u64, source: &str, actor: &str, kind: &str) -> String {
    json!({
        "case_id": case_id,
        "seq": seq,
        "span_id": format!("s{seq}"),
        "parent_span_id": null,
        "ts": "2026-12-30T10:00:00Z",
        "source": source,
        "actor": actor,
        "type": kind,
        "tool_name": null,
        "exit_code": null,
        "tokens": null,
        "duration_ms": null,
        "content": format!("msg-{seq}"),
        "blob_ref": null
    })
    .to_string()
}

fn provenance_request(dir: &TempDir, name: &str, format: ExportFormat) -> ExportRequest {
    ExportRequest {
        format,
        output_path: dir.path().join(name),
        allowed_rights: vec![DataRights::OwnOpen, DataRights::OwnPrivate],
        with_provenance: true,
    }
}

fn read_parquet_schema_and_strings(path: &std::path::Path) -> Result<ParquetSnapshot> {
    let file = fs::File::open(path)?;
    let builder = ParquetRecordBatchReaderBuilder::try_new(file)?;
    let field_names: Vec<String> = builder
        .schema()
        .fields()
        .iter()
        .map(|f| f.name().clone())
        .collect();
    let reader = builder.build()?;
    let mut rows = Vec::new();
    for batch in reader {
        let batch = batch?;
        for row_idx in 0..batch.num_rows() {
            let mut row = BTreeMap::new();
            for (col_idx, name) in field_names.iter().enumerate() {
                if let Some(arr) = batch.column(col_idx).as_any().downcast_ref::<StringArray>() {
                    let val = if arr.is_null(row_idx) {
                        None
                    } else {
                        Some(arr.value(row_idx).to_owned())
                    };
                    row.insert(name.clone(), val);
                }
            }
            rows.push(row);
        }
    }
    Ok((field_names, rows))
}

fn fixture_cases_sorted(dir: &TempDir) -> Result<Vec<docket_index::IndexedCaseSummary>> {
    let index = SqliteIndex::open_readonly(&dir.path().join("index.sqlite"))?;
    let mut cases = index.list_cases(100)?;
    cases.sort_by(|a, b| a.case_id.cmp(&b.case_id));
    Ok(cases)
}

async fn seed_provenance_cases(fixture: &Fixture) -> Result {
    fixture
        .seed(Seed {
            events: String::new(),
            models: vec!["gpt-5".into(), "claude-sonnet-4".into(), "gpt-5".into()],
            ..Seed::open("case-empty")
        })
        .await?;
    fixture
        .seed(Seed {
            events: format!(
                "{}\n{}\n",
                event_line("case-user", 1, "zed", "user", "message"),
                event_line("case-user", 2, "codex", "user", "message"),
            ),
            models: vec!["claude-sonnet-4".into()],
            ..Seed::open("case-user")
        })
        .await?;
    let mixed_events = [
        json!({
            "case_id": "case-mixed", "seq": 1, "span_id": "u1", "parent_span_id": null,
            "ts": "2026-12-30T10:00:00Z", "source": "zed", "actor": "user",
            "type": "message", "tool_name": null, "exit_code": null, "tokens": null,
            "duration_ms": null, "content": "run tests", "blob_ref": null
        }),
        json!({
            "case_id": "case-mixed", "seq": 2, "span_id": "c1", "parent_span_id": null,
            "ts": "2026-12-30T10:00:01Z", "source": "codex", "actor": "assistant",
            "type": "tool_call", "tool_name": "shell", "exit_code": null, "tokens": null,
            "duration_ms": null, "content": "{}", "blob_ref": null
        }),
        json!({
            "case_id": "case-mixed", "seq": 3, "span_id": "r1", "parent_span_id": "c1",
            "ts": "2026-12-30T10:00:02Z", "source": "claude", "actor": "tool",
            "type": "tool_result", "tool_name": "shell", "exit_code": 0, "tokens": null,
            "duration_ms": 10, "content": "ok", "blob_ref": null
        }),
        json!({
            "case_id": "case-mixed", "seq": 4, "span_id": "s4", "parent_span_id": null,
            "ts": "2026-12-30T10:00:03Z", "source": "codex", "actor": "system",
            "type": "message", "tool_name": null, "exit_code": null, "tokens": null,
            "duration_ms": null, "content": "note", "blob_ref": null
        }),
    ]
    .iter()
    .map(Value::to_string)
    .collect::<Vec<_>>()
    .join("\n")
        + "\n";
    fixture
        .seed(Seed {
            events: mixed_events,
            models: vec![
                "gpt-5".into(),
                "claude-sonnet-4".into(),
                "gpt-5".into(),
                String::new(),
            ],
            ..Seed::open("case-mixed")
        })
        .await?;
    Ok(())
}

#[tokio::test]
async fn unsupported_formats_reject_provenance_and_training_reviews() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    fixture.seed(Seed::open(OPEN)).await?;
    let reviews = parse_reviews(&[bound_review(
        &fixture,
        OPEN,
        1,
        TrainingEligibility::Approved,
        None,
        None,
    )?])?;
    let (exporter, cases) = fixture.exporter()?;
    let exporter_with_reviews = exporter
        .with_filter(enabled())
        .with_training_reviews(reviews);

    for format in [ExportFormat::AtifJson, ExportFormat::SweBench] {
        let req = provenance_request(&dir, "rejected-prov", format);
        assert!(matches!(
            req.validate(),
            Err(ExportError::UnsupportedProvenanceFormat(f)) if f == format
        ));
        assert!(matches!(
            exporter_with_reviews.export_report(&req).await,
            Err(ExportError::UnsupportedProvenanceFormat(f)) if f == format
        ));
        assert!(!req.output_path.exists());

        // Even when request.with_provenance is false, attaching training_reviews must reject.
        let implicit_req = ExportRequest {
            format,
            output_path: dir.path().join("rejected-reviews"),
            allowed_rights: vec![DataRights::OwnOpen],
            with_provenance: false,
        };
        assert!(matches!(
            exporter_with_reviews
                .export_filtered(&implicit_req, &cases, &enabled())
                .await,
            Err(ExportError::UnsupportedProvenanceFormat(f)) if f == format
        ));
        assert!(!implicit_req.output_path.exists());
    }
    Ok(())
}

#[test]
fn training_review_parser_binds_records_and_rejects_malformed_input_without_echo() -> Result {
    let id = CaseId::parse(OPEN)?;
    let rev1 = RevisionNumber::new(1)?;
    let rev2 = rev1.next()?;
    let sha = HexDigest64::parse("sha256", "a".repeat(64))?;

    let mut second = review_record(OPEN, 2);
    second["training_eligibility"] = json!("approved");
    second["provider"] = json!("openai");
    second["terms_reference"] = json!("tos/enterprise-2026:v1");

    let set = TrainingReviewSet::parse_jsonl(&format!("{}\r\n{second}\n", review_record(OPEN, 1)))?;
    assert!(!format!("{set:?}").contains(OPEN));
    assert!(!format!("{set:?}").contains("openai"));

    let first = set.get(&id, rev1, &sha).ok_or("missing first review")?;
    assert_eq!(first.training_eligibility, TrainingEligibility::Unknown);
    assert_eq!(first.provider, None);
    assert_eq!(first.terms_reference, None);

    let second = set.get(&id, rev2, &sha).ok_or("missing second review")?;
    assert_eq!(second.training_eligibility, TrainingEligibility::Approved);
    assert_eq!(second.provider.as_deref(), Some("openai"));
    assert_eq!(
        second.terms_reference.as_deref(),
        Some("tos/enterprise-2026:v1")
    );

    let other_sha = HexDigest64::parse("sha256", "b".repeat(64))?;
    assert!(set.get(&id, rev1, &other_sha).is_none());
    assert!(
        TrainingReviewSet::parse_jsonl("")?
            .get(&id, rev1, &sha)
            .is_none()
    );

    let mut base = review_record(OPEN, 1).to_string();
    assert_eq!(base.pop(), Some('}'));
    let canary = "training-review-secret-canary";
    let mut malformed = vec![
        format!(r#"["{canary}",1,"{}"]"#, "a".repeat(64)),
        format!(r#"{{"case_id":"{canary}"}}"#),
        format!(r#""{canary}""#),
        format!(r#"{base},"training_eligibility":"{canary}"}}"#),
        format!(r#"{base},"training_eligibility":null}}"#),
        format!(r#"{base},"training_eligibility":{{"approved":null}}}}"#),
        format!(r#"{base},"training_eligibility":"denied","training_eligibility":"approved"}}"#),
        format!(r#"{base},"unexpected":"{canary}"}}"#),
        format!(r#"{base},"provider":"UPPER-{canary}"}}"#),
        format!(r#"{base},"provider":""}}"#),
        format!(r#"{base},"provider":"bad?{canary}"}}"#),
        format!(r#"{base},"terms_reference":""}}"#),
        format!(r#"{base},"terms_reference":"tos/../{canary}"}}"#),
        format!(r#"{base},"terms_reference":"tos/{canary}?q=1"}}"#),
        format!(r#"{base},"terms_reference":"tos/{canary}#frag"}}"#),
        format!(r#"{base},"terms_reference":"{canary}@host"}}"#),
        format!(r#"{base},"terms_reference":"tos {canary}"}}"#),
        format!(r#"{base},"terms_reference":"tos\u0000{canary}"}}"#),
        format!(r#"{base},"terms_reference":"tos\u001f{canary}"}}"#),
        format!("{base}}} {{}}"),
        format!("{base}}}\n\n"),
        review_record(OPEN, 0).to_string(),
        review_record(OPEN, 1)
            .to_string()
            .replace(&"a".repeat(64), "bad"),
        "\n".into(),
    ];
    let rec = review_record(OPEN, 1).to_string();
    malformed.push(format!("{rec}\n{rec}"));
    malformed.push(format!(
        "{rec}\n{}",
        rec.replace(&"a".repeat(64), &"b".repeat(64))
    ));
    for input in malformed {
        let err = TrainingReviewSet::parse_jsonl(&input)
            .err()
            .ok_or_else(|| format!("malformed review accepted: {input}"))?;
        assert!(matches!(err, ExportError::InvalidTrainingReviews(_)));
        assert!(!err.to_string().contains(canary));
    }
    Ok(())
}

#[test]
fn training_review_parser_enforces_byte_line_and_record_caps() -> Result {
    let rec = review_record(OPEN, 1).to_string();
    let max_line = format!("{rec:1024}");
    TrainingReviewSet::parse_jsonl(&max_line)?;
    assert!(matches!(
        TrainingReviewSet::parse_jsonl(&format!("{max_line} ")),
        Err(ExportError::InvalidTrainingReviews(
            "record exceeds 1024 bytes"
        ))
    ));

    let mut large_file = String::new();
    for index in 0..4_500 {
        use std::fmt::Write as _;
        let line = rec.replace(OPEN, &format!("case-{index}"));
        writeln!(large_file, "{line:1023}")?;
    }
    assert!(large_file.len() > 4 * 1024 * 1024);
    TrainingReviewSet::parse_jsonl(&large_file)?;
    TrainingReviewSet::parse_reader(std::io::Cursor::new(large_file.as_bytes()))?;

    let many_records = (1..=20_005_u32)
        .map(|revision| rec.replace("\"revision\":1", &format!("\"revision\":{revision}")))
        .collect::<Vec<_>>()
        .join("\n");
    let parsed = TrainingReviewSet::parse_jsonl(&many_records)?;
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
        TrainingReviewSet::parse_jsonl(&format!("{many_records}\n{rec}")),
        Err(ExportError::InvalidTrainingReviews(
            "duplicate case and revision"
        ))
    ));
    Ok(())
}

#[tokio::test]
async fn jsonl_formats_attach_deduped_provenance_without_inferring_provider() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    seed_provenance_cases(&fixture).await?;
    let assessments = AssessmentSet::parse_jsonl(
        &[
            bound_assessment(&fixture, "case-empty", Verification::Passed)?,
            bound_assessment(&fixture, "case-user", Verification::Passed)?,
            bound_assessment(&fixture, "case-mixed", Verification::Passed)?,
        ]
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n"),
    )?;
    let (exporter, _) = fixture.exporter()?;
    let exporter = exporter
        .with_filter(enabled())
        .with_assessments(assessments);

    for (name, format) in [
        ("sft.jsonl", ExportFormat::SftJsonl),
        ("dpo.jsonl", ExportFormat::DpoJsonl),
        ("rlvr.jsonl", ExportFormat::RlvrJsonl),
    ] {
        let req = provenance_request(&dir, name, format);
        let report = exporter.export_report(&req).await?;
        assert_eq!(report.exported_cases, 3);
        assert_eq!(report.skipped_unapproved, None);
        let rows: Vec<Value> = fs::read_to_string(&req.output_path)?
            .lines()
            .map(serde_json::from_str)
            .collect::<std::result::Result<_, _>>()?;
        assert_eq!(rows.len(), 3);
        let by_id: BTreeMap<_, _> = rows
            .iter()
            .map(|r| (r["case_id"].as_str().unwrap_or_default(), r))
            .collect();

        assert_eq!(
            by_id["case-empty"]["provenance"],
            json!({
                "content_origin": "unknown",
                "sources": [],
                "models": ["claude-sonnet-4", "gpt-5"],
                "sensitivity": "normal",
                "training_eligibility": "unknown"
            })
        );
        assert_eq!(
            by_id["case-user"]["provenance"],
            json!({
                "content_origin": "user",
                "sources": ["codex", "zed"],
                "models": ["claude-sonnet-4"],
                "sensitivity": "normal",
                "training_eligibility": "unknown"
            })
        );
        assert_eq!(
            by_id["case-mixed"]["provenance"],
            json!({
                "content_origin": "mixed",
                "sources": ["claude", "codex", "zed"],
                "models": ["claude-sonnet-4", "gpt-5"],
                "sensitivity": "normal",
                "training_eligibility": "unknown"
            })
        );
        for row in &rows {
            assert!(row["provenance"].get("provider").is_none());
            assert!(row["provenance"].get("terms_reference").is_none());
        }
    }
    Ok(())
}

#[tokio::test]
async fn atif_v2_and_baseline_parquet_provenance_shapes_match_spec() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    seed_provenance_cases(&fixture).await?;
    let (exporter, _) = fixture.exporter()?;
    let exporter = exporter.with_filter(enabled());

    let atif_req = provenance_request(&dir, "prov.atif.jsonl", ExportFormat::AtifV2Jsonl);
    exporter.export_report(&atif_req).await?;
    let atif_lines: Vec<Value> = fs::read_to_string(&atif_req.output_path)?
        .lines()
        .map(serde_json::from_str)
        .collect::<std::result::Result<_, _>>()?;
    let mixed_traj = atif_lines[1..]
        .iter()
        .find(|line| line["trajectory"]["session_id"] == "case-mixed")
        .ok_or("missing case-mixed trajectory")?;
    assert_eq!(
        mixed_traj["trajectory"]["extensions"]["dev.docket"]["provenance"],
        json!({
            "content_origin": "mixed",
            "sources": ["claude", "codex", "zed"],
            "models": ["claude-sonnet-4", "gpt-5"],
            "sensitivity": "normal",
            "training_eligibility": "unknown"
        })
    );
    let steps = mixed_traj["trajectory"]["steps"]
        .as_array()
        .ok_or("steps array")?;
    assert_eq!(steps.len(), 3);
    assert_eq!(
        steps[0]["extensions"]["dev.docket"]["content_origin"],
        "user"
    );
    assert_eq!(
        steps[1]["extensions"]["dev.docket"]["content_origin"],
        "mixed"
    );
    assert_eq!(
        steps[2]["extensions"]["dev.docket"]["content_origin"],
        "system"
    );

    let tar_req = provenance_request(&dir, "prov.atif.tar.zst", ExportFormat::AtifV2TarZst);
    exporter.export_report(&tar_req).await?;
    let tar_bytes = zstd::stream::decode_all(fs::read(&tar_req.output_path)?.as_slice())?;
    let tar_text = String::from_utf8_lossy(&tar_bytes);
    assert!(tar_text.contains(r#""training_eligibility":"unknown""#));
    assert!(tar_text.contains(r#""content_origin":"mixed""#));
    assert!(!tar_text.contains(r#""provider":"#));

    // Baseline Parquet stays at exact 20 columns when provenance is off.
    let base_pq = ExportRequest {
        format: ExportFormat::Parquet,
        output_path: dir.path().join("base.parquet"),
        allowed_rights: vec![DataRights::OwnOpen],
        with_provenance: false,
    };
    exporter.export_report(&base_pq).await?;
    let (base_cols, _) = read_parquet_schema_and_strings(&base_pq.output_path)?;
    assert_eq!(base_cols.len(), 20);
    assert!(!base_cols.contains(&"content_origin".to_owned()));
    Ok(())
}

#[tokio::test]
async fn multi_batch_parquet_keeps_consistent_case_content_origin_across_row_groups() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    let mut events = String::new();
    // 4,100 rows (> 4,096 MAX_ROWS): first 4,099 are user, last row is assistant.
    for seq in 1..=4_099u64 {
        events.push_str(&event_line("case-big", seq, "t3", "user", "message"));
        events.push('\n');
    }
    events.push_str(&event_line("case-big", 4_100, "t3", "assistant", "message"));
    events.push('\n');

    fixture
        .seed(Seed {
            events,
            models: vec!["gpt-5".into(), "claude-sonnet-4".into(), "gpt-5".into()],
            ..Seed::open("case-big")
        })
        .await?;
    let reviews = parse_reviews(&[bound_review(
        &fixture,
        "case-big",
        1,
        TrainingEligibility::Approved,
        Some("openai"),
        Some("tos/enterprise-2026:v1"),
    )?])?;
    let (exporter, _) = fixture.exporter()?;
    let req = provenance_request(&dir, "big.parquet", ExportFormat::Parquet);
    let report = exporter
        .with_filter(enabled())
        .with_training_reviews(reviews)
        .export_report(&req)
        .await?;
    assert_eq!(report.exported_cases, 1);
    assert_eq!(report.exported_events, 4_100);
    assert_eq!(report.skipped_unapproved, Some(0));

    let file = fs::File::open(&req.output_path)?;
    let builder = ParquetRecordBatchReaderBuilder::try_new(file)?;
    assert!(
        builder.metadata().num_row_groups() >= 2,
        "expected multi-batch parquet"
    );
    drop(builder);

    let (cols, rows) = read_parquet_schema_and_strings(&req.output_path)?;
    assert_eq!(cols.len(), 26);
    assert_eq!(
        &cols[20..],
        &[
            "content_origin",
            "case_content_origin",
            "training_eligibility",
            "provider",
            "terms_reference",
            "models_json",
        ]
    );
    assert_eq!(rows.len(), 4_100);
    for (idx, row) in rows.iter().enumerate() {
        let expected_event_origin = if idx == 4_099 { "assistant" } else { "user" };
        assert_eq!(
            row["content_origin"].as_deref(),
            Some(expected_event_origin)
        );
        // Batch 1 (rows 0..4096) MUST already have case_content_origin == "mixed".
        assert_eq!(row["case_content_origin"].as_deref(), Some("mixed"));
        assert_eq!(row["training_eligibility"].as_deref(), Some("approved"));
        assert_eq!(row["provider"].as_deref(), Some("openai"));
        assert_eq!(
            row["terms_reference"].as_deref(),
            Some("tos/enterprise-2026:v1")
        );
        assert_eq!(
            row["models_json"].as_deref(),
            Some(r#"["claude-sonnet-4","gpt-5"]"#)
        );
    }
    Ok(())
}

async fn seed_filtering_fixture(dir: &TempDir) -> Result<(Fixture, TrainingReviewSet)> {
    let fixture = Fixture::empty(dir)?;
    for seed in [
        Seed::open("case-a-missing"),
        Seed::open("case-b-stale-manifest"),
        Seed::open("case-c-old-rev"),
        Seed {
            revision: 2,
            ..Seed::open("case-c-old-rev")
        },
        Seed::open("case-d-unknown"),
        Seed::open("case-e-denied"),
        Seed {
            rights: DataRights::ClientNda,
            sensitivity: Sensitivity::Secret,
            ..Seed::open(NDA)
        },
        Seed {
            sensitivity: Sensitivity::Secret,
            ..Seed::open(SECRET)
        },
        Seed {
            allow_export: false,
            ..Seed::open("case-f-no-export")
        },
        Seed {
            repo: Some("vetoed-repo"),
            ..Seed::open("case-g-vetoed-repo")
        },
        Seed {
            rights: DataRights::OwnPrivate,
            ..Seed::open(PRIVATE)
        },
        Seed::open("case-h-approved-1"),
        Seed::open("case-i-approved-2"),
    ] {
        fixture.seed(seed).await?;
    }

    let mut stale_manifest = review_record("case-b-stale-manifest", 1);
    stale_manifest["training_eligibility"] = json!("approved");
    stale_manifest["manifest_sha256"] = json!("f".repeat(64));

    let mut records = vec![stale_manifest];
    for (id, eligibility, provider, terms) in [
        ("case-c-old-rev", TrainingEligibility::Approved, None, None),
        ("case-d-unknown", TrainingEligibility::Unknown, None, None),
        ("case-e-denied", TrainingEligibility::Denied, None, None),
        (
            "case-h-approved-1",
            TrainingEligibility::Approved,
            Some("anthropic"),
            Some("tos/v2"),
        ),
        (
            "case-i-approved-2",
            TrainingEligibility::Approved,
            None,
            None,
        ),
        (NDA, TrainingEligibility::Approved, None, None),
        (SECRET, TrainingEligibility::Approved, None, None),
        (
            "case-f-no-export",
            TrainingEligibility::Approved,
            None,
            None,
        ),
        (
            "case-g-vetoed-repo",
            TrainingEligibility::Approved,
            None,
            None,
        ),
        (PRIVATE, TrainingEligibility::Approved, None, None),
    ] {
        records.push(bound_review(&fixture, id, 1, eligibility, provider, terms)?);
    }
    Ok((fixture, parse_reviews(&records)?))
}

#[tokio::test]
async fn training_reviews_filter_without_consuming_limit_and_never_override_vetoes() -> Result {
    let dir = TempDir::new()?;
    let (fixture, reviews) = seed_filtering_fixture(&dir).await?;
    let (exporter, _) = fixture.exporter()?;
    let exporter = exporter
        .with_training_reviews(reviews)
        .with_repo_export_veto(|repo| repo == Some("vetoed-repo"));

    let filter = ExportFilter {
        limit: Some(1),
        ..enabled()
    };
    let req = ExportRequest {
        format: ExportFormat::SftJsonl,
        output_path: dir.path().join("bulk-sft.jsonl"),
        allowed_rights: vec![DataRights::OwnOpen],
        with_provenance: false,
    };
    let report = exporter
        .export_filtered(&req, &fixture_cases_sorted(&dir)?, &filter)
        .await?;
    assert_eq!(report.exported_cases, 1);
    assert_eq!(report.skipped_unapproved, Some(5));
    assert_eq!(report.skipped_cases, 10);
    let row: Value = serde_json::from_slice(&fs::read(&req.output_path)?)?;
    assert_eq!(row["case_id"], "case-h-approved-1");
    assert_eq!(row["provenance"]["training_eligibility"], "approved");
    assert_eq!(row["provenance"]["provider"], "anthropic");
    assert_eq!(row["provenance"]["terms_reference"], "tos/v2");

    for blocked in [
        NDA,
        SECRET,
        "case-f-no-export",
        "case-g-vetoed-repo",
        PRIVATE,
    ] {
        let denied_req = ExportRequest {
            format: ExportFormat::SftJsonl,
            output_path: dir.path().join(format!("explicit-{blocked}.jsonl")),
            allowed_rights: vec![DataRights::OwnOpen],
            with_provenance: true,
        };
        let err = exporter
            .export_filtered(
                &denied_req,
                &fixture_cases_sorted(&dir)?,
                &explicit(blocked)?,
            )
            .await;
        assert!(
            matches!(err, Err(ExportError::RightsViolation)),
            "expected RightsViolation for {blocked}, got {err:?}"
        );
        assert!(!denied_req.output_path.exists());
    }
    Ok(())
}

#[tokio::test]
async fn rlvr_with_training_reviews_enforces_both_gates_and_counts_skips_once() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    for id in [
        "case-a-neither",
        "case-b-approved-only",
        "case-c-assessed-only",
        "case-d-both",
    ] {
        fixture.seed(Seed::open(id)).await?;
    }
    let assessments = AssessmentSet::parse_jsonl(
        &[
            bound_assessment(&fixture, "case-c-assessed-only", Verification::Passed)?,
            bound_assessment(&fixture, "case-d-both", Verification::Failed)?,
        ]
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n"),
    )?;
    let reviews = parse_reviews(&[
        bound_review(
            &fixture,
            "case-b-approved-only",
            1,
            TrainingEligibility::Approved,
            None,
            None,
        )?,
        bound_review(
            &fixture,
            "case-c-assessed-only",
            1,
            TrainingEligibility::Denied,
            None,
            None,
        )?,
        bound_review(
            &fixture,
            "case-d-both",
            1,
            TrainingEligibility::Approved,
            Some("openai"),
            None,
        )?,
    ])?;
    let (exporter, _) = fixture.exporter()?;
    let req = provenance_request(&dir, "rlvr-both.jsonl", ExportFormat::RlvrJsonl);
    let report = exporter
        .with_filter(enabled())
        .with_assessments(assessments)
        .with_training_reviews(reviews)
        .export_report(&req)
        .await?;
    assert_eq!(report.exported_cases, 1);
    assert_eq!(report.skipped_cases, 3);
    assert_eq!(report.skipped_unassessed, Some(2));
    assert_eq!(report.skipped_unapproved, Some(2));

    let row: Value = serde_json::from_slice(&fs::read(&req.output_path)?)?;
    assert_eq!(row["case_id"], "case-d-both");
    assert_eq!(row["reward"], 0.0);
    assert_eq!(row["provenance"]["training_eligibility"], "approved");
    assert_eq!(row["provenance"]["provider"], "openai");
    Ok(())
}

#[tokio::test]
async fn non_rlvr_training_reviews_enforce_manifest_binding_and_noclobber() -> Result {
    let non_rlvr_formats = [
        ExportFormat::SftJsonl,
        ExportFormat::DpoJsonl,
        ExportFormat::AtifV2Jsonl,
        ExportFormat::AtifV2TarZst,
        ExportFormat::Parquet,
    ];

    for (idx, format) in non_rlvr_formats.into_iter().enumerate() {
        let dir = TempDir::new()?;
        let fixture = Fixture::empty(&dir)?;
        fixture.seed(Seed::open(OPEN)).await?;
        let reviews = parse_reviews(&[bound_review(
            &fixture,
            OPEN,
            1,
            TrainingEligibility::Approved,
            None,
            None,
        )?])?;
        let cases = fixture.index.list_cases(10)?;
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
        .with_training_reviews(reviews);
        let req = provenance_request(&dir, &format!("tampered-{idx}"), format);
        assert!(matches!(
            exporter
                .export_filtered(&req, &cases, &explicit(OPEN)?)
                .await,
            Err(ExportError::RightsViolation)
        ));
        assert!(!req.output_path.exists());

        // Output collision (persist_noclobber) preserves existing destination.
        let empty_dir = TempDir::new()?;
        let (empty_exporter, _) = Fixture::empty(&empty_dir)?.exporter()?;
        let collide = provenance_request(&empty_dir, &format!("existing-{idx}"), format);
        fs::write(&collide.output_path, b"do-not-clobber")?;
        let err = empty_exporter
            .with_filter(enabled())
            .with_training_reviews(TrainingReviewSet::default())
            .export_report(&collide)
            .await;
        assert!(matches!(err, Err(ExportError::Io(_))));
        assert_eq!(fs::read(&collide.output_path)?, b"do-not-clobber");
    }
    Ok(())
}

#[tokio::test]
async fn non_rlvr_training_reviews_detect_mid_export_file_and_policy_tamper() -> Result {
    for target_name in ["reviews.jsonl", "policy.toml"] {
        let dir = TempDir::new()?;
        let fixture = Fixture::empty(&dir)?;
        fixture.seed(Seed::open(OPEN)).await?;
        let reviews = parse_reviews(&[bound_review(
            &fixture,
            OPEN,
            1,
            TrainingEligibility::Approved,
            None,
            None,
        )?])?;
        let (exporter, _) = fixture.exporter()?;
        let watched = dir.path().join(target_name);
        fs::write(&watched, b"original")?;
        let calls = AtomicUsize::new(0);
        let tampered = watched.clone();
        let req = provenance_request(&dir, "toctou-sft.jsonl", ExportFormat::SftJsonl);
        let err = exporter
            .with_filter(explicit(OPEN)?)
            .with_training_reviews(reviews)
            .with_repo_export_veto(move |_| {
                if calls.fetch_add(1, Ordering::Relaxed) == 1 {
                    let write = fs::write(&tampered, b"tampered");
                    assert!(write.is_ok(), "{write:?}");
                }
                false
            })
            .with_publication_guard(move || {
                fs::read(&watched).is_ok_and(|bytes| bytes == b"original")
            })
            .export_report(&req)
            .await;
        assert!(matches!(err, Err(ExportError::RightsViolation)));
        assert!(!req.output_path.exists());
    }
    Ok(())
}

#[tokio::test]
async fn non_rlvr_training_reviews_recheck_skipped_explicit_and_historical_repos() -> Result {
    // Explicit-ID skipped unapproved case is still rechecked after reading the card.
    {
        let dir = TempDir::new()?;
        let fixture = Fixture::new(&dir).await?;
        let reader = SqliteIndex::open_readonly(&dir.path().join("index.sqlite"))?;
        let keys = EscalatingKeys {
            keys: fixture.keys,
            index: fixture.index,
            id: CaseId::parse(OPEN)?,
        };
        let req = provenance_request(&dir, "escalated.jsonl", ExportFormat::SftJsonl);
        let exporter = VaultTrajectoryExporter::new(reader, fixture.vault, keys)
            .with_filter(explicit(OPEN)?)
            .with_training_reviews(TrainingReviewSet::default());
        assert!(matches!(
            exporter.export_report(&req).await,
            Err(ExportError::RightsViolation)
        ));
        assert!(!req.output_path.exists());
    }

    // Historical repo policy rechecked after writing on non-RLVR with training reviews.
    {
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
        let reviews = parse_reviews(&[bound_review(
            &fixture,
            OPEN,
            1,
            TrainingEligibility::Approved,
            None,
            None,
        )?])?;
        let (exporter, _) = fixture.exporter()?;
        let checks = Arc::new(AtomicUsize::new(0));
        let req = provenance_request(&dir, "hist-sft.jsonl", ExportFormat::SftJsonl);
        let err = exporter
            .with_filter(explicit(OPEN)?)
            .with_training_reviews(reviews)
            .with_repo_export_veto({
                let checks = Arc::clone(&checks);
                move |repo| {
                    repo == Some("historical") && checks.fetch_add(1, Ordering::Relaxed) != 0
                }
            })
            .export_report(&req)
            .await;
        assert!(matches!(err, Err(ExportError::RightsViolation)));
        assert!(!req.output_path.exists());
        assert_eq!(checks.load(Ordering::Relaxed), 2);
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn non_rlvr_training_reviews_enforces_staging_identity_checks() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    fixture.seed(Seed::open(OPEN)).await?;
    let parent = dir.path().join("output");
    fs::create_dir(&parent)?;
    let mut req = request(&dir, ExportFormat::SftJsonl);
    req.output_path = parent.join("export.jsonl");
    let reviews = parse_reviews(&[bound_review(
        &fixture,
        OPEN,
        1,
        TrainingEligibility::Approved,
        None,
        None,
    )?])?;
    let (exporter, _) = fixture.exporter()?;
    let calls = AtomicUsize::new(0);
    let err = exporter
        .with_filter(explicit(OPEN)?)
        .with_training_reviews(reviews)
        .with_repo_export_veto({
            let parent = parent.clone();
            move |_| {
                if calls.fetch_add(1, Ordering::Relaxed) == 1 {
                    let result = (|| -> io::Result<()> {
                        fs::rename(&parent, parent.with_extension("old"))?;
                        fs::create_dir(&parent)
                    })();
                    assert!(result.is_ok(), "{result:?}");
                }
                false
            }
        })
        .export_report(&req)
        .await;
    assert!(matches!(err, Err(ExportError::Io(_))));
    assert!(!req.output_path.exists());
    assert!(!parent.with_extension("old").join("export.jsonl").exists());
    Ok(())
}

struct DowngradedRightsIndex {
    index: SqliteIndex,
}

impl IndexReader for DowngradedRightsIndex {
    fn search_fts(
        &self,
        query: &docket_index::SearchQuery,
    ) -> std::result::Result<Vec<docket_index::SearchHit>, docket_index::IndexError> {
        self.index.search_fts(query)
    }

    fn search_events(
        &self,
        query: &docket_index::EventSearchQuery,
    ) -> std::result::Result<Vec<docket_index::EventSearchHit>, docket_index::IndexError> {
        self.index.search_events(query)
    }

    fn get_case(
        &self,
        id: &CaseId,
    ) -> std::result::Result<Option<docket_index::IndexedCaseSummary>, docket_index::IndexError>
    {
        let mut case = self.index.get_case(id)?;
        if let Some(record) = &mut case {
            record.classification =
                docket_spec::Classification::new(DataRights::OwnOpen, Sensitivity::Normal);
        }
        Ok(case)
    }

    fn get_revision(
        &self,
        id: &CaseId,
        revision: Option<RevisionNumber>,
    ) -> std::result::Result<Option<docket_index::IndexedRevisionRecord>, docket_index::IndexError>
    {
        let mut rev = self.index.get_revision(id, revision)?;
        if let Some(record) = &mut rev {
            let downgraded =
                docket_spec::Classification::new(DataRights::OwnOpen, Sensitivity::Normal);
            record.classification = downgraded;
            record.original_classification = downgraded;
        }
        Ok(rev)
    }
}

#[tokio::test]
async fn ratcheted_manifest_rights_override_downgraded_index_across_formats() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    fixture
        .seed(Seed {
            rights: DataRights::OwnPrivate,
            ..Seed::open(PRIVATE)
        })
        .await?;
    let reviews = parse_reviews(&[bound_review(
        &fixture,
        PRIVATE,
        1,
        TrainingEligibility::Approved,
        None,
        None,
    )?])?;
    let cases = fixture.index.list_cases(10)?;
    let exporter = VaultTrajectoryExporter::new(
        DowngradedRightsIndex {
            index: fixture.index,
        },
        fixture.vault,
        fixture.keys,
    )
    .with_training_reviews(reviews);

    // SFT must emit own_private from the verified manifest, not downgraded own_open.
    let sft_req = provenance_request(&dir, "ratcheted.sft.jsonl", ExportFormat::SftJsonl);
    exporter
        .export_filtered(&sft_req, &cases, &explicit(PRIVATE)?)
        .await?;
    let sft_row: Value = serde_json::from_slice(&fs::read(&sft_req.output_path)?)?;
    assert_eq!(sft_row["data_rights"], "own_private");

    // Parquet must emit own_private on every row.
    let pq_req = provenance_request(&dir, "ratcheted.parquet", ExportFormat::Parquet);
    exporter
        .export_filtered(&pq_req, &cases, &explicit(PRIVATE)?)
        .await?;
    let (_, pq_rows) = read_parquet_schema_and_strings(&pq_req.output_path)?;
    assert_eq!(pq_rows.len(), 2);
    assert!(
        pq_rows
            .iter()
            .all(|row| row["data_rights"].as_deref() == Some("own_private"))
    );

    // ATIF v2 JSONL must emit own_private inside dev.docket metadata.
    let atif_req = provenance_request(&dir, "ratcheted.atif.jsonl", ExportFormat::AtifV2Jsonl);
    exporter
        .export_filtered(&atif_req, &cases, &explicit(PRIVATE)?)
        .await?;
    let atif_lines: Vec<Value> = fs::read_to_string(&atif_req.output_path)?
        .lines()
        .map(serde_json::from_str)
        .collect::<std::result::Result<_, _>>()?;
    assert_eq!(
        atif_lines[1]["trajectory"]["extensions"]["dev.docket"]["data_rights"],
        "own_private"
    );

    // ATIF v2 tar.zst must also emit own_private.
    let tar_req = provenance_request(&dir, "ratcheted.atif.tar.zst", ExportFormat::AtifV2TarZst);
    exporter
        .export_filtered(&tar_req, &cases, &explicit(PRIVATE)?)
        .await?;
    let tar_bytes = zstd::stream::decode_all(fs::read(&tar_req.output_path)?.as_slice())?;
    let tar_text = String::from_utf8_lossy(&tar_bytes);
    assert!(tar_text.contains(r#""data_rights":"own_private""#));
    assert!(!tar_text.contains(r#""data_rights":"own_open""#));

    // Only own_open allowed must reject the own_private manifest even with downgraded index.
    let open_only = ExportRequest {
        format: ExportFormat::SftJsonl,
        output_path: dir.path().join("open-only.jsonl"),
        allowed_rights: vec![DataRights::OwnOpen],
        with_provenance: true,
    };
    assert!(matches!(
        exporter
            .export_filtered(&open_only, &cases, &explicit(PRIVATE)?)
            .await,
        Err(ExportError::RightsViolation)
    ));
    assert!(!open_only.output_path.exists());
    Ok(())
}

async fn seed_split_reviews_fixture(dir: &TempDir) -> Result<(Fixture, TrainingReviewSet)> {
    let fixture = Fixture::empty(dir)?;
    for (id, repo) in [
        ("a-1", Some("alpha")),
        ("a-2", Some("alpha")),
        ("a-3", Some("alpha")),
        ("g-1", Some("gamma")),
        ("g-2", Some("gamma")),
    ] {
        fixture
            .seed(Seed {
                repo,
                ..Seed::open(id)
            })
            .await?;
    }
    let mut records = Vec::new();
    for (id, eligibility, provider, terms) in [
        ("a-1", TrainingEligibility::Approved, "openai", "tos-2026"),
        ("a-2", TrainingEligibility::Approved, "openai", "tos-2026"),
        ("a-3", TrainingEligibility::Denied, "openai", "tos-2026"),
        (
            "g-1",
            TrainingEligibility::Approved,
            "anthropic",
            "commercial-2026",
        ),
    ] {
        records.push(bound_review(
            &fixture,
            id,
            1,
            eligibility,
            Some(provider),
            Some(terms),
        )?);
    }
    Ok((fixture, parse_reviews(&records)?))
}

#[tokio::test]
async fn split_and_training_reviews_exclude_unapproved_from_summary_and_enforce_limit() -> Result {
    let dir = TempDir::new()?;
    let (fixture, reviews) = seed_split_reviews_fixture(&dir).await?;
    let (exporter, _) = fixture.exporter()?;
    let train_req = provenance_request(&dir, "train-split.jsonl", ExportFormat::SftJsonl);
    let exporter = exporter
        .with_training_reviews(reviews)
        .with_filter(ExportFilter {
            limit: Some(1),
            ..enabled()
        })
        .with_split(SplitConfig {
            split: ExportSplit::Train,
            eval_ratio_ppm: 500_000,
            seed: 0,
        });
    let train_report = exporter.export_report(&train_req).await?;
    assert_eq!(train_report.exported_cases, 1);
    assert_eq!(train_report.skipped_cases, 2);
    assert_eq!(train_report.skipped_unapproved, Some(2));
    let summary = train_report.split.as_ref().ok_or("missing train split")?;
    assert_eq!((summary.train_cases, summary.eval_cases), (2, 1));
    assert_eq!(
        (
            summary.train_repos,
            summary.eval_repos,
            summary.cases_without_repo
        ),
        (1, 1, 0)
    );
    let train_rows: Vec<Value> = fs::read_to_string(&train_req.output_path)?
        .lines()
        .map(serde_json::from_str)
        .collect::<std::result::Result<_, _>>()?;
    assert_eq!(train_rows.len(), 1);
    assert_eq!(train_rows[0]["case_id"], "a-1");
    assert_eq!(
        train_rows[0]["provenance"]["training_eligibility"],
        "approved"
    );
    assert_eq!(train_rows[0]["provenance"]["provider"], "openai");

    let eval_req = provenance_request(&dir, "eval-split.jsonl", ExportFormat::SftJsonl);
    let eval_report = exporter
        .with_filter(enabled())
        .with_split(SplitConfig {
            split: ExportSplit::Eval,
            eval_ratio_ppm: 500_000,
            seed: 0,
        })
        .export_report(&eval_req)
        .await?;
    assert_eq!(eval_report.exported_cases, 1);
    assert_eq!(eval_report.skipped_unapproved, Some(2));
    let eval_rows: Vec<Value> = fs::read_to_string(&eval_req.output_path)?
        .lines()
        .map(serde_json::from_str)
        .collect::<std::result::Result<_, _>>()?;
    assert_eq!(eval_rows.len(), 1);
    assert_eq!(eval_rows[0]["case_id"], "g-1");
    assert_eq!(eval_rows[0]["provenance"]["provider"], "anthropic");
    let report_json = serde_json::to_value(&eval_report)?;
    assert_eq!(report_json["skipped_unapproved"], 2);
    assert_eq!(report_json["split"]["eval_cases"], 1);
    Ok(())
}
