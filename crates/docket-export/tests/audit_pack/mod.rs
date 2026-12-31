use std::fs;
use std::sync::atomic::AtomicUsize;

use docket_export::{
    AUDIT_PACK_MAX_PREVIEW_CHARS, AUDIT_PACK_MAX_TRACE_ENTRIES, AUDIT_PACK_VERSION, ExportError,
    ExportFormat, ExportRequest, ExportSplit, SplitConfig, TrainingReviewSet,
    VaultTrajectoryExporter,
};
use docket_index::{IndexReader, SqliteIndex};
use docket_spec::{
    CaseId, Classification, DataRights, HexDigest64, RevisionNumber, Sensitivity,
    TrainingEligibility,
};
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::support::{Fixture, NDA, OPEN, PRIVATE, Result, SECRET, Seed, SplitIndex, Veto};
use crate::{enabled, explicit, request};

fn audit_request(dir: &TempDir, name: &str) -> ExportRequest {
    ExportRequest {
        format: ExportFormat::AuditPack,
        output_path: dir.path().join(name),
        allowed_rights: vec![DataRights::OwnOpen, DataRights::OwnPrivate],
        with_provenance: false,
    }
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

fn parse_jsonl(path: &std::path::Path) -> Result<Vec<Value>> {
    let text = fs::read_to_string(path)?;
    assert!(text.is_empty() || text.ends_with('\n'));
    text.lines()
        .map(serde_json::from_str)
        .collect::<std::result::Result<_, _>>()
        .map_err(Into::into)
}

struct DowngradedSqliteIndex {
    index: SqliteIndex,
}

impl IndexReader for DowngradedSqliteIndex {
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
            record.classification = Classification::new(DataRights::OwnOpen, Sensitivity::Normal);
            record.allow_export = true;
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
            let downgraded = Classification::new(DataRights::OwnOpen, Sensitivity::Normal);
            record.classification = downgraded;
            record.original_classification = downgraded;
            record.allow_export = true;
        }
        Ok(rev)
    }
}

#[tokio::test]
async fn audit_pack_is_deterministic_and_excludes_restricted_cases() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::new(&dir).await?;
    let open_rev = fixture
        .index
        .get_revision(&CaseId::parse(OPEN)?, Some(RevisionNumber::new(1)?))?
        .ok_or("missing open rev")?;
    let (exporter, _) = fixture.exporter()?;
    let exporter = exporter.with_filter(enabled());

    let req_a = audit_request(&dir, "audit-a.jsonl");
    let req_b = audit_request(&dir, "audit-b.jsonl");
    let report_a = exporter.export_report(&req_a).await?;
    let report_b = exporter.export_report(&req_b).await?;
    assert_eq!(report_a.format, ExportFormat::AuditPack);
    assert_eq!(
        (
            report_a.exported_cases,
            report_a.exported_events,
            report_a.skipped_cases
        ),
        (2, 4, 2)
    );
    assert_eq!(report_b.exported_cases, 2);

    let bytes_a = fs::read(&req_a.output_path)?;
    let bytes_b = fs::read(&req_b.output_path)?;
    assert_eq!(bytes_a, bytes_b, "audit-pack output must be deterministic");

    let text = String::from_utf8(bytes_a)?;
    assert!(!text.contains(NDA) && !text.contains(SECRET));

    let rows = parse_jsonl(&req_a.output_path)?;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["audit_pack_version"], AUDIT_PACK_VERSION);
    assert_eq!(rows[0]["case_id"], OPEN);
    assert_eq!(rows[0]["revision"], 1);
    assert_eq!(
        rows[0]["manifest_sha256"],
        open_rev.manifest_sha256.as_str()
    );
    assert_eq!(rows[0]["source"], "t3");
    assert_eq!(rows[0]["repo_id"], OPEN);
    assert_eq!(rows[0]["outcome"], "success");
    assert_eq!(rows[0]["data_rights"], "own_open");
    assert_eq!(rows[0]["title"], format!("Fix {OPEN}"));
    assert_eq!(rows[0]["goal"], OPEN);
    assert_eq!(rows[0]["error_tags"], json!(["timeout"]));
    assert_eq!(rows[0]["what_worked"], json!([format!("use {OPEN}")]));
    assert_eq!(rows[0]["dead_ends"], json!(["retry"]));
    assert_eq!(rows[0]["verification_commands"], json!(["cargo test"]));
    assert_eq!(rows[0]["metrics"]["event_count"], 2);
    assert_eq!(rows[0]["metrics"]["turn_count"], 2);
    assert_eq!(rows[0]["metrics"]["user_turns"], 1);
    assert_eq!(rows[0]["metrics"]["assistant_turns"], 1);
    assert_eq!(rows[0]["metrics"]["tool_calls"], 0);
    assert_eq!(rows[0]["metrics"]["error_events"], 0);
    assert_eq!(rows[0]["tool_trace"], json!([]));
    assert_eq!(rows[0]["tool_trace_truncated"], false);
    assert!(rows[0].get("provenance").is_none());

    assert_eq!(rows[1]["case_id"], PRIVATE);
    assert_eq!(rows[1]["data_rights"], "own_private");
    assert_eq!(rows[1]["outcome"], "failure");
    Ok(())
}

#[tokio::test]
async fn audit_pack_bounds_tool_trace_and_truncates_multibyte_previews() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;

    let mut lines = Vec::new();
    lines.push(
        json!({
            "case_id": "case-bounded",
            "seq": 1,
            "span_id": "s1",
            "parent_span_id": null,
            "ts": "2026-12-30T10:00:00Z",
            "source": "codex",
            "actor": "user",
            "type": "message",
            "tool_name": null,
            "exit_code": null,
            "tokens": null,
            "duration_ms": null,
            "content": "run tests",
            "blob_ref": null
        })
        .to_string(),
    );

    let exact_240 = "я".repeat(AUDIT_PACK_MAX_PREVIEW_CHARS);
    let over_240_multibyte = format!("{}🚀{}", "Ж".repeat(235), "界".repeat(20));
    assert!(over_240_multibyte.chars().count() > AUDIT_PACK_MAX_PREVIEW_CHARS);

    let total_tool_steps = AUDIT_PACK_MAX_TRACE_ENTRIES + 5;
    for idx in 0..total_tool_steps {
        let seq = (idx as u64) + 2;
        let (kind, actor, exit_code, content) = if idx == 0 {
            ("tool_call", "assistant", None, exact_240.clone())
        } else if idx == 1 {
            ("error", "tool", Some(1), over_240_multibyte.clone())
        } else {
            ("tool_result", "tool", Some(0), format!("step-{idx}"))
        };
        lines.push(
            json!({
                "case_id": "case-bounded",
                "seq": seq,
                "span_id": format!("s{seq}"),
                "parent_span_id": null,
                "ts": "2026-12-30T10:00:01Z",
                "source": "codex",
                "actor": actor,
                "type": kind,
                "tool_name": "shell",
                "exit_code": exit_code,
                "tokens": null,
                "duration_ms": 5,
                "content": content,
                "blob_ref": null
            })
            .to_string(),
        );
    }

    fixture
        .seed(Seed {
            events: format!("{}\n", lines.join("\n")),
            models: vec!["gpt-5".into()],
            ..Seed::open("case-bounded")
        })
        .await?;

    let (exporter, _) = fixture.exporter()?;
    let req = audit_request(&dir, "bounded.jsonl");
    let report = exporter.with_filter(enabled()).export_report(&req).await?;
    assert_eq!(report.exported_cases, 1);
    assert_eq!(report.exported_events, total_tool_steps + 1);

    let rows = parse_jsonl(&req.output_path)?;
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row["tool_trace_truncated"], true);
    let trace = row["tool_trace"].as_array().ok_or("missing tool_trace")?;
    assert_eq!(trace.len(), AUDIT_PACK_MAX_TRACE_ENTRIES);

    assert_eq!(trace[0]["seq"], 2);
    assert_eq!(trace[0]["actor"], "assistant");
    assert_eq!(trace[0]["event_type"], "tool_call");
    assert_eq!(trace[0]["tool_name"], "shell");
    assert_eq!(trace[0]["preview"], exact_240);

    assert_eq!(trace[1]["seq"], 3);
    assert_eq!(trace[1]["actor"], "tool");
    assert_eq!(trace[1]["event_type"], "error");
    assert_eq!(trace[1]["exit_code"], 1);
    let preview = trace[1]["preview"].as_str().ok_or("missing preview")?;
    assert_eq!(preview.chars().count(), AUDIT_PACK_MAX_PREVIEW_CHARS);
    assert!(preview.ends_with("..."));
    assert!(preview.starts_with(&"Ж".repeat(235)));

    assert_eq!(row["metrics"]["event_count"], total_tool_steps + 1);
    assert_eq!(row["metrics"]["turn_count"], 1);
    assert_eq!(row["metrics"]["user_turns"], 1);
    assert_eq!(row["metrics"]["assistant_turns"], 0);
    assert_eq!(row["metrics"]["tool_calls"], 1);
    assert_eq!(row["metrics"]["error_events"], 1);
    Ok(())
}

#[tokio::test]
async fn audit_pack_supports_provenance_and_refuses_restricted_cases() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    fixture
        .seed(Seed {
            repo: Some("repo-alpha"),
            models: vec!["gpt-5".into()],
            ..Seed::open("alpha-1")
        })
        .await?;
    fixture
        .seed(Seed {
            rights: DataRights::ClientNda,
            sensitivity: Sensitivity::Secret,
            ..Seed::open(NDA)
        })
        .await?;
    fixture
        .seed(Seed {
            sensitivity: Sensitivity::Secret,
            ..Seed::open(SECRET)
        })
        .await?;

    let (exporter, cases) = fixture.exporter()?;
    let mut prov_req = audit_request(&dir, "with-prov.jsonl");
    prov_req.with_provenance = true;
    let prov_report = exporter
        .export_filtered(&prov_req, &cases, &explicit("alpha-1")?)
        .await?;
    assert_eq!(prov_report.exported_cases, 1);
    let prov_rows = parse_jsonl(&prov_req.output_path)?;
    assert_eq!(prov_rows[0]["provenance"]["content_origin"], "mixed");
    assert_eq!(prov_rows[0]["provenance"]["sources"], json!(["t3"]));
    assert_eq!(prov_rows[0]["provenance"]["models"], json!(["gpt-5"]));
    assert_eq!(prov_rows[0]["provenance"]["sensitivity"], "normal");
    assert_eq!(
        prov_rows[0]["provenance"]["training_eligibility"],
        "unknown"
    );

    for forbidden in [NDA, SECRET] {
        let mut req = request(&dir, ExportFormat::AuditPack);
        req.output_path = dir.path().join(format!("refuse-{forbidden}.jsonl"));
        assert!(matches!(
            exporter
                .export_filtered(&req, &cases, &explicit(forbidden)?)
                .await,
            Err(ExportError::RightsViolation)
        ));
        assert!(!req.output_path.exists());
    }
    let mut nda_req = audit_request(&dir, "nda-filter.jsonl");
    nda_req.allowed_rights.push(DataRights::ClientNda);
    assert!(matches!(
        nda_req.validate(),
        Err(ExportError::RightsViolation)
    ));
    Ok(())
}

#[tokio::test]
async fn audit_pack_supports_training_reviews_split_and_repo_veto() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    for (id, repo) in [
        ("alpha-1", Some("repo-alpha")),
        ("alpha-2", Some("repo-alpha")),
        ("beta-1", Some("repo-beta")),
        ("vetoed-1", Some("repo-vetoed")),
    ] {
        fixture
            .seed(Seed {
                repo,
                models: vec!["gpt-5".into()],
                ..Seed::open(id)
            })
            .await?;
    }

    let reviews = TrainingReviewSet::parse_jsonl(
        &[
            bound_review(
                &fixture,
                "alpha-1",
                1,
                TrainingEligibility::Approved,
                Some("openai"),
                Some("tos-2026"),
            )?,
            bound_review(
                &fixture,
                "alpha-2",
                1,
                TrainingEligibility::Denied,
                None,
                None,
            )?,
            bound_review(
                &fixture,
                "beta-1",
                1,
                TrainingEligibility::Approved,
                Some("anthropic"),
                Some("commercial-2026"),
            )?,
        ]
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n"),
    )?;

    let (exporter, cases) = fixture.exporter()?;
    let reviewed_exporter = exporter
        .with_training_reviews(reviews)
        .with_repo_export_veto(|repo| repo == Some("repo-vetoed"))
        .with_filter(enabled());

    let veto_req = audit_request(&dir, "veto-explicit.jsonl");
    assert!(matches!(
        reviewed_exporter
            .export_filtered(&veto_req, &cases, &explicit("vetoed-1")?)
            .await,
        Err(ExportError::RightsViolation)
    ));
    assert!(!veto_req.output_path.exists());

    let train_req = audit_request(&dir, "split-train.jsonl");
    let train_report = reviewed_exporter
        .with_split(SplitConfig {
            split: ExportSplit::Train,
            eval_ratio_ppm: 500_000,
            seed: 0,
        })
        .export_report(&train_req)
        .await?;
    assert_eq!(train_report.skipped_unapproved, Some(1));
    let summary = train_report.split.as_ref().ok_or("missing split summary")?;
    assert_eq!(summary.train_cases + summary.eval_cases, 2);
    assert_eq!(summary.train_repos + summary.eval_repos, 2);

    let train_rows = parse_jsonl(&train_req.output_path)?;
    assert_eq!(train_rows.len(), train_report.exported_cases);
    for row in &train_rows {
        assert_eq!(row["provenance"]["training_eligibility"], "approved");
        assert!(row["provenance"]["provider"].is_string());
        assert!(row["provenance"]["terms_reference"].is_string());
    }
    Ok(())
}

#[tokio::test]
async fn audit_pack_enforces_strict_binding_against_downgraded_index() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::new(&dir).await?;
    let cases = fixture.index.list_cases(10)?;
    let exporter = VaultTrajectoryExporter::new(
        DowngradedSqliteIndex {
            index: fixture.index,
        },
        fixture.vault,
        fixture.keys,
    );

    // 1) Even WITHOUT --training-reviews, downgraded own_private -> own_open must emit own_private.
    let both_req = audit_request(&dir, "ratcheted-private.jsonl");
    let report = exporter
        .export_filtered(&both_req, &cases, &explicit(PRIVATE)?)
        .await?;
    assert_eq!(report.exported_cases, 1);
    let rows = parse_jsonl(&both_req.output_path)?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["case_id"], PRIVATE);
    assert_eq!(rows[0]["data_rights"], "own_private");

    // 2) Allowing only own_open MUST reject downgraded own_private manifest!
    let open_only = ExportRequest {
        format: ExportFormat::AuditPack,
        output_path: dir.path().join("open-only.jsonl"),
        allowed_rights: vec![DataRights::OwnOpen],
        with_provenance: false,
    };
    assert!(matches!(
        exporter
            .export_filtered(&open_only, &cases, &explicit(PRIVATE)?)
            .await,
        Err(ExportError::RightsViolation)
    ));
    assert!(!open_only.output_path.exists());

    // 3) Downgraded client_nda and secret MUST also be refused!
    for forbidden in [NDA, SECRET] {
        let req = audit_request(&dir, &format!("downgraded-{forbidden}.jsonl"));
        assert!(matches!(
            exporter
                .export_filtered(&req, &cases, &explicit(forbidden)?)
                .await,
            Err(ExportError::RightsViolation)
        ));
        assert!(!req.output_path.exists());
    }

    // 4) Strict binding also enforces persist_noclobber (never clobbers existing output).
    let collide = audit_request(&dir, "existing.jsonl");
    fs::write(&collide.output_path, b"keep-me")?;
    assert!(matches!(
        exporter
            .export_filtered(&collide, &cases, &explicit(OPEN)?)
            .await,
        Err(ExportError::Io(_))
    ));
    assert_eq!(fs::read(&collide.output_path)?, b"keep-me");

    // 5) Tampered manifest_sha256 fails closed.
    let tamper_dir = TempDir::new()?;
    let tamper_fixture = Fixture::empty(&tamper_dir)?;
    tamper_fixture.seed(Seed::open(OPEN)).await?;
    let tamper_cases = tamper_fixture.index.list_cases(10)?;
    let tamper_exporter = VaultTrajectoryExporter::new(
        SplitIndex {
            index: tamper_fixture.index,
            veto: Veto::ChangedManifest(
                AtomicUsize::new(0),
                HexDigest64::parse("sha256", "b".repeat(64))?,
            ),
        },
        tamper_fixture.vault,
        tamper_fixture.keys,
    );
    let tamper_req = audit_request(&tamper_dir, "tampered.jsonl");
    assert!(matches!(
        tamper_exporter
            .export_filtered(&tamper_req, &tamper_cases, &explicit(OPEN)?)
            .await,
        Err(ExportError::RightsViolation)
    ));
    assert!(!tamper_req.output_path.exists());
    Ok(())
}
