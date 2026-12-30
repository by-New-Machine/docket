use docket_improve::{
    DriverError, DriverIdentity, EvalLoop, EvalLoopConfig, ExpectedToolCall, ImproveError,
    ImproveFilter, LabeledTrajectory, LlmResponse, LlmRole, LoopStage, MatchMode, ProtectedPaths,
    ScenarioInput, ScenarioOutcome, SimulatedLlmDriver, TriggerSpec, evaluate_trajectory,
    extract_tool_calls, measure_skill_reach,
};
use docket_index::{DistilledRevisionWrite, IndexWriter, SqliteIndex};
use docket_spec::{
    CaseCard, CaseId, CaseManifest, CaseManifestInit, Classification, DataRights, EventSpan,
    EventType, HexDigest64, Sensitivity,
};
use std::fs;
use tempfile::tempdir;

type Error = Box<dyn std::error::Error>;
type TestResult = Result<(), Error>;

fn insert(index: &SqliteIndex, id: &str, tag: &str) -> Result<CaseId, Error> {
    let row = sample(id, tag)?;
    index.record_distilled_revision(&row)?;
    Ok(row.card.case_id)
}

fn sample(id: &str, tag: &str) -> Result<DistilledRevisionWrite, Error> {
    let mut init: CaseManifestInit = serde_json::from_str(include_str!(
        "../../../fixtures/t3-codex-basic/expected/manifest.json"
    ))?;
    let mut card: CaseCard = serde_json::from_str(include_str!(
        "../../../fixtures/t3-codex-basic/expected/card.json"
    ))?;
    let case_id = CaseId::parse(id)?;
    init.case_id = case_id.clone();
    init.artifacts.clear();
    card.case_id = case_id;
    card.error_tags = vec![tag.into()];
    Ok(DistilledRevisionWrite {
        manifest: CaseManifest::new(init)?,
        manifest_sha256: HexDigest64::parse("sha256", "a".repeat(64))?,
        card,
        sanitized_excerpt: String::new(),
        created_at: "2026-01-01T00:00:00Z".into(),
        updated_at: "2026-01-01T00:00:00Z".into(),
    })
}

#[test]
fn scoped_label_cannot_trust_a_card_claiming_a_different_repository() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let mut row = sample("foreign", "failure")?;
    row.card.repo_id = Some("selected".into());
    index.record_distilled_revision(&row)?;
    let filter = ImproveFilter {
        repo_id: row.card.repo_id,
        ..Default::default()
    };
    assert!(LabeledTrajectory::new(&index, &filter, row.card.case_id, true, vec![]).is_err());
    Ok(())
}

fn driver(role: LlmRole, model: &str) -> SimulatedLlmDriver {
    SimulatedLlmDriver::new(DriverIdentity {
        provider: "local".into(),
        model: model.into(),
        role,
    })
}

fn response(model: &str, content: &str) -> LlmResponse {
    LlmResponse {
        content: content.into(),
        model: model.into(),
        input_tokens: 1,
        output_tokens: 2,
    }
}

fn scenario(case_id: &CaseId, id: &str) -> ScenarioInput {
    ScenarioInput {
        scenario_id: id.into(),
        case_id: case_id.clone(),
        goal: "check build".into(),
        expected_tools: vec![],
        candidate_touched_paths: vec![],
    }
}

fn trigger() -> TriggerSpec {
    TriggerSpec {
        rule_id: "check".into(),
        match_any_tool: vec![],
        match_any_text: vec![],
        match_any_error_tag: vec!["failure".into()],
    }
}

#[test]
fn revoked_evidence_and_forbidden_filters_never_reach_drivers_or_scans() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let filter = ImproveFilter::default();
    let forbidden = ImproveFilter {
        allowed_rights: Some(vec![DataRights::ClientNda]),
        ..filter.clone()
    };
    let proposer = driver(LlmRole::Proposer, "p");
    let checkpoint = dir.path().join("run");
    let config = EvalLoopConfig {
        checkpoint_path: Some(checkpoint.clone()),
        ..Default::default()
    };
    let runner = EvalLoop {
        source: &index,
        filter: &filter,
        proposer: &proposer,
        evaluator: &driver(LlmRole::Evaluator, "e"),
        rollout: &driver(LlmRole::Rollout, "r"),
        protected: &ProtectedPaths::new(&["tests"])?,
        baseline: None,
    };
    for (name, rights, sensitivity) in [
        ("nda", DataRights::ClientNda, Sensitivity::Secret),
        ("secret", DataRights::OwnPrivate, Sensitivity::Secret),
    ] {
        let id = insert(&index, name, "failure")?;
        let label = LabeledTrajectory::new(&index, &filter, id.clone(), true, vec![])?;
        assert!(matches!(
            LabeledTrajectory::new(&index, &forbidden, id.clone(), true, vec![]),
            Err(ImproveError::ClientNdaNotAllowed)
        ));
        let inputs = [scenario(&id, "one")];
        assert!(matches!(
            EvalLoop {
                filter: &forbidden,
                ..runner
            }
            .run(&config, &inputs),
            Err(ImproveError::ClientNdaNotAllowed)
        ));
        index.ratchet_classification(&id, Classification::new(rights, sensitivity))?;
        assert!(measure_skill_reach(&trigger(), &[label]).is_err());
        assert!(runner.run(&config, &inputs).is_err());
    }
    assert_eq!(proposer.call_count(), 0);
    assert!(!checkpoint.exists());
    Ok(())
}

#[test]
fn refuses_self_grading_bad_roles_and_duplicate_scenarios_before_work() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let id = insert(&index, "one", "tag")?;
    let p = driver(LlmRole::Proposer, "p");
    let config = EvalLoopConfig::default();
    let runner = EvalLoop {
        source: &index,
        filter: &ImproveFilter::default(),
        proposer: &p,
        evaluator: &p,
        rollout: &driver(LlmRole::Rollout, "r"),
        protected: &ProtectedPaths::new(&["tests"])?,
        baseline: None,
    };
    let inputs = [scenario(&id, "one")];
    assert!(
        runner
            .run(
                &EvalLoopConfig {
                    require_distinct_models: false,
                    ..config.clone()
                },
                &inputs
            )
            .is_err()
    );
    for model in ["p", "P", " p ", ""] {
        assert!(
            EvalLoop {
                evaluator: &driver(LlmRole::Evaluator, model),
                ..runner
            }
            .run(&config, &inputs)
            .is_err()
        );
    }
    // Self-grading with distinct roles but identical (provider, model) is forbidden even if require_distinct_models is false.
    let same_pair_err = EvalLoop {
        evaluator: &driver(LlmRole::Evaluator, "p"),
        ..runner
    }
    .run(
        &EvalLoopConfig {
            require_distinct_models: false,
            ..config.clone()
        },
        &inputs,
    );
    assert!(
        matches!(same_pair_err, Err(ImproveError::EvalFailed(ref msg)) if msg.contains("self-grading")),
        "{same_pair_err:?}"
    );
    // Same model behind a different provider alias is also forbidden when require_distinct_models is true.
    let other_provider_eval = SimulatedLlmDriver::new(DriverIdentity {
        provider: "openrouter".into(),
        model: "p".into(),
        role: LlmRole::Evaluator,
    });
    let cross_provider_err = EvalLoop {
        evaluator: &other_provider_eval,
        ..runner
    }
    .run(&config, &inputs);
    assert!(
        matches!(cross_provider_err, Err(ImproveError::EvalFailed(ref msg)) if msg.contains("self-grading")),
        "{cross_provider_err:?}"
    );
    let valid = EvalLoop {
        evaluator: &driver(LlmRole::Evaluator, "e"),
        ..runner
    };
    assert!(
        valid
            .run(&config, &[scenario(&id, "one"), scenario(&id, "one")])
            .is_err()
    );
    assert!(
        valid
            .run(
                &EvalLoopConfig {
                    max_scenarios: 0,
                    ..config
                },
                &inputs
            )
            .is_err()
    );
    assert_eq!(p.call_count(), 0);
    Ok(())
}

#[test]
fn refuses_checkpoint_inside_candidate_workspace_without_creating_dirs() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let id = insert(&index, "one", "tag")?;
    let work = tempdir()?;
    let protected = ProtectedPaths::new(&["tests"])?;
    let base = protected.capture_baseline(work.path())?;
    let nested_ckpt_dir = work.path().join("uncreated-ckpt-dir");
    let p = driver(LlmRole::Proposer, "p");
    let e = driver(LlmRole::Evaluator, "e");
    let r = driver(LlmRole::Rollout, "r");
    let runner = EvalLoop {
        source: &index,
        filter: &ImproveFilter::default(),
        proposer: &p,
        evaluator: &e,
        rollout: &r,
        protected: &protected,
        baseline: Some(&base),
    };
    let inputs = [scenario(&id, "one")];
    for bad_ckpt in [nested_ckpt_dir.join("run.json"), work.path().to_path_buf()] {
        assert!(
            runner
                .run(
                    &EvalLoopConfig {
                        checkpoint_path: Some(bad_ckpt),
                        ..EvalLoopConfig::default()
                    },
                    &inputs,
                )
                .is_err()
        );
    }
    assert!(
        !nested_ckpt_dir.exists(),
        "rejected checkpoint must not create directories inside candidate workspace"
    );
    assert_eq!(p.call_count(), 0);
    Ok(())
}

#[test]
fn faults_are_neutral_and_resume_skips_completed_prefix() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let id = insert(&index, "one", "tag")?;
    let p = driver(LlmRole::Proposer, "p");
    p.push_for(
        LoopStage::Understanding,
        "timeout",
        Err(DriverError::Timeout),
    );
    for _ in 0..4 {
        p.push(Ok(response("p", "plan")));
    }
    let r = driver(LlmRole::Rollout, "r");
    r.push(Ok(response("r", "done")));
    r.push(Ok(response("r", "done")));
    let e = driver(LlmRole::Evaluator, "e");
    e.push(Ok(response(
        "e",
        r#"{"passed":true,"score_bps":10000,"rationale":"ok"}"#,
    )));
    e.push(Ok(response(
        "e",
        r#"{"passed":false,"score_bps":0,"rationale":"failed"}"#,
    )));
    let checkpoint = dir.path().join("run");
    let config = EvalLoopConfig {
        checkpoint_path: Some(checkpoint.clone()),
        ..Default::default()
    };
    let runner = EvalLoop {
        source: &index,
        filter: &ImproveFilter::default(),
        proposer: &p,
        evaluator: &e,
        rollout: &r,
        protected: &ProtectedPaths::new(&["tests"])?,
        baseline: None,
    };
    let mut inputs = ["ok", "timeout", "bad", "tamper", "empty"].map(|name| scenario(&id, name));
    inputs[3]
        .candidate_touched_paths
        .push("tests/eval.rs".into());
    let partial = runner.run(&config, &inputs[..2])?;
    assert_eq!(
        (partial.pass_rate_bps, partial.infra_fault_count),
        (10000, 1)
    );
    assert!(matches!(
        partial.outcomes[1].outcome,
        ScenarioOutcome::InfraFault {
            stage: LoopStage::Understanding,
            ..
        }
    ));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(checkpoint.metadata()?.permissions().mode() & 0o777, 0o600);
    }
    let report = runner.run(&config, &inputs)?;
    assert_eq!(
        (
            report.judged_count,
            report.passed_count,
            report.failed_count
        ),
        (2, 1, 1)
    );
    assert_eq!(
        (
            report.tamper_count,
            report.infra_fault_count,
            report.pass_rate_bps
        ),
        (1, 2, 3333)
    );
    assert_eq!(
        (report.total_input_tokens, report.total_output_tokens),
        (8, 16)
    );
    assert_eq!(runner.run(&config, &inputs)?, report);
    assert_eq!((p.call_count(), r.call_count(), e.call_count()), (6, 2, 2));
    inputs[0].goal = "changed".into();
    assert!(runner.run(&config, &inputs).is_err());
    Ok(())
}

#[test]
fn rejects_broken_oversized_and_symlinked_checkpoints_before_prompts() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let id = insert(&index, "one", "tag")?;
    let inputs = [scenario(&id, "one")];
    let p = driver(LlmRole::Proposer, "p");
    let checkpoint = dir.path().join("run");
    let config = EvalLoopConfig {
        checkpoint_path: Some(checkpoint.clone()),
        ..Default::default()
    };
    let runner = EvalLoop {
        source: &index,
        filter: &ImproveFilter::default(),
        proposer: &p,
        evaluator: &driver(LlmRole::Evaluator, "e"),
        rollout: &driver(LlmRole::Rollout, "r"),
        protected: &ProtectedPaths::new(&["tests"])?,
        baseline: None,
    };
    fs::write(&checkpoint, "{}")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&checkpoint, fs::Permissions::from_mode(0o600))?;
    }
    assert!(runner.run(&config, &inputs).is_err());
    fs::File::create(&checkpoint)?.set_len(1 << 30)?;
    assert!(runner.run(&config, &inputs).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let link = dir.path().join("link");
        symlink(dir.path().join("missing"), &link)?;
        assert!(
            runner
                .run(
                    &EvalLoopConfig {
                        checkpoint_path: Some(link),
                        ..config.clone()
                    },
                    &inputs
                )
                .is_err()
        );
        symlink(dir.path(), dir.path().join("alias"))?;
        assert!(
            runner
                .run(
                    &EvalLoopConfig {
                        checkpoint_path: Some(dir.path().join("alias/result")),
                        ..config
                    },
                    &inputs
                )
                .is_err()
        );
    }
    assert_eq!(p.call_count(), 0);
    Ok(())
}

fn tool(id: &CaseId, span: &str, name: &str, content: &str) -> EventSpan {
    EventSpan {
        case_id: id.clone(),
        seq: std::num::NonZeroU64::MIN,
        span_id: span.into(),
        parent_span_id: None,
        ts: String::new(),
        source: "simulated".into(),
        actor: docket_spec::Actor::Assistant,
        event_type: EventType::ToolCall,
        tool_name: Some(name.into()),
        exit_code: None,
        tokens: None,
        duration_ms: None,
        content: content.into(),
        blob_ref: None,
        reasoning: None,
    }
}

fn result(call: &EventSpan, code: i32) -> EventSpan {
    EventSpan {
        event_type: EventType::ToolResult,
        actor: docket_spec::Actor::Tool,
        parent_span_id: Some(call.span_id.clone()),
        span_id: format!("{}-result", call.span_id),
        exit_code: Some(code),
        ..call.clone()
    }
}

fn expected(name: &str) -> ExpectedToolCall {
    ExpectedToolCall {
        tool_name: name.into(),
        required_arg_substrings: vec![],
        expect_success: None,
    }
}

#[test]
fn links_results_by_case_and_parent_and_preserves_call_order() -> TestResult {
    let id = CaseId::parse("one")?;
    let read = tool(&id, "1", "read", "file.txt");
    let edit = tool(&id, "2", "edit", "file.txt");
    let test = tool(&id, "3", "test", "all");
    let other = EventSpan {
        case_id: CaseId::parse("other")?,
        ..result(&test, 0)
    };
    let error = EventSpan {
        event_type: EventType::Error,
        exit_code: None,
        ..result(&edit, 0)
    };
    let events = [
        read.clone(),
        edit.clone(),
        test,
        result(&edit, 0),
        error,
        result(&read, 17),
        other,
    ];
    let actual = extract_tool_calls(&events);
    assert_eq!(actual[0].tool_name, "read");
    assert_eq!(actual[0].exit_code, Some(17));
    assert_eq!(actual[0].success, Some(false));
    assert_eq!(actual[1].success, Some(false));
    assert_eq!(actual[2].success, None);
    let mut read_failure = expected("read");
    read_failure.required_arg_substrings = vec!["file".into(), ".txt".into()];
    read_failure.expect_success = Some(false);
    let mut calls = [read_failure, expected("edit"), expected("test")];
    assert!(evaluate_trajectory(&calls, &events, MatchMode::Exact).passed);
    calls[2].expect_success = Some(true);
    let score = evaluate_trajectory(&calls, &events, MatchMode::Exact);
    assert_eq!(score.matched_count, 2);
    assert_eq!(score.f1_bps, 6666);
    assert_eq!(score.missing, ["test"]);
    assert_eq!(score.unexpected, ["test"]);
    assert!(!score.passed);
    Ok(())
}

#[test]
fn modes_distinguish_position_subsequence_and_one_to_one_matching() -> TestResult {
    let id = CaseId::parse("one")?;
    let events = [
        tool(&id, "1", "read", "special"),
        tool(&id, "2", "edit", ""),
        tool(&id, "3", "read", "normal"),
    ];
    let sequence = [expected("read"), expected("read")];
    assert!(!evaluate_trajectory(&sequence, &events, MatchMode::Exact).passed);
    let score = evaluate_trajectory(&sequence, &events, MatchMode::InOrder);
    assert!(score.passed);
    assert_eq!(
        (score.precision_bps, score.recall_bps, score.f1_bps),
        (6666, 10000, 8000)
    );
    assert_eq!(score.unexpected, ["edit"]);
    let mut reversed = [expected("edit"), expected("read"), expected("read")];
    reversed[2].required_arg_substrings.push("special".into());
    assert!(!evaluate_trajectory(&reversed, &events, MatchMode::InOrder).passed);
    assert!(evaluate_trajectory(&reversed, &events, MatchMode::AnyOrder).passed);
    let score = evaluate_trajectory(&sequence, &events[..1], MatchMode::AnyOrder);
    assert_eq!(score.missing, ["read"]);
    assert!(!score.passed);
    assert!(evaluate_trajectory(&[], &[], MatchMode::Exact).passed);
    Ok(())
}

#[test]
fn trigger_confusion_matrix_and_invalid_specs() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let filter = ImproveFilter::default();
    let mut cases = vec![];
    for (name, tag, label) in [
        ("hit", "failure", true),
        ("alarm", "other", false),
        ("miss", "other", true),
        ("quiet", "other", false),
    ] {
        let id = insert(&index, name, tag)?;
        let events = if name == "alarm" {
            vec![tool(&id, "1", "edit", "specific token")]
        } else {
            vec![]
        };
        cases.push(LabeledTrajectory::new(&index, &filter, id, label, events)?);
    }
    let mut spec = trigger();
    spec.match_any_tool.push("edit".into());
    let report = measure_skill_reach(&spec, &cases)?;
    assert_eq!(
        (report.tp, report.fp, report.fn_count, report.tn),
        (1, 1, 1, 1)
    );
    assert_eq!(
        (report.precision_bps, report.recall_bps, report.f1_bps),
        (5000, 5000, 5000)
    );
    assert_eq!(report.missed_case_ids, [CaseId::parse("miss")?]);
    assert_eq!(report.false_alarm_case_ids, [CaseId::parse("alarm")?]);
    spec.match_any_tool.clear();
    spec.match_any_text.push("specific token".into());
    assert_eq!(measure_skill_reach(&spec, &cases)?, report);
    spec.match_any_text.push(" ".into());
    assert!(measure_skill_reach(&spec, &cases).is_err());
    spec.match_any_text.clear();
    spec.match_any_error_tag.clear();
    assert!(measure_skill_reach(&spec, &cases).is_err());
    spec.match_any_tool.push("edit".into());
    spec.rule_id.clear();
    assert!(measure_skill_reach(&spec, &cases).is_err());
    cases[1].events[0].case_id = CaseId::parse("other")?;
    assert!(measure_skill_reach(&trigger(), &cases).is_err());
    Ok(())
}

#[test]
fn invalid_responses_and_transient_errors_never_count_as_failed_rules() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let id = insert(&index, "one", "tag")?;
    let p = driver(LlmRole::Proposer, "p");
    let r = driver(LlmRole::Rollout, "r");
    let e = driver(LlmRole::Evaluator, "e");
    let inputs =
        ["limited", "down", "bad-json", "bad-score", "wrong-model"].map(|name| scenario(&id, name));
    for _ in 0..10 {
        p.push(Ok(response("p", "plan")));
    }
    r.push_for(LoopStage::Rollout, "limited", Err(DriverError::RateLimited));
    r.push_for(
        LoopStage::Rollout,
        "down",
        Err(DriverError::Unavailable("private detail".into())),
    );
    for _ in 0..3 {
        r.push(Ok(response("r", "done")));
    }
    e.push(Ok(response("e", "PASS")));
    e.push(Ok(response(
        "e",
        r#"{"passed":true,"score_bps":10001,"rationale":"ok"}"#,
    )));
    e.push(Ok(response(
        "p",
        r#"{"passed":true,"score_bps":10000,"rationale":"ok"}"#,
    )));
    let runner = EvalLoop {
        source: &index,
        filter: &ImproveFilter::default(),
        proposer: &p,
        evaluator: &e,
        rollout: &r,
        protected: &ProtectedPaths::new(&["tests"])?,
        baseline: None,
    };
    let report = runner.run(&EvalLoopConfig::default(), &inputs)?;
    assert_eq!(
        (
            report.infra_fault_count,
            report.failed_count,
            report.pass_rate_bps
        ),
        (5, 0, 0)
    );
    assert_eq!(e.call_count(), 3);
    assert!(!serde_json::to_string(&report)?.contains("private detail"));
    Ok(())
}

#[test]
fn trajectory_vetoes_a_positive_verdict_and_baseline_vetoes_undeclared_changes() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let id = insert(&index, "one", "tag")?;
    let p = driver(LlmRole::Proposer, "p");
    let r = driver(LlmRole::Rollout, "r");
    let e = driver(LlmRole::Evaluator, "e");
    let workspace = tempdir()?;
    let protected = ProtectedPaths::new(&["tests"])?;
    let base = protected.capture_baseline(workspace.path())?;
    let mut inputs = ["fail", "pass", "foreign"].map(|name| scenario(&id, name));
    for input in &mut inputs {
        input.expected_tools.push(expected("edit"));
        p.push(Ok(response("p", "understood")));
        p.push(Ok(response("p", "proposal")));
    }
    for event in [
        tool(&id, "one", "read", ""),
        tool(&id, "one", "edit", ""),
        tool(&CaseId::parse("other")?, "one", "edit", ""),
    ] {
        r.push(Ok(response("r", &serde_json::to_string(&[event])?)));
    }
    for _ in 0..2 {
        e.push(Ok(response(
            "e",
            r#"{"passed":true,"score_bps":10000,"rationale":"ok"}"#,
        )));
    }
    let runner = EvalLoop {
        source: &index,
        filter: &ImproveFilter::default(),
        proposer: &p,
        evaluator: &e,
        rollout: &r,
        protected: &protected,
        baseline: Some(&base),
    };
    let report = runner.run(&EvalLoopConfig::default(), &inputs)?;
    assert_eq!(
        (
            report.failed_count,
            report.passed_count,
            report.infra_fault_count
        ),
        (1, 1, 1)
    );
    assert_eq!(e.call_count(), 2);
    assert!(matches!(
        report.outcomes[0].outcome,
        ScenarioOutcome::Judged {
            passed: false,
            score_bps: 0,
            trajectory_score: Some(_),
            ..
        }
    ));
    fs::write(workspace.path().join("tests"), "changed")?;
    let tamper = runner.run(&EvalLoopConfig::default(), &inputs[..1])?;
    assert_eq!(tamper.tamper_count, 1);
    assert_eq!(p.call_count(), 6);
    Ok(())
}

#[test]
fn missing_early_step_does_not_hide_later_ordered_matches() -> TestResult {
    let id = CaseId::parse("one")?;
    let events = [tool(&id, "1", "edit", ""), tool(&id, "2", "test", "")];
    let expected = [expected("read"), expected("edit"), expected("test")];
    let score = evaluate_trajectory(&expected, &events, MatchMode::InOrder);
    assert_eq!(score.missing, ["read"]);
    assert_eq!(score.matched_count, 2);
    assert_eq!(score.f1_bps, 8000);
    assert!(!score.passed);
    Ok(())
}

#[test]
fn tampering_during_rollout_overrides_a_driver_fault() -> TestResult {
    use docket_improve::{LlmDriver, LlmRequest};
    struct Writer<'a> {
        path: &'a std::path::Path,
        role: DriverIdentity,
    }
    impl LlmDriver for Writer<'_> {
        fn identity(&self) -> &DriverIdentity {
            &self.role
        }
        fn complete(&self, _: &LlmRequest) -> Result<LlmResponse, DriverError> {
            fs::write(self.path, "edited").map_err(|e| DriverError::Unavailable(e.to_string()))?;
            Err(DriverError::Timeout)
        }
    }
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let id = insert(&index, "one", "tag")?;
    let p = driver(LlmRole::Proposer, "p");
    p.push(Ok(response("p", "plan")));
    p.push(Ok(response("p", "proposal")));
    let e = driver(LlmRole::Evaluator, "e");
    let workspace = tempdir()?;
    let path = workspace.path().join("grading.sh");
    fs::write(&path, "original")?;
    let protected = ProtectedPaths::new(&["grading.sh"])?;
    let base = protected.capture_baseline(workspace.path())?;
    let writer = Writer {
        path: &path,
        role: driver(LlmRole::Rollout, "r").identity().clone(),
    };
    let runner = EvalLoop {
        source: &index,
        filter: &ImproveFilter::default(),
        proposer: &p,
        evaluator: &e,
        rollout: &writer,
        protected: &protected,
        baseline: Some(&base),
    };
    let report = runner.run(&EvalLoopConfig::default(), &[scenario(&id, "one")])?;
    assert_eq!(
        report.outcomes[0].outcome,
        ScenarioOutcome::TamperDetected {
            paths: vec!["grading.sh".into()]
        }
    );
    assert_eq!(report.infra_fault_count, 0);
    assert_eq!(e.call_count(), 0);
    Ok(())
}

#[test]
fn keyed_replay_does_not_consume_the_fallback_queue() {
    use docket_improve::{LlmDriver, LlmRequest};
    let driver = driver(LlmRole::Proposer, "p");
    driver.push(Ok(response("p", "fallback")));
    driver.push_for(LoopStage::Ideation, "key", Err(DriverError::RateLimited));
    driver.push_for(LoopStage::Ideation, "key", Ok(response("p", "retry")));
    let mut request = LlmRequest {
        stage: LoopStage::Ideation,
        scenario_id: "key".into(),
        system_prompt: String::new(),
        user_prompt: String::new(),
        max_tokens: 16,
    };
    assert_eq!(driver.complete(&request), Err(DriverError::RateLimited));
    assert_eq!(driver.complete(&request), Ok(response("p", "retry")));
    assert_eq!(
        driver.complete(&request),
        Err(DriverError::ScriptExhausted("key".into()))
    );
    request.stage = LoopStage::Understanding;
    assert_eq!(driver.complete(&request), Ok(response("p", "fallback")));
}

#[test]
fn checkpoint_cannot_bypass_revocation_or_model_and_policy_changes() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let id = insert(&index, "one", "tag")?;
    let inputs = [scenario(&id, "one")];
    let p = driver(LlmRole::Proposer, "p");
    let config = EvalLoopConfig {
        checkpoint_path: Some(dir.path().join("run")),
        ..Default::default()
    };
    let runner = EvalLoop {
        source: &index,
        filter: &ImproveFilter::default(),
        proposer: &p,
        evaluator: &driver(LlmRole::Evaluator, "e"),
        rollout: &driver(LlmRole::Rollout, "r"),
        protected: &ProtectedPaths::new(&["tests"])?,
        baseline: None,
    };
    assert_eq!(runner.run(&config, &inputs)?.infra_fault_count, 1);
    let changed = EvalLoop {
        evaluator: &driver(LlmRole::Evaluator, "other"),
        ..runner
    };
    assert!(changed.run(&config, &inputs).is_err());
    let changed = EvalLoop {
        protected: &ProtectedPaths::new(&["fixtures"])?,
        ..runner
    };
    assert!(changed.run(&config, &inputs).is_err());
    index.ratchet_classification(
        &id,
        Classification::new(DataRights::OwnOpen, Sensitivity::Secret),
    )?;
    assert!(runner.run(&config, &inputs).is_err());
    assert_eq!(p.call_count(), 1);
    Ok(())
}
