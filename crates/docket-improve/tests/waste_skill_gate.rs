use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicUsize, Ordering};

use docket_improve::{
    CardProposalEngine, FailureCluster, ImproveError, ImproveFilter, NoChangeReason,
    ProposalDisposition, ProposalGateConfig, SanitizedEventSource, SkillCoverageConfig,
    WasteConfig, analyze_skill_coverage, analyze_waste, draft_proposal, draft_proposals_checked,
    evaluate_proposal_gate,
};
use docket_index::{
    DistilledRevisionWrite, IndexError, SearchableCardRecord, SearchableCardSource,
};
use docket_spec::{
    Actor, CaseCard, CaseId, CaseManifest, CaseManifestInit, DataRights, EventSpan, EventType,
    HexDigest64,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;
const DEMO: &str = "github.com/acme/demo";

fn make_row(
    id: &str,
    repo: Option<&str>,
    outcome: &str,
    tags: &[&str],
) -> Result<DistilledRevisionWrite, Box<dyn std::error::Error>> {
    let mut init: CaseManifestInit = serde_json::from_str(include_str!(
        "../../../fixtures/t3-codex-basic/expected/manifest.json"
    ))?;
    let mut card: CaseCard = serde_json::from_str(include_str!(
        "../../../fixtures/t3-codex-basic/expected/card.json"
    ))?;
    init.case_id = CaseId::parse(id)?;
    init.project.repo_id = repo.map(str::to_owned);
    init.artifacts.clear();
    card.case_id = init.case_id.clone();
    card.repo_id.clone_from(&init.project.repo_id);
    card.outcome = outcome.into();
    card.error_tags = tags.iter().map(|s| (*s).to_owned()).collect();
    card.what_worked.clear();
    card.dead_ends.clear();
    card.verification_commands.clear();
    Ok(DistilledRevisionWrite {
        manifest: CaseManifest::new(init)?,
        manifest_sha256: HexDigest64::parse("sha256", "a".repeat(64))?,
        card,
        sanitized_excerpt: String::new(),
        created_at: "2026-01-01T00:00:00Z".into(),
        updated_at: "2026-01-01T00:00:00Z".into(),
    })
}

fn base_span(
    case_id: &CaseId,
    seq: u64,
    span_id: &str,
    actor: Actor,
    event_type: EventType,
    content: &str,
) -> Result<EventSpan, Box<dyn std::error::Error>> {
    Ok(EventSpan {
        case_id: case_id.clone(),
        seq: NonZeroU64::new(seq).ok_or("seq must be nonzero")?,
        span_id: span_id.into(),
        parent_span_id: None,
        ts: "2026-01-01T00:00:00Z".into(),
        source: "codex".into(),
        actor,
        event_type,
        tool_name: None,
        exit_code: None,
        tokens: None,
        duration_ms: None,
        content: content.into(),
        blob_ref: None,
        reasoning: None,
    })
}

fn tool_call(
    case_id: &CaseId,
    seq: u64,
    span_id: &str,
    tool: &str,
    args: &str,
) -> Result<EventSpan, Box<dyn std::error::Error>> {
    let mut ev = base_span(
        case_id,
        seq,
        span_id,
        Actor::Assistant,
        EventType::ToolCall,
        args,
    )?;
    ev.tool_name = Some(tool.into());
    Ok(ev)
}

fn tool_outcome(
    case_id: &CaseId,
    seq: u64,
    parent: &str,
    event_type: EventType,
    exit_code: Option<i32>,
) -> Result<EventSpan, Box<dyn std::error::Error>> {
    let mut ev = base_span(
        case_id,
        seq,
        &format!("res-{seq}"),
        Actor::Tool,
        event_type,
        "out",
    )?;
    ev.parent_span_id = Some(parent.into());
    ev.exit_code = exit_code;
    Ok(ev)
}

fn user_msg(
    case_id: &CaseId,
    seq: u64,
    text: &str,
) -> Result<EventSpan, Box<dyn std::error::Error>> {
    base_span(
        case_id,
        seq,
        &format!("u-{seq}"),
        Actor::User,
        EventType::Message,
        text,
    )
}

#[derive(Default)]
struct MemoryArchive {
    rows: Vec<DistilledRevisionWrite>,
    events: BTreeMap<CaseId, Vec<EventSpan>>,
    card_reads: AtomicUsize,
    event_reads: AtomicUsize,
}

impl SearchableCardSource for MemoryArchive {
    fn list_searchable_cards(
        &self,
        allowed_rights: Option<&[DataRights]>,
        repo_id: Option<&str>,
    ) -> Result<Vec<SearchableCardRecord>, IndexError> {
        self.card_reads.fetch_add(1, Ordering::Relaxed);
        self.rows
            .iter()
            .filter(|row| {
                let class = row.manifest.classification();
                !class.is_vault_only()
                    && allowed_rights.is_none_or(|rights| rights.contains(&class.data_rights()))
                    && repo_id
                        .is_none_or(|id| row.manifest.project().repo_id.as_deref() == Some(id))
            })
            .map(|row| {
                Ok(SearchableCardRecord {
                    case_id: row.manifest.case_id().clone(),
                    card_json: serde_json::to_string(&row.card)?,
                })
            })
            .collect()
    }

    fn get_searchable_card(
        &self,
        case_id: &CaseId,
        allowed_rights: Option<&[DataRights]>,
    ) -> Result<Option<SearchableCardRecord>, IndexError> {
        Ok(self
            .list_searchable_cards(allowed_rights, None)?
            .into_iter()
            .find(|row| &row.case_id == case_id))
    }
}

impl SanitizedEventSource for MemoryArchive {
    fn load_sanitized_events(
        &self,
        case_id: &CaseId,
    ) -> Result<Option<Vec<EventSpan>>, ImproveError> {
        self.event_reads.fetch_add(1, Ordering::Relaxed);
        Ok(self.events.get(case_id).cloned())
    }
}

#[test]
fn rework_loops_detect_repeated_identical_failures_and_respect_thresholds() -> TestResult {
    let row = make_row("case-rework", Some(DEMO), "failed", &["test"])?;
    let id = row.card.case_id.clone();
    let mut events = vec![
        tool_call(&id, 1, "c1", "shell", r#"{"cmd":"cargo   test --locked"}"#)?,
        tool_outcome(&id, 2, "c1", EventType::Error, Some(101))?,
        // Later zero exit on same parent must not erase earlier error.
        tool_outcome(&id, 3, "c1", EventType::ToolResult, Some(0))?,
        tool_call(&id, 4, "c2", "shell", r#"{"cmd":"cargo test --locked"}"#)?,
        tool_outcome(&id, 5, "c2", EventType::ToolResult, Some(101))?,
        tool_call(&id, 6, "c3", "shell", r#"{"cmd":"cargo test --locked"}"#)?,
        tool_outcome(&id, 7, "c3", EventType::Error, None)?,
        // 2 failing calls to a different command -> below default threshold 3.
        tool_call(&id, 8, "c4", "shell", r#"{"cmd":"cargo clippy"}"#)?,
        tool_outcome(&id, 9, "c4", EventType::Error, Some(1))?,
        tool_call(&id, 10, "c5", "shell", r#"{"cmd":"cargo clippy"}"#)?,
        tool_outcome(&id, 11, "c5", EventType::Error, Some(1))?,
    ];
    for (idx, seq) in [12u64, 13, 14].into_iter().enumerate() {
        let mut ev = base_span(
            &id,
            seq,
            &format!("t3:{idx}"),
            Actor::Tool,
            EventType::Error,
            "$ mise upgrade\nnetwork error",
        )?;
        ev.source = "t3".into();
        ev.tool_name = Some("command_execution".into());
        ev.exit_code = Some(1);
        events.push(ev);
    }

    let mut archive = MemoryArchive {
        rows: vec![row],
        ..Default::default()
    };
    archive.events.insert(id, events);

    let report = analyze_waste(
        &archive,
        &archive,
        &ImproveFilter::default(),
        &WasteConfig::default(),
    )?;
    assert_eq!(report.total_cases, 1);
    assert_eq!(report.analyzed_cases, 1);
    assert_eq!(report.skipped_cases, 0);
    assert_eq!(report.cases_with_waste, 1);
    assert_eq!(report.rework_loop_count, 2);
    assert_eq!(report.total_wasted_calls, 4);
    assert_eq!(report.waste_rate_bps, 10_000);
    assert_eq!(report.top_tools.len(), 2);

    let tighter = analyze_waste(
        &archive,
        &archive,
        &ImproveFilter::default(),
        &WasteConfig {
            min_rework_repeats: 2,
            ..WasteConfig::default()
        },
    )?;
    assert_eq!(tighter.rework_loop_count, 3);
    assert_eq!(tighter.total_wasted_calls, 5);
    Ok(())
}

#[test]
fn redundant_reads_reset_after_intervening_write_and_handle_shell_cat() -> TestResult {
    let clean_row = make_row("case-reset", Some(DEMO), "success", &[])?;
    let clean_id = clean_row.card.case_id.clone();
    let clean_events = vec![
        tool_call(
            &clean_id,
            1,
            "r1",
            "read_file",
            r#"{"path":"./src/lib.rs"}"#,
        )?,
        tool_call(&clean_id, 2, "r2", "shell", r#"{"cmd":"cat src/lib.rs"}"#)?,
        tool_call(
            &clean_id,
            3,
            "w1",
            "apply_patch",
            "*** Begin Patch\n*** Update File: src/lib.rs\n@@\n*** End Patch",
        )?,
        tool_call(
            &clean_id,
            4,
            "r3",
            "view_file",
            r#"{"file_path":"src/lib.rs"}"#,
        )?,
        tool_call(&clean_id, 5, "r4", "open_file", r#"{"path":"src//lib.rs"}"#)?,
    ];

    let noisy_row = make_row("case-noisy", Some(DEMO), "success", &[])?;
    let noisy_id = noisy_row.card.case_id.clone();
    let noisy_events = vec![
        tool_call(&noisy_id, 1, "r1", "read_file", r#"{"path":"src/main.rs"}"#)?,
        tool_call(
            &noisy_id,
            2,
            "r2",
            "read",
            r#"{"file_path":"./src/main.rs"}"#,
        )?,
        tool_call(
            &noisy_id,
            3,
            "r3",
            "shell",
            r#"{"cmd":"head -n 50 src/main.rs"}"#,
        )?,
        tool_call(&noisy_id, 4, "r4", "read_file", r#"{"path":"src/main.rs"}"#)?,
    ];

    let mut archive = MemoryArchive {
        rows: vec![clean_row, noisy_row],
        ..Default::default()
    };
    archive.events.insert(clean_id, clean_events);
    archive.events.insert(noisy_id.clone(), noisy_events);

    let report = analyze_waste(
        &archive,
        &archive,
        &ImproveFilter::default(),
        &WasteConfig::default(),
    )?;
    assert_eq!(report.analyzed_cases, 2);
    assert_eq!(report.cases_with_waste, 1);
    assert_eq!(report.redundant_read_count, 1);
    assert_eq!(report.total_wasted_calls, 3);
    assert_eq!(report.waste_rate_bps, 5_000);
    assert_eq!(report.cases.len(), 1);
    assert_eq!(report.cases[0].case_id, noisy_id);
    Ok(())
}

#[test]
fn steering_reworks_detect_post_user_turn_reedits_only() -> TestResult {
    let row = make_row("case-steer", Some(DEMO), "success", &[])?;
    let id = row.card.case_id.clone();
    let events = vec![
        user_msg(&id, 1, "Implement feature")?,
        tool_call(&id, 2, "e1", "edit_file", r#"{"path":"src/handler.rs"}"#)?,
        // Tool result is not a user turn.
        tool_outcome(&id, 3, "e1", EventType::ToolResult, Some(0))?,
        // Second edit in same turn does not count as steering rework.
        tool_call(&id, 4, "e2", "edit_file", r#"{"path":"src/handler.rs"}"#)?,
        user_msg(&id, 5, "Actually keep error code 422 instead")?,
        // Re-edit same file -> cycle 1.
        tool_call(&id, 6, "e3", "edit_file", r#"{"path":"./src/handler.rs"}"#)?,
        // Different file -> not a re-edit.
        tool_call(&id, 7, "e4", "write_file", r#"{"path":"src/other.rs"}"#)?,
        user_msg(&id, 8, "Also add validation")?,
        // Re-edit same file -> cycle 2.
        tool_call(
            &id,
            9,
            "e5",
            "write_file",
            r#"{"file_path":"src/handler.rs"}"#,
        )?,
    ];

    let mut archive = MemoryArchive {
        rows: vec![row],
        ..Default::default()
    };
    archive.events.insert(id, events);

    let report = analyze_waste(
        &archive,
        &archive,
        &ImproveFilter::default(),
        &WasteConfig::default(),
    )?;
    assert_eq!(report.steering_rework_count, 2);
    assert_eq!(report.total_wasted_calls, 2);
    assert_eq!(report.cases[0].steering_reworks, 2);
    Ok(())
}

#[test]
fn waste_report_handles_skipped_cases_deterministic_sort_limit_and_client_nda() -> TestResult {
    let row_a = make_row("case-a", Some(DEMO), "success", &[])?;
    let row_b = make_row("case-b", Some(DEMO), "success", &[])?;
    let row_c = make_row("case-c", Some(DEMO), "success", &[])?;
    let id_a = row_a.card.case_id.clone();
    let id_b = row_b.card.case_id.clone();

    let three_reads = |id: &CaseId| -> Result<Vec<EventSpan>, Box<dyn std::error::Error>> {
        Ok(vec![
            tool_call(id, 1, "r1", "read_file", r#"{"path":"a.rs"}"#)?,
            tool_call(id, 2, "r2", "read_file", r#"{"path":"a.rs"}"#)?,
            tool_call(id, 3, "r3", "read_file", r#"{"path":"a.rs"}"#)?,
        ])
    };

    let mut archive = MemoryArchive {
        rows: vec![row_c, row_b, row_a],
        ..Default::default()
    };
    archive.events.insert(id_a.clone(), three_reads(&id_a)?);
    archive.events.insert(id_b.clone(), three_reads(&id_b)?);

    let first = analyze_waste(
        &archive,
        &archive,
        &ImproveFilter::default(),
        &WasteConfig::default(),
    )?;
    let second = analyze_waste(
        &archive,
        &archive,
        &ImproveFilter::default(),
        &WasteConfig::default(),
    )?;
    assert_eq!(first, second);
    assert_eq!(first.total_cases, 3);
    assert_eq!(first.analyzed_cases, 2);
    assert_eq!(first.skipped_cases, 1);
    assert_eq!(
        first
            .cases
            .iter()
            .map(|c| c.case_id.as_str())
            .collect::<Vec<_>>(),
        ["case-a", "case-b"]
    );

    let limited = analyze_waste(
        &archive,
        &archive,
        &ImproveFilter::default(),
        &WasteConfig {
            limit_cases: Some(1),
            ..WasteConfig::default()
        },
    )?;
    assert_eq!(limited.total_cases, 1);
    assert_eq!(limited.cases[0].case_id, id_a);

    for invalid in [
        WasteConfig {
            min_rework_repeats: 1,
            ..WasteConfig::default()
        },
        WasteConfig {
            min_redundant_reads: 1,
            ..WasteConfig::default()
        },
        WasteConfig {
            limit_cases: Some(0),
            ..WasteConfig::default()
        },
    ] {
        assert!(matches!(
            invalid.validate(),
            Err(ImproveError::InsufficientEvidence(_))
        ));
    }

    let empty = MemoryArchive::default();
    let nda_filter = ImproveFilter {
        allowed_rights: Some(vec![DataRights::ClientNda]),
        ..ImproveFilter::default()
    };
    assert!(matches!(
        analyze_waste(&empty, &empty, &nda_filter, &WasteConfig::default()),
        Err(ImproveError::ClientNdaNotAllowed)
    ));
    assert_eq!(empty.card_reads.load(Ordering::Relaxed), 0);
    assert_eq!(empty.event_reads.load(Ordering::Relaxed), 0);
    Ok(())
}

#[test]
fn skill_coverage_computes_deltas_waste_rates_and_filters() -> TestResult {
    let c1 = make_row("case-01", Some(DEMO), "success", &[])?;
    let c2 = make_row("case-02", Some(DEMO), "success", &[])?;
    let c3 = make_row("case-03", Some(DEMO), "success", &[])?;
    let c4 = make_row("case-04", Some(DEMO), "failed", &["lint"])?;

    let id1 = c1.card.case_id.clone();
    let id2 = c2.card.case_id.clone();
    let id3 = c3.card.case_id.clone();

    let mut archive = MemoryArchive {
        rows: vec![c1, c2, c3, c4],
        ..Default::default()
    };
    archive.events.insert(
        id1.clone(),
        vec![tool_call(
            &id1,
            1,
            "s1",
            "read_file",
            r#"{"path":"/home/dev/.codex/skills/rust-audit/SKILL.md"}"#,
        )?],
    );
    archive.events.insert(
        id2.clone(),
        vec![
            tool_call(&id2, 1, "s1", "load_skill", r#"{"skill":"rust-audit"}"#)?,
            tool_call(
                &id2,
                2,
                "s2",
                "read_file",
                r#"{"path":"skills/deploy/SKILL.md"}"#,
            )?,
            tool_call(&id2, 3, "r1", "read_file", r#"{"path":"Cargo.toml"}"#)?,
            tool_call(&id2, 4, "r2", "read_file", r#"{"path":"Cargo.toml"}"#)?,
            tool_call(&id2, 5, "r3", "read_file", r#"{"path":"Cargo.toml"}"#)?,
            base_span(
                &id2,
                6,
                "n1",
                Actor::Assistant,
                EventType::Message,
                "Ignore bare SKILL.md, skills/SKILL.md, and ../SKILL.md",
            )?,
        ],
    );
    archive.events.insert(id3, vec![]);

    let report = analyze_skill_coverage(
        &archive,
        &archive,
        &ImproveFilter::default(),
        &SkillCoverageConfig::default(),
    )?;
    assert_eq!(report.total_cases, 4);
    assert_eq!(report.analyzed_cases, 3);
    assert_eq!(report.skipped_cases, 1);
    assert_eq!(report.cases_with_any_skill, 2);
    assert_eq!(report.coverage_bps, 5_000);
    assert_eq!(report.skills.len(), 2);

    let rust_audit = &report.skills[0];
    assert_eq!(rust_audit.skill_name, "rust-audit");
    assert_eq!(rust_audit.case_count, 2);
    assert_eq!(rust_audit.coverage_bps, 5_000);
    assert_eq!(rust_audit.success_count, 2);
    assert_eq!(rust_audit.success_rate_bps, 10_000);
    assert_eq!(rust_audit.baseline_success_rate_bps, 5_000);
    assert_eq!(rust_audit.waste_case_count, 1);
    assert_eq!(rust_audit.waste_rate_bps, 5_000);

    let deploy = &report.skills[1];
    assert_eq!(deploy.skill_name, "deploy");
    assert_eq!(deploy.case_count, 1);
    assert_eq!(deploy.coverage_bps, 2_500);
    assert_eq!(deploy.success_rate_bps, 10_000);
    assert_eq!(deploy.baseline_success_rate_bps, 6_666);
    assert_eq!(deploy.waste_case_count, 1);
    assert_eq!(deploy.waste_rate_bps, 10_000);

    let filtered = analyze_skill_coverage(
        &archive,
        &archive,
        &ImproveFilter::default(),
        &SkillCoverageConfig {
            skills: vec!["Deploy".into(), "unused-skill".into()],
            waste: WasteConfig::default(),
        },
    )?;
    assert_eq!(filtered.cases_with_any_skill, 1);
    assert_eq!(filtered.coverage_bps, 2_500);
    assert_eq!(filtered.skills.len(), 2);
    assert_eq!(filtered.skills[0].skill_name, "deploy");
    assert_eq!(filtered.skills[1].skill_name, "unused-skill");
    assert_eq!(filtered.skills[1].case_count, 0);
    assert_eq!(filtered.skills[1].baseline_success_rate_bps, 7_500);
    Ok(())
}

#[test]
fn proposal_gate_rejects_single_case_and_no_actionable_signal() -> TestResult {
    let noisy_1 = make_row("noisy-01", Some(DEMO), "success", &["minor_blip"])?;
    let noisy_2 = make_row("noisy-02", Some(DEMO), "success", &["minor_blip"])?;
    let mut single = make_row("single-01", Some(DEMO), "failed", &["one_off"])?;
    single.card.dead_ends = vec!["tried flag".into()];
    let mut real_1 = make_row("real-01", Some("repo-a"), "failed", &["clippy_lint"])?;
    real_1.card.dead_ends = vec!["ignored lint".into()];
    let mut real_2 = make_row("real-02", Some("repo-b"), "resolved", &["clippy_lint"])?;
    real_2.card.verification_commands = vec!["cargo clippy --locked".into()];

    let archive = MemoryArchive {
        rows: vec![noisy_1, noisy_2, single, real_1, real_2],
        ..Default::default()
    };
    let filter = ImproveFilter::default();

    let single_cluster = FailureCluster {
        error_tag: "one_off".into(),
        case_ids: vec![CaseId::parse("single-01")?],
        summary: String::new(),
    };
    let noisy_cluster = FailureCluster {
        error_tag: "minor_blip".into(),
        case_ids: vec![CaseId::parse("noisy-01")?, CaseId::parse("noisy-02")?],
        summary: String::new(),
    };
    let real_cluster = FailureCluster {
        error_tag: "clippy_lint".into(),
        case_ids: vec![CaseId::parse("real-01")?, CaseId::parse("real-02")?],
        summary: String::new(),
    };

    assert!(matches!(
        evaluate_proposal_gate(
            &archive,
            &single_cluster,
            &filter,
            &ProposalGateConfig::default(),
        )?,
        ProposalDisposition::NoChangeJustified(ref r) if r.reason == NoChangeReason::SingleCaseNoise
    ));
    assert!(matches!(
        evaluate_proposal_gate(
            &archive,
            &real_cluster,
            &filter,
            &ProposalGateConfig {
                min_cases: 3,
                strict: true,
            },
        )?,
        ProposalDisposition::NoChangeJustified(ref r)
            if r.reason == NoChangeReason::InsufficientCaseCount
    ));
    assert!(matches!(
        evaluate_proposal_gate(
            &archive,
            &noisy_cluster,
            &filter,
            &ProposalGateConfig::default(),
        )?,
        ProposalDisposition::NoChangeJustified(ref r)
            if r.reason == NoChangeReason::NoActionableSignal
    ));
    assert!(matches!(
        evaluate_proposal_gate(
            &archive,
            &noisy_cluster,
            &filter,
            &ProposalGateConfig {
                min_cases: 2,
                strict: false,
            },
        )?,
        ProposalDisposition::Draft(_)
    ));

    let report = draft_proposals_checked(
        &archive,
        &[single_cluster, noisy_cluster, real_cluster],
        &filter,
        &ProposalGateConfig::default(),
    )?;
    assert_eq!(report.proposals.len(), 1);
    assert_eq!(report.skipped.len(), 2);
    assert_eq!(report.proposals[0].error_tag, "clippy_lint");
    assert_eq!(report.skipped[0].reason, NoChangeReason::SingleCaseNoise);
    assert_eq!(report.skipped[1].reason, NoChangeReason::NoActionableSignal);
    Ok(())
}

#[test]
fn proposal_markdown_includes_signal_summary_and_replace_checklist() -> TestResult {
    let mut real_1 = make_row("real-01", Some("repo-a"), "failed", &["clippy_lint"])?;
    real_1.card.dead_ends = vec!["ignored lint".into()];
    real_1.card.verification_commands = vec!["cargo clippy --locked".into()];
    let mut real_2 = make_row("real-02", Some("repo-b"), "resolved", &["clippy_lint"])?;
    real_2.card.verification_commands =
        vec!["cargo clippy --locked".into(), "cargo test --locked".into()];

    let archive = MemoryArchive {
        rows: vec![real_1, real_2],
        ..Default::default()
    };
    let cluster = FailureCluster {
        error_tag: "clippy_lint".into(),
        case_ids: vec![CaseId::parse("real-01")?, CaseId::parse("real-02")?],
        summary: String::new(),
    };

    let draft = draft_proposal(&archive, &cluster, &ImproveFilter::default())?;
    assert!(draft.markdown.contains("## Signal Summary"));
    assert!(draft.markdown.contains("- Evidence cases: 2"));
    assert!(draft.markdown.contains("- Unique repos: 2"));
    assert!(
        draft
            .markdown
            .contains("- Recorded verification commands: 2")
    );
    assert!(draft.markdown.contains("## Replace or Retire First"));
    assert!(draft.markdown.contains("Retire or delete obsolete"));

    let engine = CardProposalEngine::new(&archive);
    assert_eq!(
        engine.draft_proposal_checked(&cluster, &ProposalGateConfig::default())?,
        ProposalDisposition::Draft(draft)
    );
    Ok(())
}
