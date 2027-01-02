use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicUsize, Ordering};

use docket_improve::{
    CardProposalEngine, FailureCluster, ImproveError, ImproveFilter, NoChangeReason,
    ProposalDisposition, ProposalGateConfig, SanitizedEventSource, SkillCoverageConfig,
    WasteConfig, analyze_case_waste, analyze_skill_coverage, analyze_waste, detect_case_skills,
    draft_proposal, draft_proposals_checked, evaluate_proposal_gate,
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

#[test]
fn duplicate_span_id_and_orphan_parent_errors_do_not_create_phantom_calls() -> TestResult {
    let row = make_row("case-dup-span", Some(DEMO), "failed", &[])?;
    let id = row.card.case_id.clone();

    let mut dup_err_1 = base_span(&id, 3, "e1", Actor::Tool, EventType::Error, "err msg")?;
    dup_err_1.parent_span_id = Some("dup-1".into());
    dup_err_1.tool_name = Some("shell".into());
    let mut dup_err_2 = base_span(&id, 4, "e2", Actor::Tool, EventType::Error, "err msg")?;
    dup_err_2.parent_span_id = Some("dup-1".into());
    dup_err_2.tool_name = Some("shell".into());
    let mut dup_err_3 = base_span(&id, 5, "e3", Actor::Tool, EventType::Error, "err msg")?;
    dup_err_3.parent_span_id = Some("dup-1".into());
    dup_err_3.tool_name = Some("shell".into());

    let mut orphan_err_1 = base_span(
        &id,
        6,
        "e4",
        Actor::Tool,
        EventType::Error,
        "Permission denied",
    )?;
    orphan_err_1.parent_span_id = Some("missing-parent".into());
    orphan_err_1.tool_name = Some("read_file".into());
    let mut orphan_err_2 = base_span(
        &id,
        7,
        "e5",
        Actor::Tool,
        EventType::Error,
        "Permission denied",
    )?;
    orphan_err_2.parent_span_id = Some("missing-parent".into());
    orphan_err_2.tool_name = Some("read_file".into());
    let mut orphan_err_3 = base_span(
        &id,
        8,
        "e6",
        Actor::Tool,
        EventType::Error,
        "Permission denied",
    )?;
    orphan_err_3.parent_span_id = Some("missing-parent".into());
    orphan_err_3.tool_name = Some("read_file".into());

    let events = vec![
        // Two ToolCalls with colliding span_id "dup-1" poison indices["dup-1"] = None.
        tool_call(&id, 1, "dup-1", "shell", r#"{"cmd":"cargo check"}"#)?,
        tool_call(&id, 2, "dup-1", "shell", r#"{"cmd":"cargo check"}"#)?,
        // Outcomes pointing at the poisoned or missing parent_span_id must NOT fall through
        // into standalone ResolvedCalls.
        dup_err_1,
        dup_err_2,
        dup_err_3,
        orphan_err_1,
        orphan_err_2,
        orphan_err_3,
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
    assert_eq!(report.rework_loop_count, 0);
    assert_eq!(report.redundant_read_count, 0);
    assert_eq!(report.steering_rework_count, 0);
    assert_eq!(report.total_wasted_calls, 0);
    Ok(())
}

#[test]
fn shell_tokenizer_handles_quotes_fd_dups_null_devices_and_benign_read_redirects() -> TestResult {
    let row = make_row("case-shell-tok", Some(DEMO), "success", &[])?;
    let id = row.card.case_id.clone();
    let events = vec![
        user_msg(&id, 1, "Run checks")?,
        // Benign commands containing '>' inside quotes, FD duplications, or null/device sinks.
        tool_call(&id, 2, "s1", "shell", r#"{"cmd":"echo err >&2"}"#)?,
        tool_call(&id, 3, "s2", "shell", r#"{"cmd":"cargo test >/dev/null"}"#)?,
        tool_call(
            &id,
            4,
            "s3",
            "shell",
            r#"{"cmd":"python3 -c 'print(x > 0)'"}"#,
        )?,
        tool_call(
            &id,
            5,
            "s4",
            "shell",
            r#"{"cmd":"jq 'select(.n > 0)' f.json"}"#,
        )?,
        tool_call(&id, 6, "s5", "shell", r#"{"cmd":"cargo test 2>&1"}"#)?,
        tool_call(&id, 7, "s6", "shell", r#"{"cmd":"echo done > NUL"}"#)?,
        user_msg(&id, 8, "Run them again")?,
        // Repeating the same benign commands after a User turn must NOT trigger steering_reworks.
        tool_call(&id, 9, "s7", "shell", r#"{"cmd":"echo err >&2"}"#)?,
        tool_call(&id, 10, "s8", "shell", r#"{"cmd":"cargo test >/dev/null"}"#)?,
        tool_call(
            &id,
            11,
            "s9",
            "shell",
            r#"{"cmd":"python3 -c 'print(x > 0)'"}"#,
        )?,
        tool_call(
            &id,
            12,
            "s10",
            "shell",
            r#"{"cmd":"jq 'select(.n > 0)' f.json"}"#,
        )?,
        tool_call(&id, 13, "s11", "shell", r#"{"cmd":"cargo test 2>&1"}"#)?,
        tool_call(&id, 14, "s12", "shell", r#"{"cmd":"echo done > NUL"}"#)?,
        tool_call(
            &id,
            15,
            "s13",
            "shell",
            r#"{"cmd":"echo hi | tee /dev/null"}"#,
        )?,
        // Benign stderr/null redirect on cat DOES count as reading src/lib.rs -> 3x = 1 redundant read.
        tool_call(
            &id,
            16,
            "r1",
            "shell",
            r#"{"cmd":"cat src/lib.rs 2>/dev/null"}"#,
        )?,
        tool_call(
            &id,
            17,
            "r2",
            "shell",
            r#"{"cmd":"bash -lc 'cat src/lib.rs 2>/dev/null'"}"#,
        )?,
        tool_call(&id, 18, "r3", "shell", r#"{"cmd":"cat src/lib.rs 2>&1"}"#)?,
        // Actual file output redirect (including trailing redirect after bash -c) is NOT a read.
        tool_call(
            &id,
            19,
            "w1",
            "shell",
            r#"{"cmd":"cat src/other.rs > out.rs"}"#,
        )?,
        tool_call(
            &id,
            20,
            "w2",
            "shell",
            r#"{"cmd":"bash -c 'cat src/other.rs' > out.rs"}"#,
        )?,
        tool_call(
            &id,
            21,
            "w3",
            "shell",
            r#"{"cmd":"cat src/other.rs > out.rs"}"#,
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
    assert_eq!(report.steering_rework_count, 0);
    assert_eq!(report.redundant_read_count, 1);
    assert_eq!(report.total_wasted_calls, 2);
    Ok(())
}

#[test]
fn t3_file_change_resets_read_runs_and_tracks_steering_reworks() -> TestResult {
    let row = make_row("case-t3-fc", Some(DEMO), "success", &[])?;
    let id = row.card.case_id.clone();
    let events = vec![
        user_msg(&id, 1, "Update lib")?,
        tool_call(&id, 2, "r1", "read_file", r#"{"path":"src/lib.rs"}"#)?,
        tool_call(&id, 3, "r2", "read_file", r#"{"path":"src/lib.rs"}"#)?,
        // T3 native file_change must reset the read run on src/lib.rs and record edit epoch 1.
        tool_call(
            &id,
            4,
            "fc1",
            "file_change",
            r#"{"title":"edit","changes":[{"path":"src/lib.rs"}]}"#,
        )?,
        tool_call(&id, 5, "r3", "read_file", r#"{"path":"src/lib.rs"}"#)?,
        tool_call(&id, 6, "r4", "read_file", r#"{"path":"src/lib.rs"}"#)?,
        user_msg(&id, 7, "Adjust return type")?,
        // Re-editing src/lib.rs via file_change after User turn triggers 1 steering rework.
        tool_call(
            &id,
            8,
            "fc2",
            "file_change",
            r#"{"title":"edit again","changes":[{"path":"./src/lib.rs"}]}"#,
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
    assert_eq!(report.redundant_read_count, 0);
    assert_eq!(report.steering_rework_count, 1);
    assert_eq!(report.total_wasted_calls, 1);
    Ok(())
}

#[test]
fn failed_write_calls_do_not_reset_read_runs_or_trigger_steering_reworks() -> TestResult {
    let row = make_row("case-failed-write", Some(DEMO), "failed", &[])?;
    let id = row.card.case_id.clone();
    let events = vec![
        user_msg(&id, 1, "Edit file")?,
        tool_call(&id, 2, "r1", "read_file", r#"{"path":"src/lib.rs"}"#)?,
        tool_call(&id, 3, "r2", "read_file", r#"{"path":"src/lib.rs"}"#)?,
        // Failed edit must NOT reset read_runs or record last_edit_epoch.
        tool_call(&id, 4, "w1", "edit_file", r#"{"path":"src/lib.rs"}"#)?,
        tool_outcome(&id, 5, "w1", EventType::Error, Some(1))?,
        // Third read completes a 3-read redundant run!
        tool_call(&id, 6, "r3", "read_file", r#"{"path":"src/lib.rs"}"#)?,
        // Real successful edit on src/app.rs in turn 1.
        tool_call(&id, 7, "w2", "edit_file", r#"{"path":"src/app.rs"}"#)?,
        tool_outcome(&id, 8, "w2", EventType::ToolResult, Some(0))?,
        user_msg(&id, 9, "Please revise")?,
        // Failed re-edit on src/app.rs must NOT count as a steering rework.
        tool_call(&id, 10, "w3", "edit_file", r#"{"path":"src/app.rs"}"#)?,
        tool_outcome(&id, 11, "w3", EventType::Error, Some(1))?,
        // First successful edit on src/lib.rs after failed w1 must NOT count as a steering rework.
        tool_call(&id, 12, "w4", "edit_file", r#"{"path":"src/lib.rs"}"#)?,
        tool_outcome(&id, 13, "w4", EventType::ToolResult, Some(0))?,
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
    assert_eq!(report.redundant_read_count, 1);
    assert_eq!(report.steering_rework_count, 0);
    assert_eq!(report.rework_loop_count, 0);
    assert_eq!(report.total_wasted_calls, 2);
    Ok(())
}

#[test]
fn skill_coverage_handles_windows_json_escaped_paths_and_ignores_json_literals() -> TestResult {
    let row = make_row("case-win-skill", Some(DEMO), "success", &[])?;
    let id = row.card.case_id.clone();
    let events = vec![
        tool_call(
            &id,
            1,
            "s1",
            "read_file",
            r#"{"path":"C:\\skills\\rust-audit\\SKILL.md"}"#,
        )?,
        tool_call(
            &id,
            2,
            "s2",
            "read_file",
            r#"{"path":"C:\\\\skills\\\\win-double\\\\SKILL.md"}"#,
        )?,
        // Non-string/non-object JSON literals on skill tool calls must be ignored.
        tool_call(&id, 3, "l1", "load_skill", "null")?,
        tool_call(&id, 4, "l2", "load_skill", "true")?,
        tool_call(&id, 5, "l3", "load_skill", "false")?,
        tool_call(&id, 6, "l4", "load_skill", "0")?,
        tool_call(&id, 7, "l5", "load_skill", "{}")?,
    ];

    let mut archive = MemoryArchive {
        rows: vec![row],
        ..Default::default()
    };
    archive.events.insert(id, events);

    let report = analyze_skill_coverage(
        &archive,
        &archive,
        &ImproveFilter::default(),
        &SkillCoverageConfig::default(),
    )?;
    let names: Vec<&str> = report
        .skills
        .iter()
        .map(|row| row.skill_name.as_str())
        .collect();
    assert_eq!(names, vec!["rust-audit", "win-double"]);
    Ok(())
}

#[test]
fn paginated_disjoint_reads_are_not_redundant() -> TestResult {
    let row = make_row("case-paginated-disjoint", Some(DEMO), "success", &[])?;
    let id = row.card.case_id.clone();
    let specs: &[(&str, &str)] = &[
        ("shell", r#"{"cmd":"sed -n '1,100p' src/lib.rs"}"#),
        ("shell", r#"{"cmd":"sed -n '101,200p' src/lib.rs"}"#),
        ("shell", r#"{"cmd":"sed -n '201,300p' src/lib.rs"}"#),
        ("shell", r#"{"cmd":"nl -ba src/big.rs | sed -n '1,80p'"}"#),
        ("shell", r#"{"cmd":"nl -ba src/big.rs | sed -n '81,160p'"}"#),
        (
            "shell",
            r#"{"cmd":"nl -ba src/big.rs | sed -n '161,240p'"}"#,
        ),
        (
            "read_file",
            r#"{"Path":"src/a.rs","StartLine":1,"EndLine":100}"#,
        ),
        (
            "read_file",
            r#"{"Path":"src/a.rs","StartLine":101,"EndLine":200}"#,
        ),
        (
            "read_file",
            r#"{"Path":"src/a.rs","StartLine":201,"EndLine":300}"#,
        ),
        ("read_file", r#"{"path":"src/b.rs","offset":0,"limit":50}"#),
        ("read_file", r#"{"path":"src/b.rs","offset":50,"limit":50}"#),
        (
            "read_file",
            r#"{"path":"src/b.rs","offset":100,"limit":50}"#,
        ),
        ("read_file", r#"{"path":"src/c.rs","view_range":[1,40]}"#),
        ("read_file", r#"{"path":"src/c.rs","view_range":[41,80]}"#),
        ("read_file", r#"{"path":"src/c.rs","view_range":[81,120]}"#),
        ("read_file", r#"{"Path":"src/d.rs","ByteOffset":0}"#),
        ("read_file", r#"{"Path":"src/d.rs","ByteOffset":46080}"#),
        ("read_file", r#"{"Path":"src/d.rs","ByteOffset":92160}"#),
        ("shell", r#"{"cmd":"head -n 40 src/e.rs"}"#),
        ("shell", r#"{"cmd":"tail -n 40 src/e.rs"}"#),
        ("shell", r#"{"cmd":"cat src/e.rs | rg foo"}"#),
        ("shell", r#"{"cmd":"cat src/e.rs | rg bar"}"#),
        ("shell", r#"{"cmd":"cat src/reset.rs"}"#),
        ("shell", r#"{"cmd":"cat src/reset.rs"}"#),
        ("edit_file", r#"{"path":"src/reset.rs"}"#),
        ("shell", r#"{"cmd":"cat src/reset.rs"}"#),
        ("shell", r#"{"cmd":"cat src/reset.rs"}"#),
    ];
    let mut events = Vec::with_capacity(specs.len());
    for (idx, (tool, args)) in specs.iter().enumerate() {
        let seq = u64::try_from(idx + 1)?;
        events.push(tool_call(&id, seq, &format!("p{seq}"), tool, args)?);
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
    assert_eq!(report.redundant_read_count, 0);
    assert_eq!(report.total_wasted_calls, 0);
    assert_eq!(report.rework_loop_count, 0);
    assert_eq!(report.steering_rework_count, 0);
    Ok(())
}

#[test]
fn overlapping_whole_tail_and_filtered_reads_remain_redundant() -> TestResult {
    let row = make_row("case-paginated-overlap", Some(DEMO), "success", &[])?;
    let id = row.card.case_id.clone();
    let specs: &[(&str, &str)] = &[
        // Overlapping slices on src/overlap.rs -> 1 redundant read (2 wasted calls).
        (
            "read_file",
            r#"{"path":"src/overlap.rs","start_line":1,"end_line":100}"#,
        ),
        (
            "read_file",
            r#"{"path":"src/overlap.rs","start_line":90,"end_line":150}"#,
        ),
        (
            "read_file",
            r#"{"path":"src/overlap.rs","start_line":140,"end_line":200}"#,
        ),
        // Whole file followed by 2 slices on src/whole.rs -> 1 redundant read (2 wasted calls).
        ("shell", r#"{"cmd":"cat src/whole.rs"}"#),
        ("shell", r#"{"cmd":"sed -n '1,20p' src/whole.rs"}"#),
        ("shell", r#"{"cmd":"sed -n '21,40p' src/whole.rs"}"#),
        // Repeated tail reads on src/tail.log -> 1 redundant read (2 wasted calls).
        ("shell", r#"{"cmd":"tail -n 20 src/tail.log"}"#),
        ("shell", r#"{"cmd":"tail -n 50 src/tail.log"}"#),
        ("shell", r#"{"cmd":"tail -n 100 src/tail.log"}"#),
        // Repeated identical pipe filter on src/pipe.log -> 1 redundant read (2 wasted calls).
        ("shell", r#"{"cmd":"cat src/pipe.log | rg ERROR"}"#),
        ("shell", r#"{"cmd":"cat src/pipe.log | rg ERROR"}"#),
        ("shell", r#"{"cmd":"cat src/pipe.log | rg ERROR"}"#),
    ];
    let mut events = Vec::with_capacity(specs.len());
    for (idx, (tool, args)) in specs.iter().enumerate() {
        let seq = u64::try_from(idx + 1)?;
        events.push(tool_call(&id, seq, &format!("o{seq}"), tool, args)?);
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
    assert_eq!(report.redundant_read_count, 4);
    assert_eq!(report.total_wasted_calls, 8);
    assert_eq!(report.rework_loop_count, 0);
    assert_eq!(report.steering_rework_count, 0);
    Ok(())
}

#[test]
fn shell_read_parser_ignores_non_files_compound_commands_and_resolves_cd_and_relative_resets()
-> TestResult {
    let row = make_row("case-shell-hardening", Some(DEMO), "success", &[])?;
    let id = row.card.case_id.clone();
    let specs: &[(&str, &str)] = &[
        // sed without a file argument (stdin filter) must NOT treat the script as a file path.
        ("shell", r#"{"cmd":"sed -n '1,80p'"}"#),
        ("shell", r#"{"cmd":"sed -n '1,80p'"}"#),
        ("shell", r#"{"cmd":"sed -n '1,80p'"}"#),
        // Shell variables / globs must NOT collide as literal file paths.
        ("shell", r#"{"cmd":"sed -n '1,80p' \"$f\""}"#),
        ("shell", r#"{"cmd":"sed -n '1,80p' \"$f\""}"#),
        ("shell", r#"{"cmd":"sed -n '1,80p' \"$f\""}"#),
        // Compound build/test + log tail commands are NOT pure file-read calls.
        ("shell", r#"{"cmd":"cargo test && tail -n 20 out.log"}"#),
        ("shell", r#"{"cmd":"cargo test && tail -n 20 out.log"}"#),
        ("shell", r#"{"cmd":"cargo test && tail -n 20 out.log"}"#),
        // Different `cd` directories resolve relative paths distinctly.
        (
            "shell",
            r#"{"cmd":"cd /repo-a && sed -n '1,80p' Cargo.toml"}"#,
        ),
        (
            "shell",
            r#"{"cmd":"cd /repo-b && sed -n '1,80p' Cargo.toml"}"#,
        ),
        (
            "shell",
            r#"{"cmd":"cd /repo-c && sed -n '1,80p' Cargo.toml"}"#,
        ),
        // Absolute write resets relative reads of the same file.
        ("shell", r#"{"cmd":"cat src/lib.rs"}"#),
        ("shell", r#"{"cmd":"cat src/lib.rs"}"#),
        ("edit_file", r#"{"Path":"/repo/src/lib.rs"}"#),
        ("shell", r#"{"cmd":"cat src/lib.rs"}"#),
        ("shell", r#"{"cmd":"cat src/lib.rs"}"#),
        // Repeated identical read under the same `cd` directory IS detected (1 redundant read).
        (
            "shell",
            r#"{"cmd":"cd /repo-a && sed -n '1,40p' src/dup.rs"}"#,
        ),
        (
            "shell",
            r#"{"cmd":"cd /repo-a && sed -n '1,40p' src/dup.rs"}"#,
        ),
        (
            "shell",
            r#"{"cmd":"cd /repo-a && sed -n '1,40p' src/dup.rs"}"#,
        ),
    ];
    let mut events = Vec::with_capacity(specs.len());
    for (idx, (tool, args)) in specs.iter().enumerate() {
        let seq = u64::try_from(idx + 1)?;
        events.push(tool_call(&id, seq, &format!("h{seq}"), tool, args)?);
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
    assert_eq!(report.redundant_read_count, 1);
    assert_eq!(report.total_wasted_calls, 2);
    Ok(())
}

#[test]
fn skill_coverage_ignores_passive_mentions_and_only_counts_invocations_and_reads() -> TestResult {
    let mut row_with_events = make_row("case-skill-precision", Some(DEMO), "success", &[])?;
    row_with_events.card.title = "Investigate /skills/fake-from-card-title/SKILL.md".into();
    row_with_events.card.goal = "Check skills/fake-from-card-goal/SKILL.md".into();
    row_with_events.card.what_worked = vec!["Read /skills/fake-from-worked/SKILL.md".into()];
    row_with_events.card.dead_ends = vec!["Skipped /skills/fake-from-deadend/SKILL.md".into()];

    let mut row_without_events = make_row("case-skill-no-events", Some(DEMO), "success", &[])?;
    row_without_events.card.goal = "Only prose mentions /skills/fake-no-events/SKILL.md".into();

    let id = row_with_events.card.case_id.clone();
    let mut inline_t3 = base_span(
        &id,
        10,
        "t3-cmd",
        Actor::Tool,
        EventType::ToolResult,
        "$ cat .agents/skills/real-t3/SKILL.md",
    )?;
    inline_t3.source = "t3".into();
    inline_t3.tool_name = Some("command_execution".into());

    let mut passive_result = base_span(
        &id,
        2,
        "res-1",
        Actor::Tool,
        EventType::ToolResult,
        "found /skills/fake-from-result/SKILL.md in tree listing",
    )?;
    passive_result.tool_name = Some("read_file".into());

    let events = vec![
        user_msg(&id, 1, "Please inspect /skills/fake-from-user/SKILL.md")?,
        passive_result,
        base_span(
            &id,
            3,
            "asst-1",
            Actor::Assistant,
            EventType::Message,
            "Available skills include /skills/fake-from-assistant/SKILL.md",
        )?,
        base_span(
            &id,
            4,
            "err-1",
            Actor::Tool,
            EventType::Error,
            "ENOENT /skills/fake-from-error/SKILL.md",
        )?,
        // Editing a skill file is NOT loading/invoking it.
        tool_call(
            &id,
            5,
            "ed-1",
            "edit_file",
            r#"{"path":"/repo/skills/edited-not-read/SKILL.md"}"#,
        )?,
        // Actual reads and invocations MUST be counted.
        tool_call(
            &id,
            6,
            "rd-1",
            "read_file",
            r#"{"Path":"/Users/me/.gemini/skills/real-read/SKILL.md"}"#,
        )?,
        tool_call(
            &id,
            7,
            "sh-1",
            "shell",
            r#"{"cmd":"sed -n '1,40p' ~/.gemini/skills/real-sed/SKILL.md"}"#,
        )?,
        tool_call(
            &id,
            8,
            "sk-1",
            "load_skill",
            r#"{"path":"/Users/me/.agents/skills/real-tool/SKILL.md"}"#,
        )?,
        inline_t3,
    ];

    let mut archive = MemoryArchive {
        rows: vec![row_with_events, row_without_events],
        ..Default::default()
    };
    archive.events.insert(id, events);

    let report = analyze_skill_coverage(
        &archive,
        &archive,
        &ImproveFilter::default(),
        &SkillCoverageConfig::default(),
    )?;
    assert_eq!(report.total_cases, 2);
    assert_eq!(report.analyzed_cases, 1);
    assert_eq!(report.skipped_cases, 1);
    assert_eq!(report.cases_with_any_skill, 1);
    let names: Vec<&str> = report
        .skills
        .iter()
        .map(|row| row.skill_name.as_str())
        .collect();
    assert_eq!(names, vec!["real-read", "real-sed", "real-t3", "real-tool"]);
    Ok(())
}

// Strict v0.4.0 client wire contracts (`deny_unknown_fields` catches unintended schema drift).
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyToolWasteSummary {
    tool_name: String,
    rework_loops: usize,
    redundant_reads: usize,
    steering_reworks: usize,
    wasted_calls: usize,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyCaseWasteSummary {
    case_id: String,
    repo_id: Option<String>,
    rework_loops: usize,
    redundant_reads: usize,
    steering_reworks: usize,
    total_wasted_calls: usize,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyWasteReport {
    total_cases: usize,
    analyzed_cases: usize,
    skipped_cases: usize,
    cases_with_waste: usize,
    rework_loop_count: usize,
    redundant_read_count: usize,
    steering_rework_count: usize,
    total_wasted_calls: usize,
    waste_rate_bps: u32,
    top_tools: Vec<LegacyToolWasteSummary>,
    cases: Vec<LegacyCaseWasteSummary>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacySkillCoverageRow {
    skill_name: String,
    case_count: usize,
    coverage_bps: u32,
    success_count: usize,
    success_rate_bps: u32,
    baseline_success_rate_bps: u32,
    waste_case_count: usize,
    waste_rate_bps: u32,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacySkillCoverageReport {
    total_cases: usize,
    analyzed_cases: usize,
    skipped_cases: usize,
    cases_with_any_skill: usize,
    coverage_bps: u32,
    skills: Vec<LegacySkillCoverageRow>,
}

const FROZEN_V040_CARD_JSON: &str = r#"{
    "case_id": "2026-12-31_codex_deadbeef",
    "title": "Frozen v0.4.0 case mentioning /skills/stale-prose/SKILL.md",
    "repo_id": "github.com/acme/demo",
    "stack": ["rust"],
    "goal": "Fix build",
    "outcome": "success",
    "what_worked": ["Checked build"],
    "dead_ends": [],
    "error_tags": ["build"],
    "verification_commands": ["cargo test"],
    "metrics": {
        "event_count": 4,
        "tool_calls": 4,
        "duration_sec": 12,
        "models": ["gpt-5"]
    }
}"#;

const FROZEN_V040_EVENTS_JSON: &str = r#"[
    {
        "case_id": "2026-12-31_codex_deadbeef",
        "seq": 1,
        "span_id": "s1",
        "ts": "2026-12-31T10:00:00Z",
        "source": "codex",
        "actor": "assistant",
        "type": "tool_call",
        "tool_name": "read_file",
        "content": "{\"path\":\"/home/user/.agents/skills/rust-audit/SKILL.md\",\"start_line\":1,\"end_line\":50}"
    },
    {
        "case_id": "2026-12-31_codex_deadbeef",
        "seq": 2,
        "span_id": "s2",
        "ts": "2026-12-31T10:00:01Z",
        "source": "codex",
        "actor": "assistant",
        "type": "tool_call",
        "tool_name": "read_file",
        "content": "{\"path\":\"src/main.rs\",\"start_line\":1,\"end_line\":50}"
    },
    {
        "case_id": "2026-12-31_codex_deadbeef",
        "seq": 3,
        "span_id": "s3",
        "ts": "2026-12-31T10:00:02Z",
        "source": "codex",
        "actor": "assistant",
        "type": "tool_call",
        "tool_name": "read_file",
        "content": "{\"path\":\"src/main.rs\",\"start_line\":51,\"end_line\":100}"
    },
    {
        "case_id": "2026-12-31_codex_deadbeef",
        "seq": 4,
        "span_id": "s4",
        "ts": "2026-12-31T10:00:03Z",
        "source": "codex",
        "actor": "assistant",
        "type": "tool_call",
        "tool_name": "read_file",
        "content": "{\"path\":\"src/main.rs\",\"start_line\":101,\"end_line\":150}"
    }
]"#;

#[test]
fn v040_frozen_fixtures_and_strict_old_client_contracts_remain_compatible() -> TestResult {
    let card: CaseCard = serde_json::from_str(FROZEN_V040_CARD_JSON)?;
    let events: Vec<EventSpan> = serde_json::from_str(FROZEN_V040_EVENTS_JSON)?;
    let mut row = make_row(card.case_id.as_str(), Some(DEMO), "success", &["build"])?;
    row.card = card.clone();

    let repeat_row = make_row("2026-12-31_codex_beef0002", Some(DEMO), "success", &[])?;
    let repeat_id = repeat_row.card.case_id.clone();
    let repeat_events = vec![
        tool_call(&repeat_id, 1, "r1", "read_file", r#"{"path":"Cargo.toml"}"#)?,
        tool_call(&repeat_id, 2, "r2", "read_file", r#"{"path":"Cargo.toml"}"#)?,
        tool_call(&repeat_id, 3, "r3", "read_file", r#"{"path":"Cargo.toml"}"#)?,
    ];

    let mut archive = MemoryArchive {
        rows: vec![row, repeat_row],
        ..Default::default()
    };
    archive.events.insert(card.case_id, events);
    archive.events.insert(repeat_id, repeat_events);

    let waste_report = analyze_waste(
        &archive,
        &archive,
        &ImproveFilter::default(),
        &WasteConfig::default(),
    )?;
    let skill_report = analyze_skill_coverage(
        &archive,
        &archive,
        &ImproveFilter::default(),
        &SkillCoverageConfig::default(),
    )?;

    let legacy_waste: LegacyWasteReport =
        serde_json::from_str(&serde_json::to_string(&waste_report)?)?;
    assert_eq!(legacy_waste.total_cases, 2);
    assert_eq!(legacy_waste.analyzed_cases, 2);
    assert_eq!(legacy_waste.skipped_cases, 0);
    assert_eq!(legacy_waste.cases_with_waste, 1);
    assert_eq!(legacy_waste.rework_loop_count, 0);
    assert_eq!(legacy_waste.redundant_read_count, 1);
    assert_eq!(legacy_waste.steering_rework_count, 0);
    assert_eq!(legacy_waste.total_wasted_calls, 2);
    assert_eq!(legacy_waste.waste_rate_bps, 5_000);
    assert_eq!(legacy_waste.top_tools.len(), 1);
    assert_eq!(legacy_waste.top_tools[0].tool_name, "read_file");
    assert_eq!(legacy_waste.top_tools[0].rework_loops, 0);
    assert_eq!(legacy_waste.top_tools[0].redundant_reads, 1);
    assert_eq!(legacy_waste.top_tools[0].steering_reworks, 0);
    assert_eq!(legacy_waste.top_tools[0].wasted_calls, 2);
    assert_eq!(legacy_waste.cases.len(), 1);
    assert_eq!(legacy_waste.cases[0].case_id, "2026-12-31_codex_beef0002");
    assert_eq!(legacy_waste.cases[0].repo_id.as_deref(), Some(DEMO));
    assert_eq!(legacy_waste.cases[0].rework_loops, 0);
    assert_eq!(legacy_waste.cases[0].redundant_reads, 1);
    assert_eq!(legacy_waste.cases[0].steering_reworks, 0);
    assert_eq!(legacy_waste.cases[0].total_wasted_calls, 2);

    let legacy_skills: LegacySkillCoverageReport =
        serde_json::from_str(&serde_json::to_string(&skill_report)?)?;
    assert_eq!(legacy_skills.total_cases, 2);
    assert_eq!(legacy_skills.analyzed_cases, 2);
    assert_eq!(legacy_skills.skipped_cases, 0);
    assert_eq!(legacy_skills.cases_with_any_skill, 1);
    assert_eq!(legacy_skills.coverage_bps, 5_000);
    assert_eq!(legacy_skills.skills.len(), 1);
    let skill = &legacy_skills.skills[0];
    assert_eq!(skill.skill_name, "rust-audit");
    assert_eq!(skill.case_count, 1);
    assert_eq!(skill.coverage_bps, 5_000);
    assert_eq!(skill.success_count, 1);
    assert_eq!(skill.success_rate_bps, 10_000);
    assert_eq!(skill.baseline_success_rate_bps, 10_000);
    assert_eq!(skill.waste_case_count, 0);
    assert_eq!(skill.waste_rate_bps, 0);
    Ok(())
}

#[test]
fn byte_offset_with_line_range_and_bridging_slice_merges_behave_accurately() -> TestResult {
    let row = make_row("case-byte-and-bridge", Some(DEMO), "success", &[])?;
    let card = &row.card;
    let id = &card.case_id;
    let cfg = WasteConfig::default();

    let make_reads = |args: &[&str]| -> Result<Vec<EventSpan>, Box<dyn std::error::Error>> {
        args.iter()
            .enumerate()
            .map(|(i, arg)| tool_call(id, i as u64 + 1, &format!("r{i}"), "read_file", arg))
            .collect()
    };

    // 1. Paginated ByteOffset continuation within StartLine/EndLine, limit:0, and view_range -> 0 redundant.
    let paginated = make_reads(&[
        r#"{"Path":"src/big.rs","StartLine":1,"EndLine":800,"ByteOffset":0}"#,
        r#"{"Path":"src/big.rs","StartLine":1,"EndLine":800,"ByteOffset":46080}"#,
        r#"{"Path":"src/big.rs","StartLine":1,"EndLine":800,"ByteOffset":92160}"#,
        r#"{"path":"src/zero.rs","offset":10,"limit":0}"#,
        r#"{"path":"src/zero.rs","offset":10,"limit":5}"#,
        r#"{"path":"src/view.rs","view_range":[10,5]}"#,
        r#"{"path":"src/view.rs","view_range":[15,20]}"#,
        r#"{"path":"src/view.rs","view_range":[25,-1]}"#,
    ])?;
    assert_eq!(
        analyze_case_waste(card, &paginated, &cfg)?.redundant_reads,
        0
    );

    // 2. Bridging read [10,20] merges disjoint clusters [1,10] and [20,30] -> 1 redundant read.
    let bridged = make_reads(&[
        r#"{"path":"src/lib.rs","start_line":1,"end_line":10}"#,
        r#"{"path":"src/lib.rs","start_line":20,"end_line":30}"#,
        r#"{"path":"src/lib.rs","start_line":10,"end_line":20}"#,
    ])?;
    let bridged_summary = analyze_case_waste(card, &bridged, &cfg)?;
    assert_eq!(bridged_summary.redundant_reads, 1);
    assert_eq!(bridged_summary.total_wasted_calls, 2);

    // 3. Peek [1,50], then Whole, then re-read [1,50] and [51,100] -> merges into 1 Whole cluster.
    let whole_bridge = make_reads(&[
        r#"{"path":"src/whole.rs","start_line":1,"end_line":50}"#,
        r#"{"path":"src/whole.rs"}"#,
        r#"{"path":"src/whole.rs","start_line":1,"end_line":50}"#,
        r#"{"path":"src/whole.rs","start_line":51,"end_line":100}"#,
    ])?;
    let whole_summary = analyze_case_waste(card, &whole_bridge, &cfg)?;
    assert_eq!(whole_summary.redundant_reads, 1);
    assert_eq!(whole_summary.total_wasted_calls, 3);
    Ok(())
}

#[test]
fn shell_cd_chaining_and_byte_slices_are_calibrated() -> TestResult {
    let row = make_row("case-shell-edge-cases", Some(DEMO), "success", &[])?;
    let card = &row.card;
    let id = &card.case_id;
    let cfg = WasteConfig::default();

    // Chained relative cd resolves cleanly; unknown cd does not collide bare paths.
    let cd_cmds = [
        r#"{"command":"cd /repo-a && cd crates/foo && cat Cargo.toml"}"#,
        r#"{"command":"cd /repo-b && cd crates/bar && cat Cargo.toml"}"#,
        r#"{"command":"cd /repo-c && cd crates/baz && cat Cargo.toml"}"#,
        r#"{"command":"cd \"$DIR_A\" && cat Cargo.toml"}"#,
        r#"{"command":"cd - && cat Cargo.toml"}"#,
        r#"{"command":"cd && cat Cargo.toml"}"#,
    ];
    let cd_events: Vec<EventSpan> = cd_cmds
        .iter()
        .enumerate()
        .map(|(i, cmd)| tool_call(id, i as u64 + 1, &format!("c{i}"), "bash", cmd))
        .collect::<Result<_, _>>()?;
    assert_eq!(
        analyze_case_waste(card, &cd_events, &cfg)?.redundant_reads,
        0
    );

    // Disjoint head -c / tail -c and multi-range sed -n do not false-positive.
    let slice_cmds = [
        r#"{"command":"head -c 100 big.bin"}"#,
        r#"{"command":"head -c 200 big.bin"}"#,
        r#"{"command":"head -c 300 big.bin"}"#,
        r#"{"command":"tail -c +100 big.bin"}"#,
        r#"{"command":"tail -c +200 big.bin"}"#,
        r#"{"command":"tail -c +300 big.bin"}"#,
        r#"{"command":"sed -n '1,100p;200,300p' src/lib.rs"}"#,
        r#"{"command":"sed -n '1,100p;301,400p' src/lib.rs"}"#,
        r#"{"command":"sed -n '1,100p;401,500p' src/lib.rs"}"#,
    ];
    let slice_events: Vec<EventSpan> = slice_cmds
        .iter()
        .enumerate()
        .map(|(i, cmd)| tool_call(id, i as u64 + 1, &format!("s{i}"), "bash", cmd))
        .collect::<Result<_, _>>()?;
    assert_eq!(
        analyze_case_waste(card, &slice_events, &cfg)?.redundant_reads,
        0
    );

    // Non-`-n` sed prints the whole file, so repeated calls with different ranges are redundant.
    let loud_cmds = [
        r#"{"command":"sed '1,50p' src/a.rs"}"#,
        r#"{"command":"sed '51,100p' src/a.rs"}"#,
        r#"{"command":"sed '101,150p' src/a.rs"}"#,
    ];
    let loud_sed: Vec<EventSpan> = loud_cmds
        .iter()
        .enumerate()
        .map(|(i, cmd)| tool_call(id, i as u64 + 1, &format!("l{i}"), "bash", cmd))
        .collect::<Result<_, _>>()?;
    assert_eq!(
        analyze_case_waste(card, &loud_sed, &cfg)?.redundant_reads,
        1
    );
    Ok(())
}

#[test]
fn sed_in_place_variants_and_pascal_skill_paths_are_handled() -> TestResult {
    let row = make_row("case-sed-in-place-and-skills", Some(DEMO), "success", &[])?;
    let card = &row.card;
    let id = &card.case_id;
    let cfg = WasteConfig::default();

    // sed --in-place / -ni / -Ei are rejected as reads AND reset prior reads as writes.
    let sed_in_place = vec![
        tool_call(id, 1, "r1", "read_file", r#"{"path":"src/edit.rs"}"#)?,
        tool_call(id, 2, "r2", "read_file", r#"{"path":"src/edit.rs"}"#)?,
        tool_call(
            id,
            3,
            "e1",
            "bash",
            r#"{"command":"sed --in-place 's/foo/bar/' src/edit.rs"}"#,
        )?,
        tool_call(id, 4, "r3", "read_file", r#"{"path":"src/edit.rs"}"#)?,
        tool_call(id, 5, "r4", "read_file", r#"{"path":"src/edit.rs"}"#)?,
        tool_call(
            id,
            6,
            "e2",
            "bash",
            r#"{"command":"sed -Ei 's/bar/baz/' src/edit.rs"}"#,
        )?,
        tool_call(
            id,
            7,
            "e3",
            "bash",
            r#"{"command":"sed -ni '1,10p' src/edit.rs"}"#,
        )?,
        tool_call(id, 8, "r5", "read_file", r#"{"path":"src/edit.rs"}"#)?,
    ];
    assert_eq!(
        analyze_case_waste(card, &sed_in_place, &cfg)?.redundant_reads,
        0
    );

    // Skill tool with PascalCase Path, bare JSON string, or compound shell read is detected,
    // while in-place sed edit or redirected copy of SKILL.md is not counted as loading a skill.
    let skill_events = vec![
        tool_call(
            id,
            1,
            "k1",
            "load_skill",
            r#"{"Path":"/home/dev/.agents/skills/pascal-skill/SKILL.md"}"#,
        )?,
        tool_call(
            id,
            2,
            "k2",
            "use_skill",
            r#""/home/dev/.agents/skills/string-skill/SKILL.md""#,
        )?,
        tool_call(
            id,
            3,
            "k3",
            "bash",
            r#"{"command":"git status && sed -n '1,120p' ~/.agents/skills/compound-skill/SKILL.md"}"#,
        )?,
        tool_call(
            id,
            4,
            "k4",
            "bash",
            r#"{"command":"sed -i 's/a/b/' ~/.agents/skills/edited-skill/SKILL.md"}"#,
        )?,
        tool_call(
            id,
            5,
            "k5",
            "bash",
            r#"{"command":"cat ~/.agents/skills/copied-skill/SKILL.md > /tmp/copied.md"}"#,
        )?,
    ];
    let detected = detect_case_skills(card, Some(&skill_events));
    assert!(detected.contains("pascal-skill"));
    assert!(detected.contains("string-skill"));
    assert!(detected.contains("compound-skill"));
    assert!(!detected.contains("edited-skill"));
    assert!(!detected.contains("copied-skill"));
    Ok(())
}

#[test]
fn waste_accumulator_bounds_reported_cases_to_top_k_while_keeping_exact_totals() -> TestResult {
    use docket_improve::{DEFAULT_MAX_REPORTED_CASES, WasteAccumulator};

    let cfg = WasteConfig::default();
    let mut acc = WasteAccumulator::new(cfg)?;
    let total_cases = DEFAULT_MAX_REPORTED_CASES + 50;
    let mut expected_wasted_calls = 0usize;

    for i in 0..total_cases {
        let row = make_row(&format!("waste-{i:04}"), Some(DEMO), "success", &[])?;
        let id = &row.card.case_id;
        // Give higher indices more wasted reads so top-K must evict smaller ones.
        let repeats = 3 + (i % 7);
        let events = (0..repeats)
            .map(|r| {
                tool_call(
                    id,
                    (r + 1) as u64,
                    &format!("r{r}"),
                    "read_file",
                    r#"{"path":"Cargo.toml"}"#,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        expected_wasted_calls += repeats - 1;
        acc.observe_case(&row.card, &events)?;
    }

    let report = acc.finish();
    assert_eq!(report.total_cases, total_cases);
    assert_eq!(report.analyzed_cases, total_cases);
    assert_eq!(report.cases_with_waste, total_cases);
    assert_eq!(report.total_wasted_calls, expected_wasted_calls);
    assert_eq!(report.waste_rate_bps, 10_000);
    assert_eq!(report.cases.len(), DEFAULT_MAX_REPORTED_CASES);
    // Verify strictly sorted descending by total_wasted_calls, then ascending by case_id.
    for pair in report.cases.windows(2) {
        assert!(
            pair[0].total_wasted_calls > pair[1].total_wasted_calls
                || (pair[0].total_wasted_calls == pair[1].total_wasted_calls
                    && pair[0].case_id < pair[1].case_id)
        );
    }
    // Highest waste bucket is 3 + 6 - 1 = 8 wasted calls.
    assert_eq!(report.cases[0].total_wasted_calls, 8);
    Ok(())
}
