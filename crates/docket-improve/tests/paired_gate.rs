use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use docket_improve::{
    DriverError, DriverIdentity, EditableModuleSpec, EditableSurface, EvalScope, GateDecision,
    GateRejectionReason, GateStage, ImproveError, ImproveFilter, LlmDriver, LlmRequest,
    LlmResponse, LlmRole, LoopStage, PairedArm, PairedEvalGate, PairedGateConfig, PairedGateReport,
    ProtectedPaths, ScenarioInput, ScopeError, SimulatedLlmDriver, SurfaceCheck,
    verify_paired_gate_scope,
};
use docket_index::{DistilledRevisionWrite, IndexWriter, SqliteIndex};
use docket_spec::{
    CaseCard, CaseId, CaseManifest, CaseManifestInit, Classification, DataRights, HexDigest64,
    Sensitivity,
};
use tempfile::tempdir;

type Error = Box<dyn std::error::Error>;
type TestResult = Result<(), Error>;

fn null_device() -> &'static str {
    if cfg!(windows) { "NUL" } else { "/dev/null" }
}

fn git(repo: &Path, args: &[&str]) -> Result<String, Error> {
    let out = Command::new("git")
        .current_dir(repo)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", null_device())
        .env("GIT_CONFIG_SYSTEM", null_device())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn init_repo(repo: &Path) -> Result<String, Error> {
    git(repo, &["init", "-q"])?;
    git(repo, &["config", "user.email", "test@example.com"])?;
    git(repo, &["config", "user.name", "Test User"])?;
    fs::create_dir_all(repo.join("src"))?;
    fs::create_dir_all(repo.join("tests"))?;
    fs::write(repo.join("src/lib.rs"), "pub fn init() {}\n")?;
    fs::write(repo.join("tests/guard.rs"), "pub fn guard() {}\n")?;
    fs::write(repo.join("other.rs"), "pub fn other() {}\n")?;
    git(repo, &["add", "."])?;
    git(repo, &["commit", "-qm", "initial"])?;
    git(repo, &["rev-parse", "HEAD"])
}

fn default_surface() -> Result<EditableSurface, Error> {
    Ok(EditableSurface::new(&[EditableModuleSpec {
        id: "core".into(),
        patterns: vec!["src/**".into()],
    }])?)
}

fn default_protected() -> Result<ProtectedPaths, Error> {
    Ok(ProtectedPaths::new(&["tests/**"])?)
}

fn sample_card(id: &str) -> Result<DistilledRevisionWrite, Error> {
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
    card.error_tags = vec!["failure".into()];
    Ok(DistilledRevisionWrite {
        manifest: CaseManifest::new(init)?,
        manifest_sha256: HexDigest64::parse("sha256", "a".repeat(64))?,
        card,
        sanitized_excerpt: String::new(),
        created_at: "2026-01-01T00:00:00Z".into(),
        updated_at: "2026-01-01T00:00:00Z".into(),
    })
}

fn insert_case(index: &SqliteIndex, id: &str) -> Result<CaseId, Error> {
    let row = sample_card(id)?;
    index.record_distilled_revision(&row)?;
    Ok(row.card.case_id)
}

fn driver(provider: &str, role: LlmRole, model: &str) -> SimulatedLlmDriver {
    SimulatedLlmDriver::new(DriverIdentity {
        provider: provider.into(),
        model: model.into(),
        role,
    })
}

fn ok_resp(model: &str, content: &str, input_tokens: u64, output_tokens: u64) -> LlmResponse {
    LlmResponse {
        content: content.into(),
        model: model.into(),
        input_tokens,
        output_tokens,
    }
}

fn push_judged_for(
    proposer: &SimulatedLlmDriver,
    rollout: &SimulatedLlmDriver,
    evaluator: &SimulatedLlmDriver,
    scenario_id: &str,
    passed: bool,
    score_bps: u32,
) {
    proposer.push_for(
        LoopStage::Understanding,
        scenario_id,
        Ok(ok_resp(&proposer.identity().model, "understanding", 10, 5)),
    );
    proposer.push_for(
        LoopStage::Ideation,
        scenario_id,
        Ok(ok_resp(&proposer.identity().model, "proposal", 12, 6)),
    );
    rollout.push_for(
        LoopStage::Rollout,
        scenario_id,
        Ok(ok_resp(&rollout.identity().model, "rollout", 8, 4)),
    );
    evaluator.push_for(
        LoopStage::Judgment,
        scenario_id,
        Ok(ok_resp(
            &evaluator.identity().model,
            &format!(r#"{{"passed":{passed},"score_bps":{score_bps},"rationale":"ok"}}"#),
            15,
            7,
        )),
    );
}

fn push_rollout_fault_for(
    proposer: &SimulatedLlmDriver,
    rollout: &SimulatedLlmDriver,
    scenario_id: &str,
    err: DriverError,
) {
    proposer.push_for(
        LoopStage::Understanding,
        scenario_id,
        Ok(ok_resp(&proposer.identity().model, "understanding", 10, 5)),
    );
    proposer.push_for(
        LoopStage::Ideation,
        scenario_id,
        Ok(ok_resp(&proposer.identity().model, "proposal", 12, 6)),
    );
    rollout.push_for(LoopStage::Rollout, scenario_id, Err(err));
}

fn push_proposer_and_judge_for(
    proposer: &SimulatedLlmDriver,
    evaluator: &SimulatedLlmDriver,
    scenario_id: &str,
    passed: bool,
    score_bps: u32,
) {
    proposer.push_for(
        LoopStage::Understanding,
        scenario_id,
        Ok(ok_resp(&proposer.identity().model, "u", 5, 5)),
    );
    proposer.push_for(
        LoopStage::Ideation,
        scenario_id,
        Ok(ok_resp(&proposer.identity().model, "i", 5, 5)),
    );
    evaluator.push_for(
        LoopStage::Judgment,
        scenario_id,
        Ok(ok_resp(
            &evaluator.identity().model,
            &format!(r#"{{"passed":{passed},"score_bps":{score_bps},"rationale":"ok"}}"#),
            5,
            5,
        )),
    );
}

fn scenario(case_id: &CaseId, id: &str) -> ScenarioInput {
    ScenarioInput {
        scenario_id: id.into(),
        case_id: case_id.clone(),
        goal: "improve reliability".into(),
        expected_tools: vec![],
        candidate_touched_paths: vec![],
    }
}

struct Drivers {
    inc_p: SimulatedLlmDriver,
    inc_r: SimulatedLlmDriver,
    cand_p: SimulatedLlmDriver,
    cand_r: SimulatedLlmDriver,
    eval: SimulatedLlmDriver,
}

impl Drivers {
    fn new() -> Self {
        Self {
            inc_p: driver("local", LlmRole::Proposer, "inc-model"),
            inc_r: driver("local", LlmRole::Rollout, "rollout-model"),
            cand_p: driver("local", LlmRole::Proposer, "cand-model"),
            cand_r: driver("local", LlmRole::Rollout, "rollout-model"),
            eval: driver("judge", LlmRole::Evaluator, "judge-model"),
        }
    }

    fn gate<'a>(
        &'a self,
        index: &'a SqliteIndex,
        filter: &'a ImproveFilter,
        protected: &'a ProtectedPaths,
    ) -> PairedEvalGate<'a> {
        PairedEvalGate {
            source: index,
            filter,
            evaluator: &self.eval,
            protected,
            incumbent: PairedArm {
                proposer: &self.inc_p,
                rollout: &self.inc_r,
                baseline: None,
            },
            candidate: PairedArm {
                proposer: &self.cand_p,
                rollout: &self.cand_r,
                baseline: None,
            },
            surface: None,
        }
    }
}

struct MutatingRolloutDriver {
    identity: DriverIdentity,
    target_scenario: String,
    action: Box<dyn Fn() + Send + Sync>,
    calls: AtomicUsize,
}

impl MutatingRolloutDriver {
    fn new(model: &str, target_scenario: &str, action: impl Fn() + Send + Sync + 'static) -> Self {
        Self {
            identity: DriverIdentity {
                provider: "local".into(),
                model: model.into(),
                role: LlmRole::Rollout,
            },
            target_scenario: target_scenario.into(),
            action: Box::new(action),
            calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl LlmDriver for MutatingRolloutDriver {
    fn identity(&self) -> &DriverIdentity {
        &self.identity
    }

    fn complete(&self, req: &LlmRequest) -> Result<LlmResponse, DriverError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if req.scenario_id == self.target_scenario {
            (self.action)();
        }
        Ok(ok_resp(&self.identity.model, "mutated rollout", 8, 4))
    }
}

// =========================================================================
// 1. Accept path, scope verification, surface attribution, config serde
// =========================================================================

fn push_accept_fixture(drivers: &Drivers) {
    push_judged_for(
        &drivers.inc_p,
        &drivers.inc_r,
        &drivers.eval,
        "t1",
        false,
        5000,
    );
    push_judged_for(
        &drivers.inc_p,
        &drivers.inc_r,
        &drivers.eval,
        "t2",
        true,
        6000,
    );
    push_judged_for(
        &drivers.cand_p,
        &drivers.cand_r,
        &drivers.eval,
        "t1",
        true,
        6500,
    );
    push_judged_for(
        &drivers.cand_p,
        &drivers.cand_r,
        &drivers.eval,
        "t2",
        true,
        7500,
    );
    push_judged_for(
        &drivers.inc_p,
        &drivers.inc_r,
        &drivers.eval,
        "h1",
        true,
        7000,
    );
    push_judged_for(
        &drivers.inc_p,
        &drivers.inc_r,
        &drivers.eval,
        "h2",
        true,
        8000,
    );
    push_judged_for(
        &drivers.cand_p,
        &drivers.cand_r,
        &drivers.eval,
        "h1",
        true,
        7200,
    );
    push_judged_for(
        &drivers.cand_p,
        &drivers.cand_r,
        &drivers.eval,
        "h2",
        true,
        8000,
    );
}

fn assert_accept_report(
    report: &PairedGateReport,
    scope: &EvalScope,
    base_oid: &str,
) -> TestResult {
    assert_eq!(report.decision, GateDecision::Accepted);
    assert_eq!(report.scope.as_ref(), Some(scope));

    let train_cmp = report.train.as_ref().ok_or("missing train comparison")?;
    assert_eq!(
        (train_cmp.paired_judged_count, train_cmp.improved_count),
        (2, 2)
    );
    assert_eq!(
        (train_cmp.sum_delta_bps, train_cmp.mean_delta_bps),
        (3000, 1500)
    );
    assert_eq!(train_cmp.incumbent.scope, None);
    assert_eq!(train_cmp.candidate.scope.as_ref(), Some(scope));

    let held_cmp = report
        .heldout
        .as_ref()
        .ok_or("missing heldout comparison")?;
    assert_eq!(
        (
            held_cmp.paired_judged_count,
            held_cmp.sum_delta_bps,
            held_cmp.mean_delta_bps,
        ),
        (2, 200, 100)
    );

    let attr = report
        .surface_attribution
        .as_ref()
        .ok_or("missing surface attribution")?;
    assert_eq!(attr.base_oid.as_deref(), Some(base_oid));
    assert_eq!(attr.touched_paths, vec!["src/lib.rs".to_owned()]);
    assert_eq!(
        attr.modules.get("core"),
        Some(&vec!["src/lib.rs".to_owned()])
    );

    verify_paired_gate_scope(report, scope)?;
    let wrong_scope = EvalScope::new("local/other-model", "coding")?;
    assert!(matches!(
        verify_paired_gate_scope(report, &wrong_scope),
        Err(ScopeError::Mismatch { .. })
    ));
    let mut unscoped = report.clone();
    unscoped.scope = None;
    assert!(matches!(
        verify_paired_gate_scope(&unscoped, scope),
        Err(ScopeError::MissingScope)
    ));
    let report_back: PairedGateReport = serde_json::from_str(&serde_json::to_string(report)?)?;
    assert_eq!(&report_back, report);
    Ok(())
}

#[test]
fn accept_path_passes_train_and_heldout_with_scope_and_surface_attribution() -> TestResult {
    let dir = tempdir()?;
    let repo = dir.path().join("repo");
    fs::create_dir_all(&repo)?;
    let base_oid = init_repo(&repo)?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;

    let train_case_a = insert_case(&index, "case-t1")?;
    let train_case_b = insert_case(&index, "case-t2")?;
    let held_case_a = insert_case(&index, "case-h1")?;
    let held_case_b = insert_case(&index, "case-h2")?;

    let protected = default_protected()?;
    let baseline = protected.capture_baseline(&repo)?;
    let surface = default_surface()?;
    fs::write(repo.join("src/lib.rs"), "pub fn init() { /* v2 */ }\n")?;

    let drivers = Drivers::new();
    push_accept_fixture(&drivers);

    let scope = EvalScope::new("local/cand-model", "coding")?;
    let config = PairedGateConfig {
        min_mean_gain_bps: 200,
        min_improved_tasks: 2,
        scope: Some(scope.clone()),
        ..Default::default()
    };

    let decoded: PairedGateConfig = serde_json::from_str(&serde_json::to_string(&config)?)?;
    assert_eq!(decoded, config);
    assert!(serde_json::from_str::<PairedGateConfig>(r#"{"unknown_field": true}"#).is_err());

    let filter = ImproveFilter::default();
    let gate = PairedEvalGate {
        candidate: PairedArm {
            proposer: &drivers.cand_p,
            rollout: &drivers.cand_r,
            baseline: Some(&baseline),
        },
        surface: Some(SurfaceCheck {
            surface: &surface,
            repo_root: &repo,
            base_ref: "HEAD",
        }),
        ..drivers.gate(&index, &filter, &protected)
    };

    let rollback_called = AtomicBool::new(false);
    let report = gate.evaluate(
        &config,
        &[scenario(&train_case_a, "t1"), scenario(&train_case_b, "t2")],
        &[scenario(&held_case_a, "h1"), scenario(&held_case_b, "h2")],
        |_| {
            rollback_called.store(true, Ordering::SeqCst);
            Ok(())
        },
    )?;

    assert!(!rollback_called.load(Ordering::SeqCst));
    assert_accept_report(&report, &scope, &base_oid)
}

// =========================================================================
// 2. Reject on insufficient improved tasks (train short-circuits held-out)
// =========================================================================

#[test]
fn rejects_insufficient_improved_tasks_on_train_without_running_heldout() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let train_case_a = insert_case(&index, "case-t1")?;
    let train_case_b = insert_case(&index, "case-t2")?;
    let held_case = insert_case(&index, "case-h1")?;

    let drivers = Drivers::new();
    push_judged_for(
        &drivers.inc_p,
        &drivers.inc_r,
        &drivers.eval,
        "t1",
        false,
        4000,
    );
    push_judged_for(
        &drivers.inc_p,
        &drivers.inc_r,
        &drivers.eval,
        "t2",
        true,
        8000,
    );
    push_judged_for(
        &drivers.cand_p,
        &drivers.cand_r,
        &drivers.eval,
        "t1",
        true,
        9000,
    );
    push_judged_for(
        &drivers.cand_p,
        &drivers.cand_r,
        &drivers.eval,
        "t2",
        true,
        8000,
    );

    let filter = ImproveFilter::default();
    let protected = default_protected()?;
    let gate = drivers.gate(&index, &filter, &protected);
    let config = PairedGateConfig {
        min_mean_gain_bps: 100,
        min_improved_tasks: 2,
        ..Default::default()
    };

    let rollback_calls = AtomicUsize::new(0);
    let report = gate.evaluate(
        &config,
        &[scenario(&train_case_a, "t1"), scenario(&train_case_b, "t2")],
        &[scenario(&held_case, "h1")],
        |reasons| {
            rollback_calls.fetch_add(1, Ordering::SeqCst);
            assert!(
                reasons.contains(&GateRejectionReason::InsufficientImprovedTasks {
                    improved_tasks: 1,
                    required: 2,
                })
            );
            Ok(())
        },
    )?;

    assert_eq!(rollback_calls.load(Ordering::SeqCst), 1);
    assert!(report.train.is_some());
    assert!(report.heldout.is_none());
    assert_eq!(
        report.decision,
        GateDecision::Rejected {
            stage: GateStage::Train,
            reasons: vec![GateRejectionReason::InsufficientImprovedTasks {
                improved_tasks: 1,
                required: 2,
            }],
            rolled_back: true,
        }
    );
    assert_eq!(
        (
            drivers.inc_p.call_count(),
            drivers.cand_p.call_count(),
            drivers.inc_r.call_count(),
            drivers.cand_r.call_count(),
            drivers.eval.call_count(),
        ),
        (4, 4, 2, 2, 4)
    );
    Ok(())
}

// =========================================================================
// 3. Reject on critical regression veto (both train AND held-out)
// =========================================================================

#[test]
fn rejects_critical_regression_veto_on_train() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let train_case_a = insert_case(&index, "case-t1")?;
    let train_case_b = insert_case(&index, "case-t2")?;
    let held_case = insert_case(&index, "case-h1")?;
    let filter = ImproveFilter::default();
    let protected = default_protected()?;
    let drivers = Drivers::new();

    push_judged_for(
        &drivers.inc_p,
        &drivers.inc_r,
        &drivers.eval,
        "t1",
        false,
        2000,
    );
    push_judged_for(
        &drivers.inc_p,
        &drivers.inc_r,
        &drivers.eval,
        "t2",
        true,
        8000,
    );
    push_judged_for(
        &drivers.cand_p,
        &drivers.cand_r,
        &drivers.eval,
        "t1",
        true,
        9000,
    );
    push_judged_for(
        &drivers.cand_p,
        &drivers.cand_r,
        &drivers.eval,
        "t2",
        false,
        7900,
    );

    let rb = AtomicUsize::new(0);
    let report = drivers.gate(&index, &filter, &protected).evaluate(
        &PairedGateConfig {
            min_improved_tasks: 1,
            ..Default::default()
        },
        &[scenario(&train_case_a, "t1"), scenario(&train_case_b, "t2")],
        &[scenario(&held_case, "h1")],
        |_| {
            rb.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    )?;
    assert_eq!(rb.load(Ordering::SeqCst), 1);
    assert!(report.heldout.is_none());
    assert_eq!(
        report.decision,
        GateDecision::Rejected {
            stage: GateStage::Train,
            reasons: vec![GateRejectionReason::CriticalRegression {
                split: GateStage::Train,
                scenario_ids: vec!["t2".into()],
            }],
            rolled_back: true,
        }
    );
    Ok(())
}

#[test]
fn rejects_critical_regression_veto_on_heldout_score_drop_and_flip() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let train_case = insert_case(&index, "case-t1")?;
    let held_case_a = insert_case(&index, "case-h1")?;
    let held_case_b = insert_case(&index, "case-h2")?;
    let filter = ImproveFilter::default();
    let protected = default_protected()?;

    // Score drop >= critical_regression_drop_bps even when held-out mean delta is positive (+1000).
    let d1 = Drivers::new();
    push_judged_for(&d1.inc_p, &d1.inc_r, &d1.eval, "t1", false, 5000);
    push_judged_for(&d1.cand_p, &d1.cand_r, &d1.eval, "t1", true, 8000);
    push_judged_for(&d1.inc_p, &d1.inc_r, &d1.eval, "h1", true, 5000);
    push_judged_for(&d1.inc_p, &d1.inc_r, &d1.eval, "h2", true, 9000);
    push_judged_for(&d1.cand_p, &d1.cand_r, &d1.eval, "h1", true, 9000);
    push_judged_for(&d1.cand_p, &d1.cand_r, &d1.eval, "h2", true, 7000);

    let rb_drop = AtomicUsize::new(0);
    let drop_report = d1.gate(&index, &filter, &protected).evaluate(
        &PairedGateConfig {
            min_improved_tasks: 1,
            ..Default::default()
        },
        &[scenario(&train_case, "t1")],
        &[scenario(&held_case_a, "h1"), scenario(&held_case_b, "h2")],
        |_| {
            rb_drop.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    )?;
    assert_eq!(rb_drop.load(Ordering::SeqCst), 1);
    assert_eq!(
        drop_report
            .heldout
            .as_ref()
            .ok_or("missing heldout")?
            .mean_delta_bps,
        1000
    );
    assert_eq!(
        drop_report.decision,
        GateDecision::Rejected {
            stage: GateStage::Heldout,
            reasons: vec![GateRejectionReason::CriticalRegression {
                split: GateStage::Heldout,
                scenario_ids: vec!["h2".into()],
            }],
            rolled_back: true,
        }
    );

    // Held-out pass -> fail flip.
    let d2 = Drivers::new();
    push_judged_for(&d2.inc_p, &d2.inc_r, &d2.eval, "t1", false, 5000);
    push_judged_for(&d2.cand_p, &d2.cand_r, &d2.eval, "t1", true, 8000);
    push_judged_for(&d2.inc_p, &d2.inc_r, &d2.eval, "h1", true, 7000);
    push_judged_for(&d2.cand_p, &d2.cand_r, &d2.eval, "h1", false, 7000);

    let rb_flip = AtomicUsize::new(0);
    let flip_report = d2.gate(&index, &filter, &protected).evaluate(
        &PairedGateConfig {
            min_improved_tasks: 1,
            ..Default::default()
        },
        &[scenario(&train_case, "t1")],
        &[scenario(&held_case_a, "h1")],
        |_| {
            rb_flip.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    )?;
    assert_eq!(rb_flip.load(Ordering::SeqCst), 1);
    assert_eq!(
        flip_report.decision,
        GateDecision::Rejected {
            stage: GateStage::Heldout,
            reasons: vec![GateRejectionReason::CriticalRegression {
                split: GateStage::Heldout,
                scenario_ids: vec!["h1".into()],
            }],
            rolled_back: true,
        }
    );
    Ok(())
}

// =========================================================================
// 4. InfraFault anti-dodge (critical regression, asymmetry, all-fault)
// =========================================================================

#[test]
fn infra_fault_anti_dodge_on_incumbent_solved_and_failed_tasks() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let train_case_a = insert_case(&index, "case-t1")?;
    let train_case_b = insert_case(&index, "case-t2")?;
    let held_case = insert_case(&index, "case-h1")?;
    let filter = ImproveFilter::default();
    let protected = default_protected()?;
    let no_retry = PairedGateConfig {
        retry_budget: 0,
        min_improved_tasks: 1,
        ..Default::default()
    };

    // Candidate InfraFault on incumbent-solved task -> CriticalRegression + CandidateInfraFaultAsymmetry.
    let d1 = Drivers::new();
    push_judged_for(&d1.inc_p, &d1.inc_r, &d1.eval, "t1", false, 3000);
    push_judged_for(&d1.inc_p, &d1.inc_r, &d1.eval, "t2", true, 9000);
    push_judged_for(&d1.cand_p, &d1.cand_r, &d1.eval, "t1", true, 9000);
    push_rollout_fault_for(&d1.cand_p, &d1.cand_r, "t2", DriverError::Timeout);

    let rb1 = AtomicUsize::new(0);
    let r1 = d1.gate(&index, &filter, &protected).evaluate(
        &no_retry,
        &[scenario(&train_case_a, "t1"), scenario(&train_case_b, "t2")],
        &[scenario(&held_case, "h1")],
        |_| {
            rb1.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    )?;
    assert_eq!(rb1.load(Ordering::SeqCst), 1);
    let GateDecision::Rejected {
        stage,
        reasons,
        rolled_back,
    } = r1.decision
    else {
        return Err("expected rejection".into());
    };
    assert_eq!(stage, GateStage::Train);
    assert!(rolled_back);
    assert!(
        reasons.contains(&GateRejectionReason::CandidateInfraFaultAsymmetry {
            split: GateStage::Train,
            candidate_only_faults: 1,
            incumbent_faults: 0,
            candidate_faults: 1,
        })
    );
    assert!(reasons.contains(&GateRejectionReason::CriticalRegression {
        split: GateStage::Train,
        scenario_ids: vec!["t2".into()],
    }));

    // Candidate-only InfraFault on incumbent-failed task -> CandidateInfraFaultAsymmetry only.
    let d2 = Drivers::new();
    push_judged_for(&d2.inc_p, &d2.inc_r, &d2.eval, "t1", false, 3000);
    push_judged_for(&d2.inc_p, &d2.inc_r, &d2.eval, "t2", false, 2000);
    push_judged_for(&d2.cand_p, &d2.cand_r, &d2.eval, "t1", true, 9000);
    push_rollout_fault_for(&d2.cand_p, &d2.cand_r, "t2", DriverError::RateLimited);

    let rb2 = AtomicUsize::new(0);
    let r2 = d2.gate(&index, &filter, &protected).evaluate(
        &no_retry,
        &[scenario(&train_case_a, "t1"), scenario(&train_case_b, "t2")],
        &[scenario(&held_case, "h1")],
        |_| {
            rb2.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    )?;
    assert_eq!(rb2.load(Ordering::SeqCst), 1);
    assert_eq!(
        r2.decision,
        GateDecision::Rejected {
            stage: GateStage::Train,
            reasons: vec![GateRejectionReason::CandidateInfraFaultAsymmetry {
                split: GateStage::Train,
                candidate_only_faults: 1,
                incumbent_faults: 0,
                candidate_faults: 1,
            }],
            rolled_back: true,
        }
    );
    Ok(())
}

#[test]
fn infra_fault_anti_dodge_blocks_disjoint_fault_asymmetry_and_all_fault_heldout() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let train_case_a = insert_case(&index, "case-t1")?;
    let train_case_b = insert_case(&index, "case-t2")?;
    let held_case = insert_case(&index, "case-h1")?;
    let filter = ImproveFilter::default();
    let protected = default_protected()?;
    let no_retry = PairedGateConfig {
        retry_budget: 0,
        min_improved_tasks: 1,
        ..Default::default()
    };

    // Equal total fault counts on different scenarios: candidate_only_faults == 1 still rejects.
    let d1 = Drivers::new();
    push_rollout_fault_for(&d1.inc_p, &d1.inc_r, "t1", DriverError::Timeout);
    push_judged_for(&d1.inc_p, &d1.inc_r, &d1.eval, "t2", false, 3000);
    push_judged_for(&d1.cand_p, &d1.cand_r, &d1.eval, "t1", true, 9000);
    push_rollout_fault_for(&d1.cand_p, &d1.cand_r, "t2", DriverError::Timeout);

    let rb1 = AtomicUsize::new(0);
    let r1 = d1.gate(&index, &filter, &protected).evaluate(
        &no_retry,
        &[scenario(&train_case_a, "t1"), scenario(&train_case_b, "t2")],
        &[scenario(&held_case, "h1")],
        |_| {
            rb1.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    )?;
    assert_eq!(rb1.load(Ordering::SeqCst), 1);
    let GateDecision::Rejected {
        stage,
        reasons,
        rolled_back,
    } = r1.decision
    else {
        return Err("expected rejection".into());
    };
    assert_eq!(stage, GateStage::Train);
    assert!(rolled_back);
    assert!(
        reasons.contains(&GateRejectionReason::CandidateInfraFaultAsymmetry {
            split: GateStage::Train,
            candidate_only_faults: 1,
            incumbent_faults: 1,
            candidate_faults: 1,
        })
    );

    // All-fault held-out (paired_judged_count == 0) -> NoPairedJudgments.
    let d2 = Drivers::new();
    push_judged_for(&d2.inc_p, &d2.inc_r, &d2.eval, "t1", false, 3000);
    push_judged_for(&d2.cand_p, &d2.cand_r, &d2.eval, "t1", true, 9000);
    push_rollout_fault_for(&d2.inc_p, &d2.inc_r, "h1", DriverError::Timeout);
    push_rollout_fault_for(&d2.cand_p, &d2.cand_r, "h1", DriverError::Timeout);

    let rb2 = AtomicUsize::new(0);
    let r2 = d2.gate(&index, &filter, &protected).evaluate(
        &no_retry,
        &[scenario(&train_case_a, "t1")],
        &[scenario(&held_case, "h1")],
        |_| {
            rb2.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    )?;
    assert_eq!(rb2.load(Ordering::SeqCst), 1);
    assert_eq!(
        r2.decision,
        GateDecision::Rejected {
            stage: GateStage::Heldout,
            reasons: vec![GateRejectionReason::NoPairedJudgments {
                split: GateStage::Heldout,
            }],
            rolled_back: true,
        }
    );
    Ok(())
}

// =========================================================================
// 5. Signed-division truncation trap (-1 / 3 == -1, not 0)
// =========================================================================

#[test]
fn signed_division_truncation_trap_rejects_tiny_negative_heldout_mean() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let train_case_a = insert_case(&index, "case-t1")?;
    let held_case_a = insert_case(&index, "case-h1")?;
    let held_case_b = insert_case(&index, "case-h2")?;
    let held_case_c = insert_case(&index, "case-h3")?;

    let drivers = Drivers::new();
    push_judged_for(
        &drivers.inc_p,
        &drivers.inc_r,
        &drivers.eval,
        "t1",
        false,
        5000,
    );
    push_judged_for(
        &drivers.cand_p,
        &drivers.cand_r,
        &drivers.eval,
        "t1",
        true,
        8000,
    );
    for (id, cand_score) in [("h1", 5000), ("h2", 5000), ("h3", 4999)] {
        push_judged_for(
            &drivers.inc_p,
            &drivers.inc_r,
            &drivers.eval,
            id,
            true,
            5000,
        );
        push_judged_for(
            &drivers.cand_p,
            &drivers.cand_r,
            &drivers.eval,
            id,
            true,
            cand_score,
        );
    }

    let filter = ImproveFilter::default();
    let protected = default_protected()?;
    let gate = drivers.gate(&index, &filter, &protected);

    let rb = AtomicUsize::new(0);
    let report = gate.evaluate(
        &PairedGateConfig {
            min_improved_tasks: 1,
            max_heldout_mean_drop_bps: 0,
            ..Default::default()
        },
        &[scenario(&train_case_a, "t1")],
        &[
            scenario(&held_case_a, "h1"),
            scenario(&held_case_b, "h2"),
            scenario(&held_case_c, "h3"),
        ],
        |_| {
            rb.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    )?;

    assert_eq!(rb.load(Ordering::SeqCst), 1);
    let held = report.heldout.as_ref().ok_or("missing heldout")?;
    assert_eq!((held.sum_delta_bps, held.mean_delta_bps), (-1, -1));
    assert_eq!(
        report.decision,
        GateDecision::Rejected {
            stage: GateStage::Heldout,
            reasons: vec![GateRejectionReason::HeldoutMeanDrop {
                sum_delta_bps: -1,
                paired_count: 3,
                max_drop_bps: 0,
            }],
            rolled_back: true,
        }
    );
    Ok(())
}

#[test]
fn train_insufficient_mean_gain_uses_exact_cross_multiplication() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let train_case_a = insert_case(&index, "case-t1")?;
    let train_case_b = insert_case(&index, "case-t2")?;
    let train_case_c = insert_case(&index, "case-t3")?;
    let held_case = insert_case(&index, "case-h1")?;

    let drivers = Drivers::new();
    for (id, cand_score) in [("t1", 5100), ("t2", 5100), ("t3", 5099)] {
        push_judged_for(
            &drivers.inc_p,
            &drivers.inc_r,
            &drivers.eval,
            id,
            true,
            5000,
        );
        push_judged_for(
            &drivers.cand_p,
            &drivers.cand_r,
            &drivers.eval,
            id,
            true,
            cand_score,
        );
    }

    let filter = ImproveFilter::default();
    let protected = default_protected()?;
    let rb_train = AtomicUsize::new(0);
    let train_report = drivers.gate(&index, &filter, &protected).evaluate(
        &PairedGateConfig {
            min_mean_gain_bps: 100,
            min_improved_tasks: 1,
            ..Default::default()
        },
        &[
            scenario(&train_case_a, "t1"),
            scenario(&train_case_b, "t2"),
            scenario(&train_case_c, "t3"),
        ],
        &[scenario(&held_case, "h1")],
        |_| {
            rb_train.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    )?;
    assert_eq!(rb_train.load(Ordering::SeqCst), 1);
    assert_eq!(
        train_report.decision,
        GateDecision::Rejected {
            stage: GateStage::Train,
            reasons: vec![GateRejectionReason::InsufficientMeanGain {
                sum_delta_bps: 299,
                paired_count: 3,
                required_mean_gain_bps: 100,
            }],
            rolled_back: true,
        }
    );
    Ok(())
}

// =========================================================================
// 6. Rollback enforcement, pre/mid-run surface checks, tamper, rollback Err
// =========================================================================

#[test]
fn pre_train_surface_violation_rolls_back_and_invalid_base_ref_fails_closed() -> TestResult {
    let dir = tempdir()?;
    let repo = dir.path().join("repo-pre");
    fs::create_dir_all(&repo)?;
    init_repo(&repo)?;
    fs::write(repo.join("other.rs"), "pub fn escaped() {}\n")?;

    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let train_case = insert_case(&index, "case-t1")?;
    let held_case = insert_case(&index, "case-h1")?;
    let filter = ImproveFilter::default();
    let protected = default_protected()?;
    let surface = default_surface()?;
    let drivers = Drivers::new();

    let gate = PairedEvalGate {
        surface: Some(SurfaceCheck {
            surface: &surface,
            repo_root: &repo,
            base_ref: "HEAD",
        }),
        ..drivers.gate(&index, &filter, &protected)
    };

    let rb = AtomicUsize::new(0);
    let report = gate.evaluate(
        &PairedGateConfig::default(),
        &[scenario(&train_case, "t1")],
        &[scenario(&held_case, "h1")],
        |reasons| {
            rb.fetch_add(1, Ordering::SeqCst);
            assert!(matches!(
                reasons,
                [GateRejectionReason::SurfaceViolation { .. }]
            ));
            Ok(())
        },
    )?;
    assert_eq!(rb.load(Ordering::SeqCst), 1);
    assert_eq!(
        (drivers.inc_p.call_count(), drivers.cand_p.call_count()),
        (0, 0)
    );
    assert!(
        report.train.is_none() && report.heldout.is_none() && report.surface_attribution.is_none()
    );
    assert!(matches!(
        report.decision,
        GateDecision::Rejected {
            stage: GateStage::Surface,
            rolled_back: true,
            ..
        }
    ));

    let bad_ref_gate = PairedEvalGate {
        surface: Some(SurfaceCheck {
            surface: &surface,
            repo_root: &repo,
            base_ref: "--invalid-ref",
        }),
        ..gate
    };
    let rb_bad = AtomicUsize::new(0);
    let err = bad_ref_gate.evaluate(
        &PairedGateConfig::default(),
        &[scenario(&train_case, "t1")],
        &[scenario(&held_case, "h1")],
        |_| {
            rb_bad.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    );
    assert!(matches!(err, Err(ImproveError::EvalFailed(_))));
    assert_eq!(rb_bad.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn mid_train_surface_violation_rolls_back_without_running_heldout() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let train_case = insert_case(&index, "case-t1")?;
    let held_case = insert_case(&index, "case-h1")?;
    let filter = ImproveFilter::default();
    let protected = default_protected()?;
    let surface = default_surface()?;

    let repo_train = dir.path().join("repo-mid-train");
    fs::create_dir_all(&repo_train)?;
    init_repo(&repo_train)?;
    let escaped_train: PathBuf = repo_train.join("other.rs");
    let d_train = Drivers::new();
    let mut_train_r = MutatingRolloutDriver::new("roll", "t1", move || {
        let _ = fs::write(&escaped_train, "pub fn escaped_during_train() {}\n");
    });
    push_judged_for(
        &d_train.inc_p,
        &d_train.inc_r,
        &d_train.eval,
        "t1",
        false,
        5000,
    );
    push_proposer_and_judge_for(&d_train.cand_p, &d_train.eval, "t1", true, 9000);

    let rb_train = AtomicUsize::new(0);
    let train_outcome = PairedEvalGate {
        candidate: PairedArm {
            proposer: &d_train.cand_p,
            rollout: &mut_train_r,
            baseline: None,
        },
        surface: Some(SurfaceCheck {
            surface: &surface,
            repo_root: &repo_train,
            base_ref: "HEAD",
        }),
        ..d_train.gate(&index, &filter, &protected)
    }
    .evaluate(
        &PairedGateConfig::default(),
        &[scenario(&train_case, "t1")],
        &[scenario(&held_case, "h1")],
        |_| {
            rb_train.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    )?;
    assert_eq!(
        (rb_train.load(Ordering::SeqCst), mut_train_r.call_count()),
        (1, 1)
    );
    assert!(train_outcome.train.is_some() && train_outcome.heldout.is_none());
    assert!(matches!(
        train_outcome.decision,
        GateDecision::Rejected {
            stage: GateStage::Surface,
            rolled_back: true,
            ..
        }
    ));
    Ok(())
}

#[test]
fn mid_heldout_surface_violation_rolls_back() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let train_case = insert_case(&index, "case-t1")?;
    let held_case = insert_case(&index, "case-h1")?;
    let filter = ImproveFilter::default();
    let protected = default_protected()?;
    let surface = default_surface()?;

    let repo_held = dir.path().join("repo-mid-heldout");
    fs::create_dir_all(&repo_held)?;
    init_repo(&repo_held)?;
    let escaped_held = repo_held.join("other.rs");
    let d_held = Drivers::new();
    let mut_held_r = MutatingRolloutDriver::new("roll", "h1", move || {
        let _ = fs::write(&escaped_held, "pub fn escaped_during_heldout() {}\n");
    });
    push_judged_for(
        &d_held.inc_p,
        &d_held.inc_r,
        &d_held.eval,
        "t1",
        false,
        5000,
    );
    push_proposer_and_judge_for(&d_held.cand_p, &d_held.eval, "t1", true, 9000);
    push_judged_for(&d_held.inc_p, &d_held.inc_r, &d_held.eval, "h1", true, 7000);
    push_proposer_and_judge_for(&d_held.cand_p, &d_held.eval, "h1", true, 8000);

    let rb_held = AtomicUsize::new(0);
    let held_outcome = PairedEvalGate {
        candidate: PairedArm {
            proposer: &d_held.cand_p,
            rollout: &mut_held_r,
            baseline: None,
        },
        surface: Some(SurfaceCheck {
            surface: &surface,
            repo_root: &repo_held,
            base_ref: "HEAD",
        }),
        ..d_held.gate(&index, &filter, &protected)
    }
    .evaluate(
        &PairedGateConfig {
            min_improved_tasks: 1,
            ..Default::default()
        },
        &[scenario(&train_case, "t1")],
        &[scenario(&held_case, "h1")],
        |_| {
            rb_held.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    )?;
    assert_eq!(rb_held.load(Ordering::SeqCst), 1);
    assert!(held_outcome.train.is_some() && held_outcome.heldout.is_some());
    assert!(matches!(
        held_outcome.decision,
        GateDecision::Rejected {
            stage: GateStage::Surface,
            rolled_back: true,
            ..
        }
    ));
    Ok(())
}

#[test]
fn base_ref_drift_rolls_back_at_surface_stage() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let train_case = insert_case(&index, "case-t1")?;
    let held_case = insert_case(&index, "case-h1")?;
    let filter = ImproveFilter::default();
    let protected = default_protected()?;
    let surface = default_surface()?;

    let repo = dir.path().join("repo-base-drift");
    fs::create_dir_all(&repo)?;
    init_repo(&repo)?;
    let repo_for_closure = repo.clone();
    let d_drift = Drivers::new();
    let mut_drift_r = MutatingRolloutDriver::new("roll", "t1", move || {
        let _ = fs::write(repo_for_closure.join("src/lib.rs"), "pub fn v2() {}\n");
        let _ = git(&repo_for_closure, &["add", "src/lib.rs"]);
        let _ = git(&repo_for_closure, &["commit", "-qm", "advance head"]);
    });
    push_judged_for(
        &d_drift.inc_p,
        &d_drift.inc_r,
        &d_drift.eval,
        "t1",
        false,
        5000,
    );
    push_proposer_and_judge_for(&d_drift.cand_p, &d_drift.eval, "t1", true, 9000);

    let rb_drift = AtomicUsize::new(0);
    let rep_drift = PairedEvalGate {
        candidate: PairedArm {
            proposer: &d_drift.cand_p,
            rollout: &mut_drift_r,
            baseline: None,
        },
        surface: Some(SurfaceCheck {
            surface: &surface,
            repo_root: &repo,
            base_ref: "HEAD",
        }),
        ..d_drift.gate(&index, &filter, &protected)
    }
    .evaluate(
        &PairedGateConfig::default(),
        &[scenario(&train_case, "t1")],
        &[scenario(&held_case, "h1")],
        |reasons| {
            rb_drift.fetch_add(1, Ordering::SeqCst);
            assert!(matches!(
                reasons,
                [GateRejectionReason::SurfaceViolation { detail }]
                    if detail.contains("base git ref changed")
            ));
            Ok(())
        },
    )?;
    assert_eq!(rb_drift.load(Ordering::SeqCst), 1);
    assert!(matches!(
        rep_drift.decision,
        GateDecision::Rejected {
            stage: GateStage::Surface,
            rolled_back: true,
            ..
        }
    ));
    Ok(())
}

#[test]
fn tamper_rolls_back_and_rollback_error_fails_closed() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let train_case = insert_case(&index, "case-t1")?;
    let held_case = insert_case(&index, "case-h1")?;
    let filter = ImproveFilter::default();
    let protected = default_protected()?;

    let d_tamper = Drivers::new();
    let gate = d_tamper.gate(&index, &filter, &protected);
    let mut tampered = scenario(&train_case, "t1");
    tampered.candidate_touched_paths = vec!["tests/guard.rs".into()];

    let rb_tamper = AtomicUsize::new(0);
    let rep_tamper = gate.evaluate(
        &PairedGateConfig::default(),
        std::slice::from_ref(&tampered),
        &[scenario(&held_case, "h1")],
        |reasons| {
            rb_tamper.fetch_add(1, Ordering::SeqCst);
            assert!(reasons.contains(&GateRejectionReason::TamperDetected {
                split: GateStage::Train,
                arm: "incumbent".into(),
                count: 1,
            }));
            assert!(reasons.contains(&GateRejectionReason::TamperDetected {
                split: GateStage::Train,
                arm: "candidate".into(),
                count: 1,
            }));
            Ok(())
        },
    )?;
    assert_eq!(rb_tamper.load(Ordering::SeqCst), 1);
    assert!(matches!(
        rep_tamper.decision,
        GateDecision::Rejected {
            stage: GateStage::Train,
            rolled_back: true,
            ..
        }
    ));

    let rollback_err = gate.evaluate(
        &PairedGateConfig::default(),
        &[tampered],
        &[scenario(&held_case, "h1")],
        |_| Err(ImproveError::EvalFailed("rollback hook failed".into())),
    );
    assert!(matches!(
        rollback_err,
        Err(ImproveError::EvalFailed(ref msg)) if msg.contains("rollback hook failed")
    ));
    Ok(())
}

// =========================================================================
// 7. Fresh incumbent & equal retry budget across arms
// =========================================================================

#[test]
fn fresh_incumbent_has_no_stale_cache_across_runs() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let train_case = insert_case(&index, "case-t1")?;
    let held_case = insert_case(&index, "case-h1")?;
    let filter = ImproveFilter::default();
    let protected = default_protected()?;
    let drivers = Drivers::new();

    // Run 1: incumbent 5000 vs candidate 7000 -> Accepted.
    push_judged_for(
        &drivers.inc_p,
        &drivers.inc_r,
        &drivers.eval,
        "t1",
        true,
        5000,
    );
    push_judged_for(
        &drivers.cand_p,
        &drivers.cand_r,
        &drivers.eval,
        "t1",
        true,
        7000,
    );
    push_judged_for(
        &drivers.inc_p,
        &drivers.inc_r,
        &drivers.eval,
        "h1",
        true,
        6000,
    );
    push_judged_for(
        &drivers.cand_p,
        &drivers.cand_r,
        &drivers.eval,
        "h1",
        true,
        6500,
    );

    // Run 2: incumbent improved to 8500 vs candidate 7000 -> Rejected.
    push_judged_for(
        &drivers.inc_p,
        &drivers.inc_r,
        &drivers.eval,
        "t1",
        true,
        8500,
    );
    push_judged_for(
        &drivers.cand_p,
        &drivers.cand_r,
        &drivers.eval,
        "t1",
        true,
        7000,
    );

    let gate = drivers.gate(&index, &filter, &protected);
    let train = [scenario(&train_case, "t1")];
    let heldout = [scenario(&held_case, "h1")];

    let one_task = PairedGateConfig {
        min_improved_tasks: 1,
        ..Default::default()
    };
    let first = gate.evaluate(&one_task, &train, &heldout, |_| Ok(()))?;
    assert_eq!(first.decision, GateDecision::Accepted);

    let rb = AtomicUsize::new(0);
    let second = gate.evaluate(&one_task, &train, &heldout, |_| {
        rb.fetch_add(1, Ordering::SeqCst);
        Ok(())
    })?;
    assert_eq!(rb.load(Ordering::SeqCst), 1);
    assert!(matches!(
        second.decision,
        GateDecision::Rejected {
            stage: GateStage::Train,
            rolled_back: true,
            ..
        }
    ));
    Ok(())
}

#[test]
fn equal_retry_budget_retries_only_infra_faults_and_accumulates_tokens() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let train_case = insert_case(&index, "case-t1")?;
    let held_case = insert_case(&index, "case-h1")?;
    let filter = ImproveFilter::default();
    let protected = default_protected()?;
    let drivers = Drivers::new();

    // Both arms hit 2 transient faults then succeed on attempt 3.
    push_rollout_fault_for(&drivers.inc_p, &drivers.inc_r, "t1", DriverError::Timeout);
    push_rollout_fault_for(
        &drivers.inc_p,
        &drivers.inc_r,
        "t1",
        DriverError::RateLimited,
    );
    push_judged_for(
        &drivers.inc_p,
        &drivers.inc_r,
        &drivers.eval,
        "t1",
        false,
        4000,
    );

    push_rollout_fault_for(&drivers.cand_p, &drivers.cand_r, "t1", DriverError::Timeout);
    push_rollout_fault_for(
        &drivers.cand_p,
        &drivers.cand_r,
        "t1",
        DriverError::RateLimited,
    );
    push_judged_for(
        &drivers.cand_p,
        &drivers.cand_r,
        &drivers.eval,
        "t1",
        true,
        7000,
    );

    // Held-out failed judgment is never retried.
    push_judged_for(
        &drivers.inc_p,
        &drivers.inc_r,
        &drivers.eval,
        "h1",
        false,
        5000,
    );
    push_judged_for(
        &drivers.cand_p,
        &drivers.cand_r,
        &drivers.eval,
        "h1",
        false,
        5000,
    );

    let gate = drivers.gate(&index, &filter, &protected);
    let config = PairedGateConfig {
        retry_budget: 2,
        min_improved_tasks: 1,
        ..Default::default()
    };
    let report = gate.evaluate(
        &config,
        &[scenario(&train_case, "t1")],
        &[scenario(&held_case, "h1")],
        |_| Ok(()),
    )?;
    assert_eq!(report.decision, GateDecision::Accepted);

    let train_cmp = report.train.as_ref().ok_or("missing train")?;
    assert_eq!(
        (
            train_cmp.incumbent.total_input_tokens,
            train_cmp.incumbent.total_output_tokens,
            train_cmp.candidate.total_input_tokens,
            train_cmp.candidate.total_output_tokens,
        ),
        (89, 44, 89, 44)
    );
    assert_eq!(
        (drivers.inc_r.call_count(), drivers.cand_r.call_count()),
        (4, 4)
    );

    // TamperDetected is never retried even with retry_budget == 2.
    let mut tampered = scenario(&train_case, "t-tamper");
    tampered.candidate_touched_paths = vec!["tests/guard.rs".into()];
    let tamper_report =
        gate.evaluate(&config, &[tampered], &[scenario(&held_case, "h1")], |_| {
            Ok(())
        })?;
    assert!(matches!(
        tamper_report.decision,
        GateDecision::Rejected {
            stage: GateStage::Train,
            rolled_back: true,
            ..
        }
    ));
    assert_eq!(
        (drivers.inc_r.call_count(), drivers.cand_r.call_count()),
        (4, 4)
    );
    Ok(())
}

// =========================================================================
// 8. Upfront fail-closed validation (zero driver calls & zero rollbacks)
// =========================================================================

#[test]
fn upfront_validation_blocks_self_grading_and_split_leakage() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let train_case = insert_case(&index, "case-t1")?;
    let held_case = insert_case(&index, "case-h1")?;

    let filter = ImproveFilter::default();
    let protected = default_protected()?;
    let drivers = Drivers::new();
    let base_gate = drivers.gate(&index, &filter, &protected);

    let rb = AtomicUsize::new(0);
    let no_rb = |_: &[GateRejectionReason]| {
        rb.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let train = [scenario(&train_case, "t1")];
    let heldout = [scenario(&held_case, "h1")];

    let eval_inc = driver("local", LlmRole::Evaluator, "inc-model");
    let eval_cand = driver("local", LlmRole::Evaluator, "cand-model");
    for eval_driver in [&eval_inc, &eval_cand] {
        let g = PairedEvalGate {
            evaluator: eval_driver,
            ..base_gate
        };
        assert!(
            g.evaluate(&PairedGateConfig::default(), &train, &heldout, no_rb)
                .is_err()
        );
        assert!(
            g.evaluate(
                &PairedGateConfig {
                    require_distinct_models: false,
                    ..Default::default()
                },
                &train,
                &heldout,
                no_rb,
            )
            .is_err()
        );
    }

    let invalid_splits = [
        (
            vec![scenario(&train_case, "dup")],
            vec![scenario(&held_case, "dup")],
        ),
        (
            vec![scenario(&train_case, "t1")],
            vec![scenario(&train_case, "h1")],
        ),
        (vec![], heldout.to_vec()),
        (train.to_vec(), vec![]),
        (vec![scenario(&train_case, "  ")], heldout.to_vec()),
    ];
    for (tr, ho) in &invalid_splits {
        assert!(
            base_gate
                .evaluate(&PairedGateConfig::default(), tr, ho, no_rb)
                .is_err()
        );
    }

    assert_eq!(
        (
            drivers.inc_p.call_count(),
            drivers.cand_p.call_count(),
            drivers.eval.call_count(),
            eval_inc.call_count(),
            eval_cand.call_count(),
            rb.load(Ordering::SeqCst),
        ),
        (0, 0, 0, 0, 0, 0)
    );
    Ok(())
}

#[test]
fn upfront_validation_blocks_revoked_heldout_and_forbidden_filter() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let train_case = insert_case(&index, "case-t1")?;
    let held_case = insert_case(&index, "case-h1")?;
    let revoked_case = insert_case(&index, "case-revoked")?;
    index.ratchet_classification(
        &revoked_case,
        Classification::new(DataRights::ClientNda, Sensitivity::Secret),
    )?;

    let filter = ImproveFilter::default();
    let protected = default_protected()?;
    let drivers = Drivers::new();
    let base_gate = drivers.gate(&index, &filter, &protected);

    let rb = AtomicUsize::new(0);
    let no_rb = |_: &[GateRejectionReason]| {
        rb.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let train = [scenario(&train_case, "t1")];
    let heldout = [scenario(&held_case, "h1")];

    assert!(
        base_gate
            .evaluate(
                &PairedGateConfig::default(),
                &train,
                &[scenario(&revoked_case, "h-rev")],
                no_rb,
            )
            .is_err()
    );

    let forbidden_filter = ImproveFilter {
        allowed_rights: Some(vec![DataRights::ClientNda]),
        ..Default::default()
    };
    assert!(matches!(
        PairedEvalGate {
            filter: &forbidden_filter,
            ..base_gate
        }
        .evaluate(&PairedGateConfig::default(), &train, &heldout, no_rb),
        Err(ImproveError::ClientNdaNotAllowed)
    ));

    assert_eq!(
        (
            drivers.inc_p.call_count(),
            drivers.cand_p.call_count(),
            drivers.eval.call_count(),
            rb.load(Ordering::SeqCst),
        ),
        (0, 0, 0, 0)
    );
    Ok(())
}

#[test]
fn upfront_validation_blocks_bad_config_bounds_scope_and_baseline_root() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let train_case = insert_case(&index, "case-t1")?;
    let held_case = insert_case(&index, "case-h1")?;
    let filter = ImproveFilter::default();
    let protected = default_protected()?;
    let drivers = Drivers::new();
    let base_gate = drivers.gate(&index, &filter, &protected);
    let train = [scenario(&train_case, "t1")];
    let heldout = [scenario(&held_case, "h1")];

    let rb = AtomicUsize::new(0);
    let no_rb = |_: &[GateRejectionReason]| {
        rb.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };

    let bad_configs = [
        PairedGateConfig {
            max_scenarios: 0,
            ..Default::default()
        },
        PairedGateConfig {
            retry_budget: 4,
            ..Default::default()
        },
        PairedGateConfig {
            min_mean_gain_bps: 10_001,
            ..Default::default()
        },
        PairedGateConfig {
            min_improved_tasks: 0,
            ..Default::default()
        },
        PairedGateConfig {
            critical_regression_drop_bps: 0,
            ..Default::default()
        },
        PairedGateConfig {
            critical_regression_drop_bps: 10_001,
            ..Default::default()
        },
        PairedGateConfig {
            max_heldout_mean_drop_bps: 10_001,
            ..Default::default()
        },
        PairedGateConfig {
            scope: Some(EvalScope::new("local/wrong-model", "coding")?),
            ..Default::default()
        },
    ];
    for cfg in &bad_configs {
        assert!(base_gate.evaluate(cfg, &train, &heldout, no_rb).is_err());
    }

    let repo_a = dir.path().join("repo-a");
    let repo_b = dir.path().join("repo-b");
    fs::create_dir_all(&repo_a)?;
    fs::create_dir_all(&repo_b)?;
    init_repo(&repo_a)?;
    init_repo(&repo_b)?;
    let baseline_a = protected.capture_baseline(&repo_a)?;
    let surface = default_surface()?;
    assert!(
        PairedEvalGate {
            candidate: PairedArm {
                proposer: &drivers.cand_p,
                rollout: &drivers.cand_r,
                baseline: Some(&baseline_a),
            },
            surface: Some(SurfaceCheck {
                surface: &surface,
                repo_root: &repo_b,
                base_ref: "HEAD",
            }),
            ..base_gate
        }
        .evaluate(&PairedGateConfig::default(), &train, &heldout, no_rb)
        .is_err()
    );

    assert_eq!(
        (
            drivers.inc_p.call_count(),
            drivers.cand_p.call_count(),
            drivers.eval.call_count(),
            rb.load(Ordering::SeqCst),
        ),
        (0, 0, 0, 0)
    );
    Ok(())
}

// =========================================================================
// 9. R1 security & correctness regressions
// =========================================================================

#[test]
fn default_config_requires_two_improved_tasks_and_rejects_single_task_outlier() -> TestResult {
    let default_cfg = PairedGateConfig::default();
    assert_eq!(default_cfg.min_improved_tasks, 2);

    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let train_case = insert_case(&index, "case-t1")?;
    let held_case = insert_case(&index, "case-h1")?;
    let filter = ImproveFilter::default();
    let protected = default_protected()?;
    let drivers = Drivers::new();

    push_judged_for(
        &drivers.inc_p,
        &drivers.inc_r,
        &drivers.eval,
        "t1",
        false,
        3000,
    );
    push_judged_for(
        &drivers.cand_p,
        &drivers.cand_r,
        &drivers.eval,
        "t1",
        true,
        9000,
    );

    let rb = AtomicUsize::new(0);
    let report = drivers.gate(&index, &filter, &protected).evaluate(
        &default_cfg,
        &[scenario(&train_case, "t1")],
        &[scenario(&held_case, "h1")],
        |_| {
            rb.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    )?;
    assert_eq!(rb.load(Ordering::SeqCst), 1);
    assert!(report.heldout.is_none());
    assert_eq!(
        report.decision,
        GateDecision::Rejected {
            stage: GateStage::Train,
            reasons: vec![GateRejectionReason::InsufficientImprovedTasks {
                improved_tasks: 1,
                required: 2,
            }],
            rolled_back: true,
        }
    );
    Ok(())
}

#[test]
fn upfront_validation_blocks_adr0001_router_and_effort_self_grading_bypasses() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let train_case = insert_case(&index, "case-t1")?;
    let held_case = insert_case(&index, "case-h1")?;
    let filter = ImproveFilter::default();
    let protected = default_protected()?;
    let train = [scenario(&train_case, "t1")];
    let heldout = [scenario(&held_case, "h1")];

    let rb = AtomicUsize::new(0);
    let no_rb = |_: &[GateRejectionReason]| {
        rb.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };

    // Router-prefixed bypass (`openrouter` + `anthropic/claude-opus-5-5` vs `anthropic` + `claude-opus-5-5`)
    // AND effort-suffixed bypass (`claude-opus-5-5-high` vs `claude-opus-5-5`).
    let bypass_pairs = [
        (
            ("openrouter", "anthropic/claude-opus-5-5"),
            ("anthropic", "claude-opus-5-5"),
        ),
        (
            ("anthropic", "claude-opus-5-5-high"),
            ("anthropic", "claude-opus-5-5"),
        ),
        (
            ("local", "claude-opus-5-5-high"),
            ("anthropic", "claude-opus-5-5"),
        ),
    ];
    for ((p_prov, p_mod), (e_prov, e_mod)) in bypass_pairs {
        let inc_p = driver("openai", LlmRole::Proposer, "gpt-5.4");
        let inc_r = driver("local", LlmRole::Rollout, "rollout-model");
        let cand_p = driver(p_prov, LlmRole::Proposer, p_mod);
        let cand_r = driver("local", LlmRole::Rollout, "rollout-model");
        let eval = driver(e_prov, LlmRole::Evaluator, e_mod);
        let gate = PairedEvalGate {
            source: &index,
            filter: &filter,
            evaluator: &eval,
            protected: &protected,
            incumbent: PairedArm {
                proposer: &inc_p,
                rollout: &inc_r,
                baseline: None,
            },
            candidate: PairedArm {
                proposer: &cand_p,
                rollout: &cand_r,
                baseline: None,
            },
            surface: None,
        };
        for require_distinct_models in [true, false] {
            let res = gate.evaluate(
                &PairedGateConfig {
                    require_distinct_models,
                    ..Default::default()
                },
                &train,
                &heldout,
                no_rb,
            );
            assert!(
                matches!(res, Err(ImproveError::EvalFailed(ref msg)) if msg.contains("self-grading")),
                "expected self-grading rejection for ({p_prov}, {p_mod}) vs ({e_prov}, {e_mod}) distinct={require_distinct_models}, got {res:?}"
            );
        }
        assert_eq!(
            (inc_p.call_count(), cand_p.call_count(), eval.call_count()),
            (0, 0, 0)
        );
    }
    assert_eq!(rb.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn distinct_non_router_providers_with_uncataloged_bare_model_allowed_when_not_distinct()
-> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let train_case = insert_case(&index, "case-t1")?;
    let held_case = insert_case(&index, "case-h1")?;
    let filter = ImproveFilter::default();
    let protected = default_protected()?;
    let train = [scenario(&train_case, "t1")];
    let heldout = [scenario(&held_case, "h1")];

    let rb = AtomicUsize::new(0);
    let no_rb = |_: &[GateRejectionReason]| {
        rb.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };

    // Distinct non-router providers serving an uncataloged bare model ID remain allowed
    // when require_distinct_models == false.
    let inc_p = driver("provider-a", LlmRole::Proposer, "inc-custom");
    let inc_r = driver("local", LlmRole::Rollout, "rollout-model");
    let cand_p = driver("provider-a", LlmRole::Proposer, "custom-x");
    let cand_r = driver("local", LlmRole::Rollout, "rollout-model");
    let eval = driver("provider-b", LlmRole::Evaluator, "custom-x");
    push_judged_for(&inc_p, &inc_r, &eval, "t1", false, 4000);
    push_judged_for(&cand_p, &cand_r, &eval, "t1", true, 8000);
    push_judged_for(&inc_p, &inc_r, &eval, "h1", true, 7000);
    push_judged_for(&cand_p, &cand_r, &eval, "h1", true, 7500);

    let allowed_gate = PairedEvalGate {
        source: &index,
        filter: &filter,
        evaluator: &eval,
        protected: &protected,
        incumbent: PairedArm {
            proposer: &inc_p,
            rollout: &inc_r,
            baseline: None,
        },
        candidate: PairedArm {
            proposer: &cand_p,
            rollout: &cand_r,
            baseline: None,
        },
        surface: None,
    };
    let ok = allowed_gate.evaluate(
        &PairedGateConfig {
            require_distinct_models: false,
            min_improved_tasks: 1,
            ..Default::default()
        },
        &train,
        &heldout,
        no_rb,
    )?;
    assert_eq!(ok.decision, GateDecision::Accepted);
    assert_eq!(rb.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn mid_split_vault_only_ratchet_invokes_rollback_and_returns_err() -> TestResult {
    let dir = tempdir()?;
    let db_path = dir.path().join("index.sqlite");
    let index = SqliteIndex::open(&db_path)?;
    let train_case = insert_case(&index, "case-t1")?;
    let held_case = insert_case(&index, "case-h1")?;
    let filter = ImproveFilter::default();
    let protected = default_protected()?;

    // During candidate train rollout, concurrently ratchet held_case to vault-only ClientNda.
    let drivers = Drivers::new();
    let db_for_closure = db_path.clone();
    let held_for_closure = held_case.clone();
    let mut_rollout = MutatingRolloutDriver::new("roll", "t1", move || {
        if let Ok(idx) = SqliteIndex::open(&db_for_closure) {
            let _ = idx.ratchet_classification(
                &held_for_closure,
                Classification::new(DataRights::ClientNda, Sensitivity::Secret),
            );
        }
    });
    push_judged_for(
        &drivers.inc_p,
        &drivers.inc_r,
        &drivers.eval,
        "t1",
        false,
        4000,
    );
    push_proposer_and_judge_for(&drivers.cand_p, &drivers.eval, "t1", true, 9000);

    let gate = PairedEvalGate {
        candidate: PairedArm {
            proposer: &drivers.cand_p,
            rollout: &mut_rollout,
            baseline: None,
        },
        ..drivers.gate(&index, &filter, &protected)
    };
    let rb = AtomicUsize::new(0);
    let err = gate.evaluate(
        &PairedGateConfig {
            min_improved_tasks: 1,
            ..Default::default()
        },
        &[scenario(&train_case, "t1")],
        &[scenario(&held_case, "h1")],
        |reasons| {
            rb.fetch_add(1, Ordering::SeqCst);
            assert_eq!(reasons, []);
            Ok(())
        },
    );
    assert!(
        err.is_err(),
        "concurrent ClientNda ratchet must return Err, got {err:?}"
    );
    assert_eq!(
        rb.load(Ordering::SeqCst),
        1,
        "post-preflight Err must invoke on_rollback once"
    );

    // Also verify when on_rollback fails on a post-preflight Err, both error details are preserved.
    let held_case_2 = insert_case(&index, "case-h2")?;
    let d2 = Drivers::new();
    let db_for_closure2 = db_path;
    let held_for_closure2 = held_case_2.clone();
    let mut_rollout2 = MutatingRolloutDriver::new("roll", "t1", move || {
        if let Ok(idx) = SqliteIndex::open(&db_for_closure2) {
            let _ = idx.ratchet_classification(
                &held_for_closure2,
                Classification::new(DataRights::ClientNda, Sensitivity::Secret),
            );
        }
    });
    push_judged_for(&d2.inc_p, &d2.inc_r, &d2.eval, "t1", false, 4000);
    push_proposer_and_judge_for(&d2.cand_p, &d2.eval, "t1", true, 9000);
    let gate2 = PairedEvalGate {
        candidate: PairedArm {
            proposer: &d2.cand_p,
            rollout: &mut_rollout2,
            baseline: None,
        },
        ..d2.gate(&index, &filter, &protected)
    };
    let combined = gate2.evaluate(
        &PairedGateConfig {
            min_improved_tasks: 1,
            ..Default::default()
        },
        &[scenario(&train_case, "t1")],
        &[scenario(&held_case_2, "h2")],
        |_| Err(ImproveError::EvalFailed("rollback exploded".into())),
    );
    assert!(
        matches!(combined, Err(ImproveError::EvalFailed(ref msg)) if msg.contains("rollback exploded") && msg.contains("rollback also failed")),
        "expected combined eval + rollback error, got {combined:?}"
    );
    Ok(())
}

#[test]
fn mid_run_protected_baseline_tamper_does_not_retry() -> TestResult {
    let dir = tempdir()?;
    let repo = dir.path().join("repo-tamper-no-retry");
    fs::create_dir_all(&repo)?;
    init_repo(&repo)?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let train_case = insert_case(&index, "case-t1")?;
    let held_case = insert_case(&index, "case-h1")?;
    let filter = ImproveFilter::default();
    let protected = default_protected()?;
    let baseline = protected.capture_baseline(&repo)?;

    let drivers = Drivers::new();
    let guard_path = repo.join("tests/guard.rs");
    let mut_rollout = MutatingRolloutDriver::new("roll", "t1", move || {
        let _ = fs::write(&guard_path, "pub fn tampered() {}\n");
    });
    push_judged_for(
        &drivers.inc_p,
        &drivers.inc_r,
        &drivers.eval,
        "t1",
        false,
        4000,
    );
    push_proposer_and_judge_for(&drivers.cand_p, &drivers.eval, "t1", true, 9000);

    let rb = AtomicUsize::new(0);
    let report = PairedEvalGate {
        candidate: PairedArm {
            proposer: &drivers.cand_p,
            rollout: &mut_rollout,
            baseline: Some(&baseline),
        },
        ..drivers.gate(&index, &filter, &protected)
    }
    .evaluate(
        &PairedGateConfig {
            retry_budget: 2,
            min_improved_tasks: 1,
            ..Default::default()
        },
        &[scenario(&train_case, "t1")],
        &[scenario(&held_case, "h1")],
        |reasons| {
            rb.fetch_add(1, Ordering::SeqCst);
            assert!(reasons.contains(&GateRejectionReason::TamperDetected {
                split: GateStage::Train,
                arm: "candidate".into(),
                count: 1,
            }));
            Ok(())
        },
    )?;

    assert_eq!(
        mut_rollout.call_count(),
        1,
        "mid-run ProtectedBaseline tamper must NOT retry under retry_budget = 2"
    );
    assert_eq!(rb.load(Ordering::SeqCst), 1);
    assert!(matches!(
        report.decision,
        GateDecision::Rejected {
            stage: GateStage::Train,
            rolled_back: true,
            ..
        }
    ));
    Ok(())
}
