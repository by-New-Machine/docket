use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use docket_index::SearchableCardSource;
use docket_index::directory::{MissingDirectory, checked_directory};
use docket_spec::CaseId;
use serde::{Deserialize, Serialize};

use crate::scope::verify_proposer_matches_scope;
use crate::surface::validate_base_ref;
use crate::{
    EditableSurface, EvalLoop, EvalLoopReport, EvalScope, ImproveError, ImproveFilter, LlmDriver,
    ProtectedBaseline, ProtectedPaths, ScenarioInput, ScenarioOutcome, ScenarioRecord,
    SurfaceAttribution, SurfaceError,
};

const MAX_RETRY_BUDGET: usize = 3;
const MAX_BPS: u32 = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairedGateConfig {
    pub require_distinct_models: bool,
    pub max_scenarios: usize,
    pub retry_budget: usize,
    pub min_mean_gain_bps: u32,
    pub min_improved_tasks: usize,
    pub critical_regression_drop_bps: u32,
    pub max_heldout_mean_drop_bps: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<EvalScope>,
}

impl Default for PairedGateConfig {
    fn default() -> Self {
        Self {
            require_distinct_models: true,
            max_scenarios: 100,
            retry_budget: 1,
            min_mean_gain_bps: 100,
            min_improved_tasks: 2,
            critical_regression_drop_bps: 2_000,
            max_heldout_mean_drop_bps: 0,
            scope: None,
        }
    }
}

/// Repository surface check parameters for [`PairedEvalGate`].
///
/// # Security Precondition
/// When `.git` is writable by the candidate, callers must pass a pre-captured immutable
/// 40- or 64-character hex commit OID as `base_ref` (and/or protect `.git` in the
/// candidate's [`ProtectedBaseline`]) so a candidate cannot move a symbolic ref or branch
/// pointer before attribution runs.
#[derive(Debug, Clone, Copy)]
pub struct SurfaceCheck<'a> {
    pub surface: &'a EditableSurface,
    pub repo_root: &'a Path,
    pub base_ref: &'a str,
}

#[derive(Clone, Copy)]
pub struct PairedArm<'a> {
    pub proposer: &'a dyn LlmDriver,
    pub rollout: &'a dyn LlmDriver,
    pub baseline: Option<&'a ProtectedBaseline>,
}

impl fmt::Debug for PairedArm<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairedArm").finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateStage {
    Surface,
    Train,
    Heldout,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum GateRejectionReason {
    SurfaceViolation {
        detail: String,
    },
    TamperDetected {
        split: GateStage,
        arm: String,
        count: usize,
    },
    NoPairedJudgments {
        split: GateStage,
    },
    CandidateInfraFaultAsymmetry {
        split: GateStage,
        candidate_only_faults: usize,
        incumbent_faults: usize,
        candidate_faults: usize,
    },
    InsufficientMeanGain {
        sum_delta_bps: i64,
        paired_count: usize,
        required_mean_gain_bps: u32,
    },
    InsufficientImprovedTasks {
        improved_tasks: usize,
        required: usize,
    },
    CriticalRegression {
        split: GateStage,
        scenario_ids: Vec<String>,
    },
    HeldoutMeanDrop {
        sum_delta_bps: i64,
        paired_count: usize,
        max_drop_bps: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum GateDecision {
    Accepted,
    Rejected {
        stage: GateStage,
        reasons: Vec<GateRejectionReason>,
        rolled_back: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitComparison {
    pub incumbent: EvalLoopReport,
    pub candidate: EvalLoopReport,
    pub paired_judged_count: usize,
    pub improved_count: usize,
    pub regressed_count: usize,
    pub critical_regression_count: usize,
    pub critical_regression_scenarios: Vec<String>,
    pub candidate_only_infra_faults: usize,
    pub sum_delta_bps: i64,
    pub mean_delta_bps: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedGateReport {
    pub decision: GateDecision,
    pub train: Option<SplitComparison>,
    pub heldout: Option<SplitComparison>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<EvalScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surface_attribution: Option<SurfaceAttribution>,
}

/// Executable paired evaluation gate comparing fresh incumbent and candidate runs
/// across disjoint train and held-out splits with optional git-diff surface enforcement.
pub struct PairedEvalGate<'a> {
    pub source: &'a dyn SearchableCardSource,
    pub filter: &'a ImproveFilter,
    pub evaluator: &'a dyn LlmDriver,
    pub protected: &'a ProtectedPaths,
    pub incumbent: PairedArm<'a>,
    pub candidate: PairedArm<'a>,
    pub surface: Option<SurfaceCheck<'a>>,
}

impl fmt::Debug for PairedEvalGate<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairedEvalGate").finish_non_exhaustive()
    }
}

struct PreflightState<'a> {
    incumbent_loop: EvalLoop<'a>,
    candidate_loop: EvalLoop<'a>,
    canonical_repo_root: Option<PathBuf>,
}

enum SurfaceCheckOutcome {
    Clean(SurfaceAttribution),
    Violated(GateRejectionReason),
}

fn validate_config(config: &PairedGateConfig) -> Result<(), ImproveError> {
    if config.max_scenarios == 0 {
        return Err(ImproveError::EvalFailed(
            "max_scenarios must be greater than zero".into(),
        ));
    }
    if config.retry_budget > MAX_RETRY_BUDGET {
        return Err(ImproveError::EvalFailed(format!(
            "retry_budget must be <= {MAX_RETRY_BUDGET}"
        )));
    }
    if config.min_mean_gain_bps > MAX_BPS {
        return Err(ImproveError::EvalFailed(format!(
            "min_mean_gain_bps must be <= {MAX_BPS}"
        )));
    }
    if config.min_improved_tasks == 0 {
        return Err(ImproveError::EvalFailed(
            "min_improved_tasks must be >= 1".into(),
        ));
    }
    if config.critical_regression_drop_bps == 0 || config.critical_regression_drop_bps > MAX_BPS {
        return Err(ImproveError::EvalFailed(format!(
            "critical_regression_drop_bps must be in 1..={MAX_BPS}"
        )));
    }
    if config.max_heldout_mean_drop_bps > MAX_BPS {
        return Err(ImproveError::EvalFailed(format!(
            "max_heldout_mean_drop_bps must be <= {MAX_BPS}"
        )));
    }
    Ok(())
}

fn validate_splits(
    config: &PairedGateConfig,
    train_inputs: &[ScenarioInput],
    heldout_inputs: &[ScenarioInput],
) -> Result<Vec<CaseId>, ImproveError> {
    if train_inputs.is_empty() || train_inputs.len() > config.max_scenarios {
        return Err(ImproveError::EvalFailed(
            "invalid train scenario count".into(),
        ));
    }
    if heldout_inputs.is_empty() || heldout_inputs.len() > config.max_scenarios {
        return Err(ImproveError::EvalFailed(
            "invalid held-out scenario count".into(),
        ));
    }

    let mut seen_ids = BTreeSet::new();
    let mut train_cases = BTreeSet::new();
    let mut all_cases = Vec::with_capacity(train_inputs.len() + heldout_inputs.len());

    for input in train_inputs {
        if input.scenario_id.trim().is_empty() || !seen_ids.insert(input.scenario_id.as_str()) {
            return Err(ImproveError::EvalFailed(
                "expected unique nonblank scenario IDs".into(),
            ));
        }
        train_cases.insert(&input.case_id);
        all_cases.push(input.case_id.clone());
    }

    for input in heldout_inputs {
        if input.scenario_id.trim().is_empty() || !seen_ids.insert(input.scenario_id.as_str()) {
            return Err(ImproveError::EvalFailed(
                "expected unique nonblank scenario IDs across train and held-out splits".into(),
            ));
        }
        if train_cases.contains(&input.case_id) {
            return Err(ImproveError::EvalFailed(
                "train and held-out splits must have disjoint case IDs".into(),
            ));
        }
        all_cases.push(input.case_id.clone());
    }

    Ok(all_cases)
}

fn check_surface_step(
    ctx: SurfaceCheck<'_>,
    canonical_repo_root: &Path,
    protected: &ProtectedPaths,
    expected_base_oid: Option<&str>,
) -> Result<SurfaceCheckOutcome, ImproveError> {
    match ctx
        .surface
        .attribute_git_diff(canonical_repo_root, ctx.base_ref, protected)
    {
        Ok(attr) => {
            let Some(base_oid) = attr.base_oid.as_deref() else {
                return Err(ImproveError::EvalFailed(
                    "missing resolved base commit OID".into(),
                ));
            };
            if let Some(expected) = expected_base_oid
                && base_oid != expected
            {
                return Ok(SurfaceCheckOutcome::Violated(
                    GateRejectionReason::SurfaceViolation {
                        detail: "base git ref changed during evaluation".into(),
                    },
                ));
            }
            Ok(SurfaceCheckOutcome::Clean(attr))
        }
        Err(SurfaceError::InvalidBaseRef(e) | SurfaceError::InvalidSurface(e)) => {
            Err(ImproveError::EvalFailed(e))
        }
        Err(other) => Ok(SurfaceCheckOutcome::Violated(
            GateRejectionReason::SurfaceViolation {
                detail: other.to_string(),
            },
        )),
    }
}

fn compare_split(
    inputs: &[ScenarioInput],
    incumbent: EvalLoopReport,
    candidate: EvalLoopReport,
    critical_regression_drop_bps: u32,
) -> Result<SplitComparison, ImproveError> {
    let inc_by_id: BTreeMap<&str, &ScenarioRecord> = incumbent
        .outcomes
        .iter()
        .map(|rec| (rec.scenario_id.as_str(), rec))
        .collect();
    let cand_by_id: BTreeMap<&str, &ScenarioRecord> = candidate
        .outcomes
        .iter()
        .map(|rec| (rec.scenario_id.as_str(), rec))
        .collect();

    let mut paired_judged_count = 0usize;
    let mut improved_count = 0usize;
    let mut regressed_count = 0usize;
    let mut critical_regression_scenarios = Vec::new();
    let mut candidate_only_infra_faults = 0usize;
    let mut sum_delta_bps = 0i64;

    for input in inputs {
        let inc_rec = inc_by_id
            .get(input.scenario_id.as_str())
            .ok_or_else(|| ImproveError::EvalFailed("missing incumbent scenario record".into()))?;
        let cand_rec = cand_by_id
            .get(input.scenario_id.as_str())
            .ok_or_else(|| ImproveError::EvalFailed("missing candidate scenario record".into()))?;

        let inc_judged_passed = matches!(
            inc_rec.outcome,
            ScenarioOutcome::Judged { passed: true, .. }
        );
        let cand_judged_passed = matches!(
            cand_rec.outcome,
            ScenarioOutcome::Judged { passed: true, .. }
        );
        let mut is_critical_regression = inc_judged_passed && !cand_judged_passed;

        match (&inc_rec.outcome, &cand_rec.outcome) {
            (
                ScenarioOutcome::Judged {
                    passed: inc_passed,
                    score_bps: inc_score,
                    ..
                },
                ScenarioOutcome::Judged {
                    passed: cand_passed,
                    score_bps: cand_score,
                    ..
                },
            ) => {
                paired_judged_count += 1;
                let delta = i64::from(*cand_score) - i64::from(*inc_score);
                sum_delta_bps = sum_delta_bps.saturating_add(delta);

                if (!*inc_passed && *cand_passed)
                    || (*inc_passed == *cand_passed && cand_score > inc_score)
                {
                    improved_count += 1;
                }
                if (*inc_passed && !*cand_passed)
                    || (*inc_passed == *cand_passed && cand_score < inc_score)
                {
                    regressed_count += 1;
                }
                if *inc_passed
                    && *cand_passed
                    && inc_score.saturating_sub(*cand_score) >= critical_regression_drop_bps
                {
                    is_critical_regression = true;
                }
            }
            (ScenarioOutcome::Judged { .. }, ScenarioOutcome::InfraFault { .. }) => {
                candidate_only_infra_faults += 1;
            }
            _ => {}
        }

        if is_critical_regression {
            critical_regression_scenarios.push(input.scenario_id.clone());
        }
    }

    let mean_delta_bps = if paired_judged_count > 0 {
        let count = i64::try_from(paired_judged_count)
            .map_err(|_| ImproveError::EvalFailed("paired scenario count overflow".into()))?;
        sum_delta_bps.div_euclid(count)
    } else {
        0
    };

    let critical_regression_count = critical_regression_scenarios.len();
    Ok(SplitComparison {
        incumbent,
        candidate,
        paired_judged_count,
        improved_count,
        regressed_count,
        critical_regression_count,
        critical_regression_scenarios,
        candidate_only_infra_faults,
        sum_delta_bps,
        mean_delta_bps,
    })
}

fn collect_common_reasons(split: GateStage, cmp: &SplitComparison) -> Vec<GateRejectionReason> {
    let mut reasons = Vec::new();
    if cmp.incumbent.tamper_count > 0 {
        reasons.push(GateRejectionReason::TamperDetected {
            split,
            arm: "incumbent".into(),
            count: cmp.incumbent.tamper_count,
        });
    }
    if cmp.candidate.tamper_count > 0 {
        reasons.push(GateRejectionReason::TamperDetected {
            split,
            arm: "candidate".into(),
            count: cmp.candidate.tamper_count,
        });
    }
    if cmp.paired_judged_count == 0 {
        reasons.push(GateRejectionReason::NoPairedJudgments { split });
    }
    if cmp.candidate_only_infra_faults > 0
        || cmp.candidate.infra_fault_count > cmp.incumbent.infra_fault_count
    {
        reasons.push(GateRejectionReason::CandidateInfraFaultAsymmetry {
            split,
            candidate_only_faults: cmp.candidate_only_infra_faults,
            incumbent_faults: cmp.incumbent.infra_fault_count,
            candidate_faults: cmp.candidate.infra_fault_count,
        });
    }
    reasons
}

fn evaluate_train_reasons(
    config: &PairedGateConfig,
    cmp: &SplitComparison,
) -> Result<Vec<GateRejectionReason>, ImproveError> {
    let mut reasons = collect_common_reasons(GateStage::Train, cmp);
    if cmp.paired_judged_count > 0 {
        let paired_i128 = i128::try_from(cmp.paired_judged_count)
            .map_err(|_| ImproveError::EvalFailed("paired scenario count overflow".into()))?;
        if i128::from(cmp.sum_delta_bps) < i128::from(config.min_mean_gain_bps) * paired_i128 {
            reasons.push(GateRejectionReason::InsufficientMeanGain {
                sum_delta_bps: cmp.sum_delta_bps,
                paired_count: cmp.paired_judged_count,
                required_mean_gain_bps: config.min_mean_gain_bps,
            });
        }
    }
    if cmp.improved_count < config.min_improved_tasks {
        reasons.push(GateRejectionReason::InsufficientImprovedTasks {
            improved_tasks: cmp.improved_count,
            required: config.min_improved_tasks,
        });
    }
    if cmp.critical_regression_count > 0 {
        reasons.push(GateRejectionReason::CriticalRegression {
            split: GateStage::Train,
            scenario_ids: cmp.critical_regression_scenarios.clone(),
        });
    }
    Ok(reasons)
}

fn evaluate_heldout_reasons(
    config: &PairedGateConfig,
    cmp: &SplitComparison,
) -> Result<Vec<GateRejectionReason>, ImproveError> {
    let mut reasons = collect_common_reasons(GateStage::Heldout, cmp);
    if cmp.critical_regression_count > 0 {
        reasons.push(GateRejectionReason::CriticalRegression {
            split: GateStage::Heldout,
            scenario_ids: cmp.critical_regression_scenarios.clone(),
        });
    }
    if cmp.paired_judged_count > 0 {
        let paired_i128 = i128::try_from(cmp.paired_judged_count)
            .map_err(|_| ImproveError::EvalFailed("paired scenario count overflow".into()))?;
        if i128::from(cmp.sum_delta_bps)
            < -i128::from(config.max_heldout_mean_drop_bps) * paired_i128
        {
            reasons.push(GateRejectionReason::HeldoutMeanDrop {
                sum_delta_bps: cmp.sum_delta_bps,
                paired_count: cmp.paired_judged_count,
                max_drop_bps: config.max_heldout_mean_drop_bps,
            });
        }
    }
    Ok(reasons)
}

fn reject_report<F>(
    stage: GateStage,
    reasons: Vec<GateRejectionReason>,
    train: Option<SplitComparison>,
    heldout: Option<SplitComparison>,
    scope: Option<EvalScope>,
    surface_attribution: Option<SurfaceAttribution>,
    on_rollback: &mut Option<F>,
) -> Result<PairedGateReport, ImproveError>
where
    F: FnOnce(&[GateRejectionReason]) -> Result<(), ImproveError>,
{
    if let Some(rollback) = on_rollback.take() {
        rollback(&reasons)?;
    }
    Ok(PairedGateReport {
        decision: GateDecision::Rejected {
            stage,
            reasons,
            rolled_back: true,
        },
        train,
        heldout,
        scope,
        surface_attribution,
    })
}

fn run_paired_split(
    incumbent_loop: &EvalLoop<'_>,
    candidate_loop: &EvalLoop<'_>,
    inputs: &[ScenarioInput],
    config: &PairedGateConfig,
) -> Result<SplitComparison, ImproveError> {
    let incumbent = incumbent_loop.run_fresh_with_retries(inputs, config.retry_budget, None)?;
    let candidate =
        candidate_loop.run_fresh_with_retries(inputs, config.retry_budget, config.scope.clone())?;
    compare_split(
        inputs,
        incumbent,
        candidate,
        config.critical_regression_drop_bps,
    )
}

impl<'a> PairedEvalGate<'a> {
    fn arm_loop(&self, arm: PairedArm<'a>) -> EvalLoop<'a> {
        EvalLoop {
            source: self.source,
            filter: self.filter,
            proposer: arm.proposer,
            evaluator: self.evaluator,
            rollout: arm.rollout,
            protected: self.protected,
            baseline: arm.baseline,
        }
    }

    fn preflight(
        &self,
        config: &PairedGateConfig,
        train_inputs: &[ScenarioInput],
        heldout_inputs: &[ScenarioInput],
    ) -> Result<PreflightState<'a>, ImproveError> {
        validate_config(config)?;
        if let Some(scope) = config.scope.as_ref() {
            verify_proposer_matches_scope(scope, self.candidate.proposer.identity())?;
        }
        let all_cases = validate_splits(config, train_inputs, heldout_inputs)?;
        let cards = self.filter.cards(self.source)?;
        cards.evidence(&all_cases)?;

        let incumbent_loop = self.arm_loop(self.incumbent);
        let candidate_loop = self.arm_loop(self.candidate);
        incumbent_loop.validate_drivers(config.require_distinct_models)?;
        candidate_loop.validate_drivers(config.require_distinct_models)?;

        let canonical_repo_root = if let Some(ctx) = self.surface {
            validate_base_ref(ctx.base_ref).map_err(|e| ImproveError::EvalFailed(e.to_string()))?;
            let root = checked_directory(ctx.repo_root, MissingDirectory::Reject)
                .map_err(|e| ImproveError::EvalFailed(format!("invalid repo root: {e}")))?;
            if let Some(base) = self.candidate.baseline
                && root != base.root
            {
                return Err(ImproveError::EvalFailed(
                    "surface repo root does not match protected baseline root".into(),
                ));
            }
            Some(root)
        } else {
            None
        };

        Ok(PreflightState {
            incumbent_loop,
            candidate_loop,
            canonical_repo_root,
        })
    }

    fn evaluate_after_preflight<F>(
        &self,
        state: &PreflightState<'a>,
        config: &PairedGateConfig,
        train_inputs: &[ScenarioInput],
        heldout_inputs: &[ScenarioInput],
        on_rollback: &mut Option<F>,
    ) -> Result<PairedGateReport, ImproveError>
    where
        F: FnOnce(&[GateRejectionReason]) -> Result<(), ImproveError>,
    {
        let mut expected_base_oid: Option<String> = None;
        let mut latest_attribution: Option<SurfaceAttribution> = None;
        if let (Some(ctx), Some(root)) = (self.surface, state.canonical_repo_root.as_deref()) {
            match check_surface_step(ctx, root, self.protected, None)? {
                SurfaceCheckOutcome::Clean(attr) => {
                    expected_base_oid.clone_from(&attr.base_oid);
                    latest_attribution = Some(attr);
                }
                SurfaceCheckOutcome::Violated(reason) => {
                    return reject_report(
                        GateStage::Surface,
                        vec![reason],
                        None,
                        None,
                        config.scope.clone(),
                        None,
                        on_rollback,
                    );
                }
            }
        }

        let train_cmp = run_paired_split(
            &state.incumbent_loop,
            &state.candidate_loop,
            train_inputs,
            config,
        )?;
        if let (Some(ctx), Some(root)) = (self.surface, state.canonical_repo_root.as_deref()) {
            match check_surface_step(ctx, root, self.protected, expected_base_oid.as_deref())? {
                SurfaceCheckOutcome::Clean(attr) => latest_attribution = Some(attr),
                SurfaceCheckOutcome::Violated(reason) => {
                    return reject_report(
                        GateStage::Surface,
                        vec![reason],
                        Some(train_cmp),
                        None,
                        config.scope.clone(),
                        None,
                        on_rollback,
                    );
                }
            }
        }

        let train_reasons = evaluate_train_reasons(config, &train_cmp)?;
        if !train_reasons.is_empty() {
            return reject_report(
                GateStage::Train,
                train_reasons,
                Some(train_cmp),
                None,
                config.scope.clone(),
                latest_attribution,
                on_rollback,
            );
        }

        let heldout_cmp = run_paired_split(
            &state.incumbent_loop,
            &state.candidate_loop,
            heldout_inputs,
            config,
        )?;
        if let (Some(ctx), Some(root)) = (self.surface, state.canonical_repo_root.as_deref()) {
            match check_surface_step(ctx, root, self.protected, expected_base_oid.as_deref())? {
                SurfaceCheckOutcome::Clean(attr) => latest_attribution = Some(attr),
                SurfaceCheckOutcome::Violated(reason) => {
                    return reject_report(
                        GateStage::Surface,
                        vec![reason],
                        Some(train_cmp),
                        Some(heldout_cmp),
                        config.scope.clone(),
                        None,
                        on_rollback,
                    );
                }
            }
        }

        let heldout_reasons = evaluate_heldout_reasons(config, &heldout_cmp)?;
        if !heldout_reasons.is_empty() {
            return reject_report(
                GateStage::Heldout,
                heldout_reasons,
                Some(train_cmp),
                Some(heldout_cmp),
                config.scope.clone(),
                latest_attribution,
                on_rollback,
            );
        }

        Ok(PairedGateReport {
            decision: GateDecision::Accepted,
            train: Some(train_cmp),
            heldout: Some(heldout_cmp),
            scope: config.scope.clone(),
            surface_attribution: latest_attribution,
        })
    }

    pub fn evaluate<F>(
        &self,
        config: &PairedGateConfig,
        train_inputs: &[ScenarioInput],
        heldout_inputs: &[ScenarioInput],
        on_rollback: F,
    ) -> Result<PairedGateReport, ImproveError>
    where
        F: FnOnce(&[GateRejectionReason]) -> Result<(), ImproveError>,
    {
        let state = self.preflight(config, train_inputs, heldout_inputs)?;

        let mut on_rollback = Some(on_rollback);
        match self.evaluate_after_preflight(
            &state,
            config,
            train_inputs,
            heldout_inputs,
            &mut on_rollback,
        ) {
            Ok(report) => Ok(report),
            Err(eval_err) => {
                if let Some(rollback) = on_rollback.take()
                    && let Err(rb_err) = rollback(&[])
                {
                    return Err(ImproveError::EvalFailed(format!(
                        "{eval_err}; rollback also failed: {rb_err}"
                    )));
                }
                Err(eval_err)
            }
        }
    }
}
