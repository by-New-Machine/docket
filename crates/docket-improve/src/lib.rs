mod cards;
mod catalog;
mod checkpoint;
mod cluster;
mod driver;
mod eval;
mod eval_loop;
mod gate;
mod output;
mod proposal;
mod protected;
mod scope;
mod skill_coverage;
mod skill_reach;
mod surface;
mod trajectory;
mod waste;

use std::fmt;

use docket_index::SearchableCardSource;
use docket_spec::{CaseId, DataRights};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use cards::{authorized_cards, for_each_authorized_card};
pub use catalog::{
    CanonicalModelRef, CardCostEstimate, CatalogRefreshOutcome, CatalogRefreshState,
    CostEfficiencyReport, ModelCatalog, ModelCatalogFile, ModelCostSummary, ModelEntry,
    ModelPricing, TokenUsage, format_usd_micros, summarize_cost_efficiency,
};
pub use cluster::cluster_failures;
pub use driver::{
    DriverError, DriverIdentity, LlmDriver, LlmRequest, LlmResponse, LlmRole, SimulatedLlmDriver,
};
pub use eval::{HoldoutConfig, HoldoutReport, evaluate_holdout, evaluate_holdout_filtered};
pub use eval_loop::{
    EvalLoop, EvalLoopConfig, EvalLoopReport, LoopStage, ScenarioInput, ScenarioOutcome,
    ScenarioRecord,
};
pub use gate::{
    GateDecision, GateRejectionReason, GateStage, PairedArm, PairedEvalGate, PairedGateConfig,
    PairedGateReport, SplitComparison, SurfaceCheck,
};
pub use output::write_proposal_atomic;
pub use proposal::{
    NoChangeReason, ProposalDisposition, ProposalGateConfig, ProposalGateReport, ProposalRejection,
    draft_proposal, draft_proposal_scoped, draft_proposals_checked, evaluate_proposal_gate,
};
pub use protected::{ProtectedBaseline, ProtectedPaths, TamperError};
pub use scope::{
    EvalScope, ScopeError, verify_paired_gate_scope, verify_proposal_scope, verify_report_scope,
};
pub use skill_coverage::{
    SkillCoverageAccumulator, SkillCoverageConfig, SkillCoverageReport, SkillCoverageRow,
    analyze_skill_coverage, detect_case_skills,
};
pub use skill_reach::{LabeledTrajectory, SkillReachReport, TriggerSpec, measure_skill_reach};
pub use surface::{EditableModuleSpec, EditableSurface, SurfaceAttribution, SurfaceError};
pub use trajectory::{
    ActualToolCall, ExpectedToolCall, MatchMode, TrajectoryScore, evaluate_trajectory,
    extract_tool_calls,
};
pub use waste::{
    CaseWasteSummary, DEFAULT_MAX_REPORTED_CASES, SanitizedEventSource, ToolWasteSummary,
    WasteAccumulator, WasteConfig, WasteReport, analyze_case_waste, analyze_waste,
};

#[derive(Debug, Error)]
pub enum ImproveError {
    #[error("client_nda is vault-only and cannot be included in allowed_rights")]
    ClientNdaNotAllowed,

    #[error("insufficient evidence: {0}")]
    InsufficientEvidence(String),

    #[error("evaluation failed: {0}")]
    EvalFailed(String),

    #[error("proposal output failed: {0}")]
    Output(#[from] std::io::Error),
}

/// Restricts every improvement step to the intersection of rights and repository.
/// The [`SearchableCardSource`] enforces effective rights and excludes vault-only cases.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImproveFilter {
    /// `None` includes both open and private searchable cases. An empty list selects none.
    pub allowed_rights: Option<Vec<DataRights>>,
    /// Exact repository ID, or `None` for all repositories.
    pub repo_id: Option<String>,
    /// When `false` (default), subagent cases with a `parent_session_id` are excluded from top-level clusters and evals.
    pub include_subagents: bool,
}

impl ImproveFilter {
    pub fn validate(&self) -> Result<(), ImproveError> {
        if self
            .allowed_rights
            .iter()
            .flatten()
            .any(|rights| !rights.allows_agent_read())
        {
            return Err(ImproveError::ClientNdaNotAllowed);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FixLadderLevel {
    TestLinterHook,
    ToolOrCliGuard,
    ProjectRule,
    SharedPolicy,
    PromptHint,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureCluster {
    pub error_tag: String,
    pub case_ids: Vec<CaseId>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalDraft {
    pub proposal_id: String,
    pub error_tag: String,
    pub fix_ladder_level: FixLadderLevel,
    pub target_repo: String,
    pub markdown: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<EvalScope>,
}

pub trait ProposalEngine: Send + Sync {
    fn cluster_failures(&self, min_cases: usize) -> Result<Vec<FailureCluster>, ImproveError>;
    fn draft_proposal(&self, cluster: &FailureCluster) -> Result<ProposalDraft, ImproveError>;
}

/// Applies the same scope to clustering, fresh proposal evidence, and holdout evaluation.
pub struct CardProposalEngine<'a> {
    source: &'a (dyn SearchableCardSource + Sync),
    filter: ImproveFilter,
}

pub use CardProposalEngine as SqliteProposalEngine;

impl fmt::Debug for CardProposalEngine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CardProposalEngine").finish_non_exhaustive()
    }
}

impl<'a> CardProposalEngine<'a> {
    #[must_use]
    pub const fn new(source: &'a (dyn SearchableCardSource + Sync)) -> Self {
        Self {
            source,
            filter: ImproveFilter {
                allowed_rights: None,
                repo_id: None,
                include_subagents: false,
            },
        }
    }

    /// Replaces the scope. Each operation validates it before reading any cards.
    #[must_use]
    pub fn with_filter(mut self, filter: ImproveFilter) -> Self {
        self.filter = filter;
        self
    }

    pub fn evaluate_holdout(&self, config: &HoldoutConfig) -> Result<HoldoutReport, ImproveError> {
        evaluate_holdout_filtered(self.source, config, &self.filter)
    }

    pub fn draft_proposal_checked(
        &self,
        cluster: &FailureCluster,
        config: &ProposalGateConfig,
    ) -> Result<ProposalDisposition, ImproveError> {
        evaluate_proposal_gate(self.source, cluster, &self.filter, config)
    }

    pub fn draft_proposals_checked(
        &self,
        clusters: &[FailureCluster],
        config: &ProposalGateConfig,
    ) -> Result<ProposalGateReport, ImproveError> {
        draft_proposals_checked(self.source, clusters, &self.filter, config)
    }
}

impl ProposalEngine for CardProposalEngine<'_> {
    fn cluster_failures(&self, min_cases: usize) -> Result<Vec<FailureCluster>, ImproveError> {
        cluster_failures(self.source, min_cases, &self.filter)
    }

    fn draft_proposal(&self, cluster: &FailureCluster) -> Result<ProposalDraft, ImproveError> {
        draft_proposal(self.source, cluster, &self.filter)
    }
}
