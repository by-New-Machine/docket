use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use docket_index::SearchableCardSource;
use docket_spec::{CaseCard, CaseId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cluster::{repo, summary, tags};
use crate::{
    EvalScope, FailureCluster, FixLadderLevel, ImproveError, ImproveFilter, ProposalDraft,
};

/// Deterministic anti-spam gate settings for Fix Ladder proposals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalGateConfig {
    /// Minimum distinct cases required before drafting a proposal (default 2).
    pub min_cases: usize,
    /// When true (default), reject clusters whose evidence cards contain zero dead ends,
    /// zero recorded verification commands, and zero failure outcomes.
    pub strict: bool,
}

impl Default for ProposalGateConfig {
    fn default() -> Self {
        Self {
            min_cases: 2,
            strict: true,
        }
    }
}

impl ProposalGateConfig {
    pub fn validate(&self) -> Result<(), ImproveError> {
        if self.min_cases == 0 {
            return Err(ImproveError::InsufficientEvidence(
                "min_cases must be positive".into(),
            ));
        }
        Ok(())
    }
}

/// Machine-readable reason why a failure cluster was rejected by the proposal gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoChangeReason {
    SingleCaseNoise,
    InsufficientCaseCount,
    NoActionableSignal,
}

impl NoChangeReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SingleCaseNoise => "single_case_noise",
            Self::InsufficientCaseCount => "insufficient_case_count",
            Self::NoActionableSignal => "no_actionable_signal",
        }
    }
}

/// Details for a cluster suppressed as `no_change_justified`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalRejection {
    pub error_tag: String,
    pub case_ids: Vec<CaseId>,
    pub reason: NoChangeReason,
    pub detail: String,
}

/// Outcome of evaluating a failure cluster through the anti-spam proposal gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "disposition", rename_all = "snake_case")]
pub enum ProposalDisposition {
    Draft(ProposalDraft),
    NoChangeJustified(ProposalRejection),
}

/// Batch output separating accepted proposals from suppressed `no_change_justified` clusters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalGateReport {
    pub proposals: Vec<ProposalDraft>,
    pub skipped: Vec<ProposalRejection>,
}

fn ladder(tag: &str) -> FixLadderLevel {
    let tag = tag.to_ascii_lowercase();
    let contains = |keywords: &[&str]| keywords.iter().any(|key| tag.contains(key));
    if contains(&[
        "lint", "format", "type", "test", "compile", "clippy", "build",
    ]) {
        FixLadderLevel::TestLinterHook
    } else if contains(&[
        "tls",
        "tuf",
        "tool",
        "dependency",
        "timeout",
        "network",
        "install",
        "permission",
    ]) || tag
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|s| s == "cli")
    {
        FixLadderLevel::ToolOrCliGuard
    } else if contains(&["schema", "migration", "config", "repo", "sql", "db"]) {
        FixLadderLevel::ProjectRule
    } else if contains(&["secret", "security", "policy", "nda", "auth", "redact"]) {
        FixLadderLevel::SharedPolicy
    } else {
        FixLadderLevel::PromptHint
    }
}

fn change(level: FixLadderLevel) -> &'static str {
    match level {
        FixLadderLevel::TestLinterHook => {
            "Add a regression test or lint check that reproduces the failure."
        }
        FixLadderLevel::ToolOrCliGuard => {
            "Check the failing prerequisite before invoking the tool and report how to correct it."
        }
        FixLadderLevel::ProjectRule => {
            "Document the verified constraint in the affected repository's rules."
        }
        FixLadderLevel::SharedPolicy => {
            "Review the affected access or handling rule across projects and propose a shared policy update."
        }
        FixLadderLevel::PromptHint => {
            "Add a short prompt hint describing the trigger and the verified workaround."
        }
    }
}

fn target(cards: &[CaseCard]) -> String {
    let mut counts = BTreeMap::<_, usize>::new();
    for name in cards.iter().filter_map(repo) {
        *counts.entry(name).or_default() += 1;
    }
    counts
        .into_iter()
        .min_by_key(|&(name, count)| (Reverse(count), name))
        .map_or_else(|| "shared".into(), |(name, _)| name.into())
}

fn proposal_id(tag: &str, cards: &[CaseCard], scope: Option<&EvalScope>) -> String {
    let mut slug = tag
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-")
        .to_ascii_lowercase();
    slug.truncate(96);
    let slug = slug.trim_end_matches('-');
    let slug = if slug.is_empty() { "tag" } else { slug };
    let mut hash = Sha256::new();
    hash.update(tag.as_bytes());
    for card in cards {
        hash.update(b"\0");
        hash.update(card.case_id.as_str().as_bytes());
    }
    if let Some(scope) = scope {
        hash.update(b"\0\0scope\0");
        hash.update(scope.model_id().as_bytes());
        hash.update(b"\0");
        hash.update(scope.domain().as_bytes());
    }
    let bytes = hash.finalize();
    let suffix = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    format!("prop-{slug}-{suffix:08x}")
}

fn code(text: &str) -> String {
    let value = text.replace(['\n', '\r'], " ");
    if !value.contains('`') {
        return format!("`{value}`");
    }
    let fence = "`".repeat(
        value
            .split(|c| c != '`')
            .map(str::len)
            .max()
            .unwrap_or_default()
            + 1,
    );
    format!("{fence} {value} {fence}")
}

fn distinct_non_empty<'a>(values: impl Iterator<Item = &'a String>) -> BTreeSet<&'a str> {
    values.map(|s| s.trim()).filter(|s| !s.is_empty()).collect()
}

fn list<'a>(values: impl Iterator<Item = &'a String>) -> String {
    let entries = distinct_non_empty(values);
    if entries.is_empty() {
        return "- None recorded.\n".into();
    }
    let mut text = String::new();
    for entry in entries {
        let _ = writeln!(text, "- {}", code(entry));
    }
    text
}

fn is_failure_outcome(outcome: &str) -> bool {
    matches!(
        outcome.trim().to_ascii_lowercase().as_str(),
        "failed"
            | "failure"
            | "error"
            | "aborted"
            | "cancelled"
            | "canceled"
            | "timeout"
            | "timed_out"
    )
}

fn markdown(
    id: &str,
    tag: &str,
    level: FixLadderLevel,
    target_repo: &str,
    cards: &[CaseCard],
    scope: Option<&EvalScope>,
) -> String {
    let title = code(tag);
    let repo_code = code(target_repo);
    let scope_lines = scope.map_or_else(String::new, |s| {
        format!(
            "\n- Target model: {}\n- Target domain: {}",
            code(s.model_id()),
            code(s.domain())
        )
    });
    let case_count = cards.len();
    let unique_repo_count = cards.iter().filter_map(repo).collect::<BTreeSet<_>>().len();
    let verification_command_count =
        distinct_non_empty(cards.iter().flat_map(|c| &c.verification_commands)).len();
    let evidence = cards
        .iter()
        .map(|card| format!("- `{}`", card.case_id))
        .collect::<Vec<_>>()
        .join("\n");
    let observed = code(&summary(&cards.iter().collect::<Vec<_>>()));
    let proposed = change(level);
    let worked = list(cards.iter().flat_map(|c| &c.what_worked));
    let dead = list(cards.iter().flat_map(|c| &c.dead_ends));
    let commands = list(cards.iter().flat_map(|c| &c.verification_commands));
    format!(
        "# Fix Ladder proposal for {title}

**Manual Review Required (Never Auto-Applied)**

- Proposal ID: `{id}`
- Fix Ladder level: `{level:?}`
- Target repo: {repo_code}{scope_lines}

## Signal Summary

- Evidence cases: {case_count}
- Unique repos: {unique_repo_count}
- Recorded verification commands: {verification_command_count}

## Evidence case IDs

{evidence}

## Observed summary

{observed}

## Root Cause

Confirm the cause of {title} against the evidence before changing the repository.

## Proposed Change

{proposed}

## Replace or Retire First

Before appending a new rule or hint, review existing rules for {repo_code}:
- [ ] Check whether an existing rule, linter, or skill already covers {title} and can be tightened in place.
- [ ] Retire or delete obsolete, conflicting, or duplicate guidance instead of stacking an extra rule on top.
- [ ] Confirm the change belongs at `{level:?}` rather than a lower-maintenance layer on the Fix Ladder.

## What worked

{worked}
## Dead ends

{dead}
## Verification Plan

Reproduce the trigger, check a held-out case, then run regression checks.
Review the recorded commands before running any of them.

### Verification commands

{commands}"
    )
}

fn load_verified_evidence<'a>(
    source: &dyn SearchableCardSource,
    cluster: &'a FailureCluster,
    filter: &ImproveFilter,
) -> Result<(&'a str, Vec<CaseCard>), ImproveError> {
    let scope = filter.cards(source)?;
    let tag = cluster.error_tag.trim();
    if tag.is_empty() || cluster.case_ids.is_empty() {
        return Err(ImproveError::InsufficientEvidence(
            "expected a tag and evidence".into(),
        ));
    }
    let cards = scope.evidence(&cluster.case_ids)?;
    if cards.iter().any(|card| !tags(card).contains(tag)) {
        return Err(ImproveError::InsufficientEvidence(
            "evidence does not support the selected tag".into(),
        ));
    }
    Ok((tag, cards))
}

fn build_draft(tag: &str, cards: &[CaseCard], scope: Option<&EvalScope>) -> ProposalDraft {
    let proposal_id = proposal_id(tag, cards, scope);
    let fix_ladder_level = ladder(tag);
    let target_repo = target(cards);
    let markdown = markdown(
        &proposal_id,
        tag,
        fix_ladder_level,
        &target_repo,
        cards,
        scope,
    );
    ProposalDraft {
        proposal_id,
        error_tag: tag.into(),
        fix_ladder_level,
        target_repo,
        markdown,
        scope: scope.cloned(),
    }
}

/// Rechecks every evidence ID under the current scope before rendering the proposal.
pub fn draft_proposal(
    source: &dyn SearchableCardSource,
    cluster: &FailureCluster,
    filter: &ImproveFilter,
) -> Result<ProposalDraft, ImproveError> {
    let (tag, cards) = load_verified_evidence(source, cluster, filter)?;
    Ok(build_draft(tag, &cards, None))
}

/// Drafts a proposal bound to an explicit evaluation scope.
pub fn draft_proposal_scoped(
    source: &dyn SearchableCardSource,
    cluster: &FailureCluster,
    filter: &ImproveFilter,
    scope: &EvalScope,
) -> Result<ProposalDraft, ImproveError> {
    scope
        .validate()
        .map_err(|error| ImproveError::EvalFailed(error.to_string()))?;
    let (tag, cards) = load_verified_evidence(source, cluster, filter)?;
    Ok(build_draft(tag, &cards, Some(scope)))
}

/// Evaluates a failure cluster against the anti-spam proposal gate using verified cards.
pub fn evaluate_proposal_gate(
    source: &dyn SearchableCardSource,
    cluster: &FailureCluster,
    filter: &ImproveFilter,
    config: &ProposalGateConfig,
) -> Result<ProposalDisposition, ImproveError> {
    config.validate()?;
    let (tag, cards) = load_verified_evidence(source, cluster, filter)?;
    let case_ids: Vec<CaseId> = cards.iter().map(|card| card.case_id.clone()).collect();

    if cards.len() < config.min_cases {
        let (reason, detail) = if cards.len() == 1 {
            (
                NoChangeReason::SingleCaseNoise,
                format!(
                    "only 1 case supports tag `{tag}` (minimum required: {})",
                    config.min_cases
                ),
            )
        } else {
            (
                NoChangeReason::InsufficientCaseCount,
                format!(
                    "only {} cases support tag `{tag}` (minimum required: {})",
                    cards.len(),
                    config.min_cases
                ),
            )
        };
        return Ok(ProposalDisposition::NoChangeJustified(ProposalRejection {
            error_tag: tag.into(),
            case_ids,
            reason,
            detail,
        }));
    }

    if config.strict {
        let has_dead_ends = cards
            .iter()
            .any(|card| card.dead_ends.iter().any(|entry| !entry.trim().is_empty()));
        let has_verification = cards.iter().any(|card| {
            card.verification_commands
                .iter()
                .any(|entry| !entry.trim().is_empty())
        });
        let has_failure_outcome = cards.iter().any(|card| is_failure_outcome(&card.outcome));
        if !has_dead_ends && !has_verification && !has_failure_outcome {
            return Ok(ProposalDisposition::NoChangeJustified(ProposalRejection {
                error_tag: tag.into(),
                case_ids,
                reason: NoChangeReason::NoActionableSignal,
                detail: format!(
                    "cluster `{tag}` has no recorded dead ends, verification commands, or failure outcomes"
                ),
            }));
        }
    }

    Ok(ProposalDisposition::Draft(build_draft(tag, &cards, None)))
}

/// Evaluates a slice of failure clusters through the anti-spam proposal gate.
pub fn draft_proposals_checked(
    source: &dyn SearchableCardSource,
    clusters: &[FailureCluster],
    filter: &ImproveFilter,
    config: &ProposalGateConfig,
) -> Result<ProposalGateReport, ImproveError> {
    config.validate()?;
    filter.validate()?;
    let mut report = ProposalGateReport::default();
    for cluster in clusters {
        match evaluate_proposal_gate(source, cluster, filter, config)? {
            ProposalDisposition::Draft(draft) => report.proposals.push(draft),
            ProposalDisposition::NoChangeJustified(rejection) => report.skipped.push(rejection),
        }
    }
    Ok(report)
}
