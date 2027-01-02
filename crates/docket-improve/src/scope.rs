use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{DriverIdentity, EvalLoopReport, ImproveError, PairedGateReport, ProposalDraft};

const MAX_SCOPE_FIELD_LEN: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ScopeError {
    #[error("invalid evaluation scope: {0}")]
    InvalidScope(String),
    #[error("missing evaluation scope")]
    MissingScope,
    #[error(
        "evaluation scope mismatch: recorded ({}, {}) != requested ({}, {})",
        recorded.model_id(),
        recorded.domain(),
        requested.model_id(),
        requested.domain()
    )]
    Mismatch {
        recorded: EvalScope,
        requested: EvalScope,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEvalScope {
    model_id: String,
    domain: String,
}

/// Identifies the exact model and domain an evaluation run or proposal belongs to.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawEvalScope", into = "RawEvalScope")]
pub struct EvalScope {
    model_id: String,
    domain: String,
}

fn validate_field(name: &str, value: &str) -> Result<(), ScopeError> {
    if value.is_empty() || value.len() > MAX_SCOPE_FIELD_LEN {
        return Err(ScopeError::InvalidScope(format!(
            "{name} must be 1..={MAX_SCOPE_FIELD_LEN} bytes"
        )));
    }
    if !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(ScopeError::InvalidScope(format!(
            "{name} must contain only printable ASCII characters with no whitespace"
        )));
    }
    Ok(())
}

impl TryFrom<RawEvalScope> for EvalScope {
    type Error = ScopeError;

    fn try_from(raw: RawEvalScope) -> Result<Self, Self::Error> {
        Self::new(raw.model_id, raw.domain)
    }
}

impl From<EvalScope> for RawEvalScope {
    fn from(scope: EvalScope) -> Self {
        Self {
            model_id: scope.model_id,
            domain: scope.domain,
        }
    }
}

impl EvalScope {
    pub fn new(model_id: impl Into<String>, domain: impl Into<String>) -> Result<Self, ScopeError> {
        let scope = Self {
            model_id: model_id.into(),
            domain: domain.into(),
        };
        scope.validate()?;
        Ok(scope)
    }

    #[must_use]
    pub fn model_id(&self) -> &str {
        &self.model_id
    }

    #[must_use]
    pub fn domain(&self) -> &str {
        &self.domain
    }

    pub fn validate(&self) -> Result<(), ScopeError> {
        validate_field("model_id", &self.model_id)?;
        validate_field("domain", &self.domain)?;
        Ok(())
    }

    pub fn matches(&self, other: &Self) -> Result<bool, ScopeError> {
        self.validate()?;
        other.validate()?;
        Ok(self == other)
    }

    pub fn verify_matches(&self, target: &Self) -> Result<(), ScopeError> {
        if self.matches(target)? {
            Ok(())
        } else {
            Err(ScopeError::Mismatch {
                recorded: self.clone(),
                requested: target.clone(),
            })
        }
    }
}

/// Verifies that a drafted proposal carries an evaluation scope matching `target`.
pub fn verify_proposal_scope(draft: &ProposalDraft, target: &EvalScope) -> Result<(), ScopeError> {
    target.validate()?;
    let Some(recorded) = draft.scope.as_ref() else {
        return Err(ScopeError::MissingScope);
    };
    recorded.verify_matches(target)
}

/// Verifies that an evaluation report carries an evaluation scope matching `target`.
pub fn verify_report_scope(report: &EvalLoopReport, target: &EvalScope) -> Result<(), ScopeError> {
    target.validate()?;
    let Some(recorded) = report.scope.as_ref() else {
        return Err(ScopeError::MissingScope);
    };
    recorded.verify_matches(target)
}

/// Verifies that a paired gate report carries an evaluation scope matching `target`.
pub fn verify_paired_gate_scope(
    report: &PairedGateReport,
    target: &EvalScope,
) -> Result<(), ScopeError> {
    target.validate()?;
    let Some(recorded) = report.scope.as_ref() else {
        return Err(ScopeError::MissingScope);
    };
    recorded.verify_matches(target)
}

pub(crate) fn verify_proposer_matches_scope(
    scope: &EvalScope,
    identity: &DriverIdentity,
) -> Result<(), ImproveError> {
    scope
        .validate()
        .map_err(|error| ImproveError::EvalFailed(error.to_string()))?;
    let qualified = format!("{}/{}", identity.provider, identity.model);
    if scope.model_id() == identity.model || scope.model_id() == qualified {
        Ok(())
    } else {
        Err(ImproveError::EvalFailed(format!(
            "proposer model `{qualified}` does not match eval scope model `{}`",
            scope.model_id()
        )))
    }
}
