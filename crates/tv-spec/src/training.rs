use std::borrow::Cow;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize};

use crate::classification::Classification;
use crate::error::SpecError;
use crate::ids::{CaseId, HexDigest64, RevisionNumber};
use crate::trajectory::Actor;

pub const PROVIDER_PATTERN: &str = "^[a-z0-9][a-z0-9._-]{0,63}$";
pub const TERMS_REFERENCE_PATTERN: &str = "^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$";

/// Authorship origin of an event, step, or whole case trajectory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum ContentOrigin {
    User,
    Assistant,
    Tool,
    System,
    Mixed,
    #[default]
    Unknown,
}

impl ContentOrigin {
    #[must_use]
    pub const fn from_actor(actor: Actor) -> Self {
        match actor {
            Actor::User => Self::User,
            Actor::Assistant => Self::Assistant,
            Actor::Tool => Self::Tool,
            Actor::System => Self::System,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Assistant => "assistant",
            Self::Tool => "tool",
            Self::System => "system",
            Self::Mixed => "mixed",
            Self::Unknown => "unknown",
        }
    }

    /// Associative, commutative, idempotent join with `Unknown` as identity
    /// and `Mixed` as absorbing element.
    #[must_use]
    pub const fn combine(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unknown, rhs) => rhs,
            (lhs, Self::Unknown) => lhs,
            (Self::User, Self::User) => Self::User,
            (Self::Assistant, Self::Assistant) => Self::Assistant,
            (Self::Tool, Self::Tool) => Self::Tool,
            (Self::System, Self::System) => Self::System,
            _ => Self::Mixed,
        }
    }
}

/// Explicit training-rights review status for a specific revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum TrainingEligibility {
    #[default]
    Unknown,
    Approved,
    Denied,
}

impl TrainingEligibility {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Approved => "approved",
            Self::Denied => "denied",
        }
    }

    #[must_use]
    pub const fn is_approved(self) -> bool {
        matches!(self, Self::Approved)
    }
}

/// Independent RLVR assessment gate state (ADR-0001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum RlvrGate {
    /// Non-RLVR format where an independent RLVR reward is not required.
    NotRequired,
    /// RLVR format with a matching independent verification verdict.
    Verified,
    /// RLVR format without a matching independent verification verdict.
    Unverified,
}

/// Pure export gate combining classification, export flags, RLVR verification,
/// and optional training-rights review approval.
///
/// Training-rights approvals can only narrow eligible exports: `Approved`
/// never overrides `client_nda`, `Sensitivity::Secret`, `allow_export = false`,
/// policy/repo vetoes, `--allow-rights`, or ADR-0001 RLVR verification.
#[must_use]
pub const fn can_export_with_training_gate(
    classification: Classification,
    allow_export: bool,
    policy_allow_export: bool,
    rights_allowed: bool,
    rlvr: RlvrGate,
    training_gate: Option<TrainingEligibility>,
) -> bool {
    if !classification.effective_allow_export(allow_export)
        || !policy_allow_export
        || !rights_allowed
    {
        return false;
    }
    if matches!(rlvr, RlvrGate::Unverified) {
        return false;
    }
    matches!(training_gate, None | Some(TrainingEligibility::Approved))
}

#[must_use]
pub fn is_valid_provider(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

#[must_use]
pub fn is_valid_terms_reference(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    if value.contains("..") {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
}

pub fn validate_provider(value: &str) -> Result<(), SpecError> {
    if is_valid_provider(value) {
        Ok(())
    } else {
        Err(SpecError::InvalidTrainingReview("invalid provider"))
    }
}

pub fn validate_terms_reference(value: &str) -> Result<(), SpecError> {
    if is_valid_terms_reference(value) {
        Ok(())
    } else {
        Err(SpecError::InvalidTrainingReview("invalid terms_reference"))
    }
}

// Derived unit enums also accept a one-key JSON object. Owner review files require strings.
fn deserialize_training_eligibility<'de, D>(
    deserializer: D,
) -> Result<TrainingEligibility, D::Error>
where
    D: Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    match value.as_str() {
        "unknown" => Ok(TrainingEligibility::Unknown),
        "approved" => Ok(TrainingEligibility::Approved),
        "denied" => Ok(TrainingEligibility::Denied),
        _ => Err(serde::de::Error::custom("invalid training_eligibility")),
    }
}

fn deserialize_opt_provider<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    if let Some(ref provider) = value {
        validate_provider(provider).map_err(|_| serde::de::Error::custom("invalid provider"))?;
    }
    Ok(value)
}

fn deserialize_opt_terms_reference<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    if let Some(ref terms) = value {
        validate_terms_reference(terms)
            .map_err(|_| serde::de::Error::custom("invalid terms_reference"))?;
    }
    Ok(value)
}

fn opt_provider_schema(_gen: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "anyOf": [
            {
                "type": "string",
                "minLength": 1,
                "maxLength": 64,
                "pattern": PROVIDER_PATTERN
            },
            {
                "type": "null"
            }
        ]
    })
}

fn opt_terms_reference_schema(_gen: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "anyOf": [
            {
                "type": "string",
                "minLength": 1,
                "maxLength": 128,
                "pattern": TERMS_REFERENCE_PATTERN,
                "not": {
                    "pattern": "\\.\\."
                }
            },
            {
                "type": "null"
            }
        ]
    })
}

/// Private owner-authored training-rights review bound to an exact revision manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrainingReviewRecord {
    pub case_id: CaseId,
    pub revision: RevisionNumber,
    pub manifest_sha256: HexDigest64,
    #[serde(default, deserialize_with = "deserialize_training_eligibility")]
    pub training_eligibility: TrainingEligibility,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_provider"
    )]
    #[schemars(schema_with = "opt_provider_schema")]
    pub provider: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_terms_reference"
    )]
    #[schemars(schema_with = "opt_terms_reference_schema")]
    pub terms_reference: Option<String>,
}

impl TrainingReviewRecord {
    pub fn validate(&self) -> Result<(), SpecError> {
        if let Some(ref provider) = self.provider {
            validate_provider(provider)?;
        }
        if let Some(ref terms) = self.terms_reference {
            validate_terms_reference(terms)?;
        }
        Ok(())
    }

    #[must_use]
    pub const fn schema_title() -> Cow<'static, str> {
        Cow::Borrowed("TrainingReviewRecord")
    }
}
