//! Sanitized observations. These fields carry no authority to approve work or grant export.

use std::num::NonZeroU64;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// How the primary session's original outcome was obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeOrigin {
    Unknown,
    AdapterInferred,
    SessionStatus,
    PluginReported,
    PluginDefault,
}

/// The source of a tool result. A tool status or a line printed by a command
/// cannot establish a process exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CheckBasis {
    Unknown,
    /// Duplicate keys make the source command, status or result identity ambiguous.
    Ambiguous,
    ExitCode,
    PluginExitCode,
    ToolStatus,
    OutputText,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CheckResult {
    Unknown,
    Passed,
    Failed,
}

/// References are sequence numbers within one immutable sanitized events file.
/// A combined command and result can share a sequence number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CheckAttempt {
    pub call_seq: NonZeroU64,
    pub result_seq: Option<NonZeroU64>,
    pub basis: CheckBasis,
    pub result: CheckResult,
    pub retry_of: Option<NonZeroU64>,
}

pub const RECENT_CHECK_LIMIT: usize = 16;

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CheckSummary {
    pub attempts: u64,
    pub passed: u64,
    pub failed: u64,
    pub unknown: u64,
    pub retries: u64,
    pub recoveries: u64,
    pub last_result: Option<CheckResult>,
    pub tests_passed: bool,
    #[schemars(length(max = 16))]
    pub recent: Vec<CheckAttempt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CaseEvidence {
    pub outcome_origin: OutcomeOrigin,
    pub checks: CheckSummary,
}
