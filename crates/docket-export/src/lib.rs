mod assessment;
mod atif_v2;
mod audit_pack;
mod binding;
mod exporter;
mod formats;
mod parquet_writer;
pub mod split;
mod tar_writer;
mod training_review;

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;

pub use assessment::{Acceptance, Assessment, AssessmentSet, Verification};
pub use audit_pack::{
    AUDIT_PACK_MAX_PREVIEW_CHARS, AUDIT_PACK_MAX_TRACE_ENTRIES, AUDIT_PACK_VERSION,
};
pub use binding::verified_evidence_manifest;
use docket_spec::{CaseId, Classification, DataRights, SpecError};
pub use exporter::VaultTrajectoryExporter;
use serde::Serialize;
pub use split::{ExportSplit, SplitConfig, SplitSummary, assign_split, parse_eval_ratio};
use thiserror::Error;
pub use training_review::TrainingReviewSet;

/// Schema version of each trajectory in the ATIF-v1.6 JSON array.
pub const ATIF_SCHEMA_VERSION: &str = "ATIF-v1.6";
/// Schema version of ATIF v2.0 NDJSON and tar.zst trajectory exports.
pub const ATIF_V2_SCHEMA_VERSION: &str = "ATIF-v2.0";

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Error)]
pub enum ExportError {
    #[error("export refused: client_nda, secret, or disallowed policy cases cannot be exported")]
    RightsViolation,

    #[error("case {0} has no verified revision (run upload-and-verify first)")]
    UnverifiedRevision(CaseId),

    #[error("case not found: {0}")]
    CaseNotFound(CaseId),

    #[error("export request must specify at least one allowed data_rights tier")]
    EmptyRightsFilter,

    #[error(
        "eval ratio must be 0 followed by a decimal point and 1 to 6 digits, with at least one nonzero digit"
    )]
    InvalidEvalRatio,

    #[error("output error: {0}")]
    Io(String),

    #[error("invalid or inconsistent trajectory: {0}")]
    InvalidTrajectory(&'static str),

    #[error("invalid assessments JSONL: {0}")]
    InvalidAssessments(&'static str),

    #[error("invalid training reviews JSONL: {0}")]
    InvalidTrainingReviews(&'static str),

    #[error("format {0:?} does not support provenance or training-rights metadata")]
    UnsupportedProvenanceFormat(ExportFormat),

    #[error(transparent)]
    Index(#[from] docket_index::IndexError),

    #[error(transparent)]
    Vault(#[from] docket_vault::VaultError),

    #[error(transparent)]
    Parquet(#[from] parquet::errors::ParquetError),

    #[error(transparent)]
    Arrow(#[from] arrow_schema::ArrowError),

    #[error(transparent)]
    Spec(#[from] SpecError),
}

impl From<std::io::Error> for ExportError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    Parquet,
    /// A JSON array of trajectories, each pinned to [`ATIF_SCHEMA_VERSION`].
    AtifJson,
    /// Newline-delimited ATIF v2.0 records (`meta` header + `trajectory` lines with unified `actions`).
    AtifV2Jsonl,
    /// Deterministic POSIX ustar `.tar.zst` archive containing per-case `.atif.jsonl` files and `manifest.json`.
    AtifV2TarZst,
    SftJsonl,
    /// One preference pair per case with nonblank chosen and rejected answers.
    DpoJsonl,
    RlvrJsonl,
    SweBench,
    /// Privacy-safe per-case audit bundle (`docket-audit-pack-v1`) verified against encrypted manifests.
    AuditPack,
}

impl ExportFormat {
    #[must_use]
    pub const fn supports_provenance(self) -> bool {
        matches!(
            self,
            Self::Parquet
                | Self::AtifV2Jsonl
                | Self::AtifV2TarZst
                | Self::SftJsonl
                | Self::DpoJsonl
                | Self::RlvrJsonl
                | Self::AuditPack
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExportFilter {
    pub repo_id: Option<String>,
    pub outcome: Option<String>,
    pub case_ids: Vec<CaseId>,
    pub limit: Option<u32>,
    pub policy_allow_export: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExportReport {
    pub format: ExportFormat,
    pub output_path: PathBuf,
    pub exported_cases: usize,
    pub exported_events: usize,
    pub skipped_cases: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped_unassessed: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped_unapproved: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub split: Option<SplitSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportRequest {
    pub format: ExportFormat,
    pub output_path: PathBuf,
    pub allowed_rights: Vec<DataRights>,
    pub with_provenance: bool,
}

impl ExportRequest {
    pub fn validate(&self) -> Result<(), ExportError> {
        if self.allowed_rights.is_empty() {
            return Err(ExportError::EmptyRightsFilter);
        }
        if self
            .allowed_rights
            .iter()
            .any(|r| matches!(r, DataRights::ClientNda))
        {
            return Err(ExportError::RightsViolation);
        }
        if self.with_provenance && !self.format.supports_provenance() {
            return Err(ExportError::UnsupportedProvenanceFormat(self.format));
        }
        Ok(())
    }

    pub fn allows_case(
        &self,
        classification: Classification,
        policy_allow_export: bool,
    ) -> Result<(), ExportError> {
        self.validate()?;
        if !classification.effective_allow_export(policy_allow_export) {
            return Err(ExportError::RightsViolation);
        }
        if !self.allowed_rights.contains(&classification.data_rights()) {
            return Err(ExportError::RightsViolation);
        }
        Ok(())
    }
}

pub trait TrajectoryExporter: Send + Sync {
    fn export<'a>(
        &'a self,
        request: &'a ExportRequest,
    ) -> BoxFuture<'a, Result<usize, ExportError>>;
}
