use std::collections::{HashMap, hash_map::Entry};
use std::fmt;

use docket_spec::{
    CaseId, ContentOrigin, HexDigest64, RevisionNumber, Sensitivity, TrainingEligibility,
    TrainingReviewRecord,
};
use serde::Serialize;

use crate::ExportError;

/// Per-case provenance and training-rights metadata attached to exports when enabled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct CaseProvenance {
    pub content_origin: ContentOrigin,
    pub sources: Vec<String>,
    pub models: Vec<String>,
    pub sensitivity: Sensitivity,
    pub training_eligibility: TrainingEligibility,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terms_reference: Option<String>,
}

/// Explicit local training-rights reviews indexed by case and revision.
#[derive(Default)]
pub struct TrainingReviewSet {
    records: HashMap<CaseId, HashMap<RevisionNumber, TrainingReviewRecord>>,
}

impl fmt::Debug for TrainingReviewSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrainingReviewSet").finish_non_exhaustive()
    }
}

impl TrainingReviewSet {
    /// Parses private JSONL after the caller has checked file access.
    pub fn parse_jsonl(input: &str) -> Result<Self, ExportError> {
        const MAX_BYTES: usize = 4 * 1024 * 1024;
        const MAX_RECORDS: usize = 16_384;
        const MAX_RECORD_BYTES: usize = 1024;

        if input.len() > MAX_BYTES {
            return Err(ExportError::InvalidTrainingReviews("file exceeds 4 MiB"));
        }
        let mut set = Self::default();
        for (index, line) in input.lines().enumerate() {
            if index >= MAX_RECORDS {
                return Err(ExportError::InvalidTrainingReviews(
                    "more than 16384 records",
                ));
            }
            if line.len() > MAX_RECORD_BYTES {
                return Err(ExportError::InvalidTrainingReviews(
                    "record exceeds 1024 bytes",
                ));
            }
            // Serde also accepts positional arrays for structs unless the source shape is checked.
            if !line.trim_start().starts_with('{') {
                return Err(ExportError::InvalidTrainingReviews(
                    "expected a JSON object per line",
                ));
            }
            let record: TrainingReviewRecord = serde_json::from_str(line)
                .map_err(|_| ExportError::InvalidTrainingReviews("invalid record fields"))?;
            record
                .validate()
                .map_err(|_| ExportError::InvalidTrainingReviews("invalid record fields"))?;
            match set
                .records
                .entry(record.case_id.clone())
                .or_default()
                .entry(record.revision)
            {
                Entry::Vacant(slot) => {
                    slot.insert(record);
                }
                Entry::Occupied(_) => {
                    return Err(ExportError::InvalidTrainingReviews(
                        "duplicate case and revision",
                    ));
                }
            }
        }
        Ok(set)
    }

    #[must_use]
    pub fn get(
        &self,
        case_id: &CaseId,
        revision: RevisionNumber,
        manifest_sha256: &HexDigest64,
    ) -> Option<&TrainingReviewRecord> {
        self.records
            .get(case_id)?
            .get(&revision)
            .filter(|record| &record.manifest_sha256 == manifest_sha256)
    }
}
