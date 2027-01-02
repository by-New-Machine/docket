use std::collections::{HashMap, hash_map::Entry};
use std::fmt;
use std::io::{BufRead, Cursor, Read};

use docket_spec::{
    CaseId, ContentOrigin, HexDigest64, RevisionNumber, Sensitivity, TrainingEligibility,
    TrainingReviewRecord,
};
use serde::Serialize;

use crate::ExportError;

const MAX_RECORD_BYTES: usize = 1024;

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
        Self::parse_reader(Cursor::new(input.as_bytes()))
    }

    /// Streams private JSONL line-by-line after the caller has checked file access.
    ///
    /// Enforces a per-record 1024-byte cap while supporting arbitrarily large review sets.
    pub fn parse_reader<R: BufRead>(mut reader: R) -> Result<Self, ExportError> {
        let mut set = Self::default();
        let mut raw = Vec::with_capacity(MAX_RECORD_BYTES + 4);
        let read_cap = (MAX_RECORD_BYTES + 3) as u64;
        loop {
            raw.clear();
            let read = reader.by_ref().take(read_cap).read_until(b'\n', &mut raw)?;
            if read == 0 {
                break;
            }
            let stripped_lf = if raw.last() == Some(&b'\n') {
                raw.pop();
                true
            } else {
                false
            };
            if stripped_lf && raw.last() == Some(&b'\r') {
                raw.pop();
            }
            if raw.len() > MAX_RECORD_BYTES {
                return Err(ExportError::InvalidTrainingReviews(
                    "record exceeds 1024 bytes",
                ));
            }
            let line = std::str::from_utf8(&raw)
                .map_err(|_| ExportError::InvalidTrainingReviews("invalid record fields"))?;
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
