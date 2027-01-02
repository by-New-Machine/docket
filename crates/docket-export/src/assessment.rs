use std::collections::{HashMap, hash_map::Entry};
use std::fmt;
use std::io::{BufRead, Cursor, Read};

use docket_spec::{CaseId, HexDigest64, RevisionNumber};
use serde::{Deserialize, Deserializer, Serialize};

use crate::ExportError;

const MAX_RECORD_BYTES: usize = 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verification {
    #[default]
    Unknown,
    Passed,
    Failed,
}

impl Verification {
    pub(crate) fn reward(self) -> Option<f64> {
        match self {
            Self::Unknown => None,
            Self::Passed => Some(1.0),
            Self::Failed => Some(0.0),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Acceptance {
    #[default]
    Unknown,
    Accepted,
    Rejected,
}

// Derived unit enums also accept a one-key JSON object. The owner file requires strings.
fn decision<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    let value = String::deserialize(deserializer)?;
    T::deserialize(serde::de::value::StringDeserializer::<D::Error>::new(value))
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Assessment {
    pub case_id: CaseId,
    pub revision: RevisionNumber,
    pub manifest_sha256: HexDigest64,
    #[serde(default, deserialize_with = "decision")]
    pub verification: Verification,
    #[serde(default, deserialize_with = "decision")]
    pub acceptance: Acceptance,
    #[serde(default)]
    pub human_corrections: Option<u32>,
}

/// Explicit local assessments indexed by case and revision.
#[derive(Default)]
pub struct AssessmentSet {
    records: HashMap<CaseId, HashMap<RevisionNumber, Assessment>>,
}

impl fmt::Debug for AssessmentSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssessmentSet").finish_non_exhaustive()
    }
}

impl AssessmentSet {
    /// Parses private JSONL after the caller has checked file access.
    pub fn parse_jsonl(input: &str) -> Result<Self, ExportError> {
        Self::parse_reader(Cursor::new(input.as_bytes()))
    }

    /// Streams private JSONL line-by-line after the caller has checked file access.
    ///
    /// Enforces a per-record 1024-byte cap while supporting arbitrarily large assessment sets.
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
                return Err(ExportError::InvalidAssessments("record exceeds 1024 bytes"));
            }
            let line = std::str::from_utf8(&raw)
                .map_err(|_| ExportError::InvalidAssessments("invalid record fields"))?;
            // Serde also accepts positional arrays for structs unless the source shape is checked.
            if !line.trim_start().starts_with('{') {
                return Err(ExportError::InvalidAssessments(
                    "expected a JSON object per line",
                ));
            }
            let record: Assessment = serde_json::from_str(line)
                .map_err(|_| ExportError::InvalidAssessments("invalid record fields"))?;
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
                    return Err(ExportError::InvalidAssessments(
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
    ) -> Option<&Assessment> {
        self.records
            .get(case_id)?
            .get(&revision)
            .filter(|record| &record.manifest_sha256 == manifest_sha256)
    }
}
