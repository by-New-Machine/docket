mod cost;
mod refresh;
pub use cost::{
    CardCostEstimate, CostEfficiencyReport, ModelCostSummary, TokenUsage, format_usd_micros,
    summarize_cost_efficiency,
};
pub use refresh::{CatalogRefreshOutcome, CatalogRefreshState};

use crate::ImproveError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelCatalogFile {
    pub schema_version: String,
    pub source: String,
    pub license: String,
    pub updated_at: String,
    pub models: Vec<ModelEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelEntry {
    pub canonical_id: String,
    pub aliases: Vec<String>,
    pub context_window_tokens: u64,
    pub max_output_tokens: u64,
    pub pricing: ModelPricing,
    pub free_tier: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelPricing {
    pub input_micros_per_mtok: u64,
    pub output_micros_per_mtok: u64,
    pub cache_read_micros_per_mtok: u64,
    pub blended_micros_per_mtok: u64,
}

#[derive(Debug, Clone)]
pub struct ModelCatalog {
    file: ModelCatalogFile,
    index: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalModelRef<'a> {
    pub canonical_id: String,
    pub entry: Option<&'a ModelEntry>,
    pub is_free_tier: bool,
}

const ROUTERS: [&str; 7] = [
    "openrouter",
    "google-ai-plan",
    "opencode",
    "vercel",
    "litellm",
    "bedrock",
    "vertex",
];
const EFFORT: [&str; 7] = [
    "-tiered-high",
    "-xhigh",
    "-high",
    "-medium",
    "-low",
    "-minimal",
    "-build-fast",
];

fn valid_part(s: &str) -> bool {
    s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}
fn valid_id(id: &str, alias: bool) -> bool {
    !id.ends_with("-free")
        && id.split_once('/').map_or_else(
            || alias && valid_part(id),
            |(p, k)| valid_part(p) && valid_part(k) && !ROUTERS.contains(&p),
        )
}

pub(crate) fn has_unsafe_text(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
            )
    })
}

fn invalid(reason: &str) -> ImproveError {
    ImproveError::EvalFailed(format!("invalid model catalog: {reason}"))
}

impl ModelCatalog {
    pub fn embedded() -> Result<Self, ImproveError> {
        Self::parse(include_str!("catalog/models_snapshot.json").as_bytes())
    }

    #[must_use]
    pub const fn file(&self) -> &ModelCatalogFile {
        &self.file
    }

    fn parse(bytes: &[u8]) -> Result<Self, ImproveError> {
        let file: ModelCatalogFile =
            serde_json::from_slice(bytes).map_err(|_| invalid("JSON schema"))?;
        if file.schema_version != "1.0"
            || file.license != "MIT"
            || file.source.trim().is_empty()
            || has_unsafe_text(&file.source)
            || chrono::DateTime::parse_from_rfc3339(&file.updated_at).is_err()
            || file.models.is_empty()
        {
            return Err(invalid("metadata or empty model list"));
        }
        let mut index = BTreeMap::new();
        for (i, model) in file.models.iter().enumerate() {
            if model.context_window_tokens == 0
                || model.max_output_tokens == 0
                || model.max_output_tokens > model.context_window_tokens
                || (model.free_tier && model.pricing != ModelPricing::default())
            {
                return Err(invalid("limits or free pricing"));
            }
            for (n, id) in std::iter::once(&model.canonical_id)
                .chain(&model.aliases)
                .enumerate()
            {
                if !valid_id(id, n > 0) || index.insert(id.clone(), i).is_some() {
                    return Err(invalid("invalid or duplicate identifier"));
                }
            }
        }
        Ok(Self { file, index })
    }

    fn lookup(&self, id: &str) -> Option<&ModelEntry> {
        self.file.models.get(*self.index.get(id)?)
    }

    #[must_use]
    pub fn normalize_model_id(&self, raw: &str) -> CanonicalModelRef<'_> {
        let lower = if has_unsafe_text(raw) {
            String::new()
        } else {
            raw.trim().to_ascii_lowercase()
        };
        let mut id = lower.as_str();
        while let Some((prefix, rest)) = id.split_once('/') {
            if !ROUTERS.contains(&prefix) {
                break;
            }
            id = rest;
        }
        let bare = id
            .strip_suffix(":free")
            .or_else(|| id.strip_suffix("-free"));
        let name = bare.unwrap_or(id);
        let entry = self.lookup(name).or_else(|| {
            EFFORT
                .iter()
                .find_map(|s| self.lookup(name.strip_suffix(s)?))
        });
        CanonicalModelRef {
            canonical_id: entry.map_or(name, |m| &m.canonical_id).to_owned(),
            entry,
            is_free_tier: bare.is_some() || entry.is_some_and(|m| m.free_tier),
        }
    }
}
