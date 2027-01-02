use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;

use docket_index::SearchableCardSource;
use docket_spec::{CaseCard, EventSpan, EventType};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cards::for_each_authorized_card;
use crate::trajectory::bps;
use crate::waste::{
    SanitizedEventSource, WasteConfig, analyze_case_waste, extract_read_paths, normalize_tool_name,
};
use crate::{ImproveError, ImproveFilter};

const MAX_SKILL_NAME_CHARS: usize = 128;

/// Configuration for deterministic skill/guide coverage analysis.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillCoverageConfig {
    /// Optional skill names to restrict the report to (empty = report all detected skills).
    pub skills: Vec<String>,
    /// Silent-waste thresholds used for per-skill waste rates.
    pub waste: WasteConfig,
}

impl SkillCoverageConfig {
    pub fn validate(&self) -> Result<(), ImproveError> {
        self.waste.validate()?;
        for skill in &self.skills {
            if normalize_skill_name(skill).is_none() {
                return Err(ImproveError::InsufficientEvidence(
                    "skill filter entries must be valid non-empty skill names".into(),
                ));
            }
        }
        Ok(())
    }

    fn normalized_filter(&self) -> BTreeSet<String> {
        self.skills
            .iter()
            .filter_map(|raw| normalize_skill_name(raw))
            .collect()
    }
}

/// Per-skill coverage, success delta, and silent-waste breakdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillCoverageRow {
    pub skill_name: String,
    pub case_count: usize,
    pub coverage_bps: u32,
    pub success_count: usize,
    pub success_rate_bps: u32,
    pub baseline_success_rate_bps: u32,
    pub waste_case_count: usize,
    pub waste_rate_bps: u32,
}

/// Deterministic skill coverage report across authorized searchable cases.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillCoverageReport {
    pub total_cases: usize,
    pub analyzed_cases: usize,
    pub skipped_cases: usize,
    pub cases_with_any_skill: usize,
    pub coverage_bps: u32,
    pub skills: Vec<SkillCoverageRow>,
}

#[derive(Debug, Default)]
struct SkillTally {
    cases: usize,
    successes: usize,
    analyzed: usize,
    with_waste: usize,
}

/// Streaming bounded-memory accumulator for [`SkillCoverageReport`].
#[derive(Debug)]
pub struct SkillCoverageAccumulator {
    config: SkillCoverageConfig,
    filter_skills: BTreeSet<String>,
    total_cases: usize,
    analyzed_cases: usize,
    skipped_cases: usize,
    total_success_cases: usize,
    cases_with_any_skill: usize,
    tallies: BTreeMap<String, SkillTally>,
}

impl SkillCoverageAccumulator {
    pub fn new(config: SkillCoverageConfig) -> Result<Self, ImproveError> {
        config.validate()?;
        let filter_skills = config.normalized_filter();
        let mut tallies = BTreeMap::new();
        for skill in &filter_skills {
            tallies.insert(skill.clone(), SkillTally::default());
        }
        Ok(Self {
            config,
            filter_skills,
            total_cases: 0,
            analyzed_cases: 0,
            skipped_cases: 0,
            total_success_cases: 0,
            cases_with_any_skill: 0,
            tallies,
        })
    }

    /// Observe one authorized case card with its optional sanitized event stream.
    pub fn observe_case(
        &mut self,
        card: &CaseCard,
        events: Option<&[EventSpan]>,
    ) -> Result<(), ImproveError> {
        let mut has_waste = false;
        let analyzed = if let Some(spans) = events {
            let waste = analyze_case_waste(card, spans, &self.config.waste)?;
            has_waste = waste.total_wasted_calls > 0;
            true
        } else {
            false
        };

        let mut detected = detect_case_skills(card, events);
        if !self.filter_skills.is_empty() {
            detected.retain(|name| self.filter_skills.contains(name));
        }

        let succeeded = is_success_outcome(&card.outcome);
        self.total_cases += 1;
        if analyzed {
            self.analyzed_cases += 1;
        } else {
            self.skipped_cases += 1;
        }
        if succeeded {
            self.total_success_cases += 1;
        }
        if !detected.is_empty() {
            self.cases_with_any_skill += 1;
        }

        for skill in detected {
            let tally = self.tallies.entry(skill).or_default();
            tally.cases += 1;
            if succeeded {
                tally.successes += 1;
            }
            if analyzed {
                tally.analyzed += 1;
                if has_waste {
                    tally.with_waste += 1;
                }
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn finish(self) -> SkillCoverageReport {
        let mut skills: Vec<SkillCoverageRow> = self
            .tallies
            .into_iter()
            .map(|(skill_name, tally)| {
                let baseline_cases = self.total_cases.saturating_sub(tally.cases);
                let baseline_successes = self.total_success_cases.saturating_sub(tally.successes);
                SkillCoverageRow {
                    skill_name,
                    case_count: tally.cases,
                    coverage_bps: bps(tally.cases, self.total_cases),
                    success_count: tally.successes,
                    success_rate_bps: bps(tally.successes, tally.cases),
                    baseline_success_rate_bps: bps(baseline_successes, baseline_cases),
                    waste_case_count: tally.with_waste,
                    waste_rate_bps: bps(tally.with_waste, tally.analyzed),
                }
            })
            .collect();
        skills.sort_by(|a, b| {
            (Reverse(a.case_count), &a.skill_name).cmp(&(Reverse(b.case_count), &b.skill_name))
        });

        SkillCoverageReport {
            total_cases: self.total_cases,
            analyzed_cases: self.analyzed_cases,
            skipped_cases: self.skipped_cases,
            cases_with_any_skill: self.cases_with_any_skill,
            coverage_bps: bps(self.cases_with_any_skill, self.total_cases),
            skills,
        }
    }
}

/// Analyze skill coverage across all authorized searchable cases.
pub fn analyze_skill_coverage(
    source: &dyn SearchableCardSource,
    events: &dyn SanitizedEventSource,
    filter: &ImproveFilter,
    config: &SkillCoverageConfig,
) -> Result<SkillCoverageReport, ImproveError> {
    config.validate()?;
    let mut acc = SkillCoverageAccumulator::new(config.clone())?;
    for_each_authorized_card(source, filter, |card| {
        let spans = events.load_sanitized_events(&card.case_id)?;
        acc.observe_case(&card, spans.as_deref())?;
        Ok(ControlFlow::Continue(()))
    })?;
    Ok(acc.finish())
}

/// Deterministically extract invoked or loaded skill names from sanitized tool events.
///
/// Only counts explicit skill tool invocations (`skill`, `load_skill`, etc.) and file/shell
/// read calls targeting a `.../SKILL.md` file (including inline T3 shell command records).
/// Passive mentions in `ToolResult`, `Message`, `Error`, or card prose are ignored.
#[must_use]
pub fn detect_case_skills(_card: &CaseCard, events: Option<&[EventSpan]>) -> BTreeSet<String> {
    let mut skills = BTreeSet::new();
    let Some(spans) = events else {
        return skills;
    };
    for event in spans {
        let is_call = event.event_type == EventType::ToolCall;
        let is_inline_cmd = event.is_inline_t3_command();
        if !is_call && !is_inline_cmd {
            continue;
        }
        let Some(raw_tool) = event.tool_name.as_deref() else {
            continue;
        };
        let tool = normalize_tool_name(raw_tool);
        if is_call && is_skill_tool(&tool) {
            extract_skill_tool_argument(&event.content, &mut skills);
            continue;
        }
        for path in extract_read_paths(&tool, &event.content) {
            extract_skill_md_from_path(&path, &mut skills);
        }
    }
    skills
}

fn extract_skill_md_from_path(path: &str, out: &mut BTreeSet<String>) {
    let normalized = path.trim().replace('\\', "/");
    let Some(parent_path) = normalized.strip_suffix("/SKILL.md").or_else(|| {
        let len = normalized.len();
        let suffix_len = "/skill.md".len();
        if len > suffix_len
            && normalized
                .get(len - suffix_len..)
                .is_some_and(|tail| tail.eq_ignore_ascii_case("/skill.md"))
        {
            normalized.get(..len - suffix_len)
        } else {
            None
        }
    }) else {
        return;
    };
    let trimmed = parent_path.trim_end_matches('/');
    let segment = trimmed.rsplit('/').next().unwrap_or(trimmed);
    if let Some(skill) = normalize_skill_name(segment) {
        out.insert(skill);
    }
}

pub(crate) fn is_success_outcome(outcome: &str) -> bool {
    matches!(
        outcome.trim().to_ascii_lowercase().as_str(),
        "success" | "resolved"
    )
}

fn is_skill_tool(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "skill" | "load_skill" | "use_skill" | "invoke_skill" | "read_skill" | "get_skill"
    )
}

fn normalize_skill_name(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '`' | '/' | '\\'));
    if trimmed.is_empty() || trimmed.len() > MAX_SKILL_NAME_CHARS {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(lower.as_str(), "." | ".." | "skills" | "skill") {
        return None;
    }
    if !lower.chars().any(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    if !lower
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return None;
    }
    Some(lower)
}

fn extract_skill_tool_argument(content: &str, out: &mut BTreeSet<String>) {
    if let Ok(value) = serde_json::from_str::<Value>(content) {
        if let Some(obj) = value.as_object() {
            for key in ["skill", "skill_name", "name", "id", "slug"] {
                if let Some(text) = obj.get(key).and_then(Value::as_str)
                    && let Some(skill) = normalize_skill_name(text)
                {
                    out.insert(skill);
                    return;
                }
            }
            for key in ["path", "file_path", "Path", "AbsolutePath", "TargetFile"] {
                if let Some(text) = obj.get(key).and_then(Value::as_str) {
                    let before = out.len();
                    extract_skill_md_from_path(text, out);
                    if out.len() > before {
                        return;
                    }
                    if let Some(skill) = normalize_skill_name(text) {
                        out.insert(skill);
                        return;
                    }
                }
            }
        } else if let Some(text) = value.as_str() {
            let before = out.len();
            extract_skill_md_from_path(text, out);
            if out.len() == before
                && let Some(skill) = normalize_skill_name(text)
            {
                out.insert(skill);
            }
        }
        return;
    }
    if let Some(first) = content.split_whitespace().next()
        && let Some(skill) = normalize_skill_name(first)
    {
        out.insert(skill);
    }
}
