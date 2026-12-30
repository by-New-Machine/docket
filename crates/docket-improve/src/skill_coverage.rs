use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use docket_index::SearchableCardSource;
use docket_spec::{CaseCard, EventSpan, EventType};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cards::authorized_cards;
use crate::trajectory::bps;
use crate::waste::{SanitizedEventSource, WasteConfig, analyze_case_waste, normalize_tool_name};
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
    let cards = authorized_cards(source, filter)?;
    let mut acc = SkillCoverageAccumulator::new(config.clone())?;
    for card in &cards {
        let spans = events.load_sanitized_events(&card.case_id)?;
        acc.observe_case(card, spans.as_deref())?;
    }
    Ok(acc.finish())
}

/// Deterministically extract all referenced skill names from a case card and optional events.
#[must_use]
pub fn detect_case_skills(card: &CaseCard, events: Option<&[EventSpan]>) -> BTreeSet<String> {
    let mut skills = BTreeSet::new();
    for text in [&card.title, &card.goal]
        .into_iter()
        .chain(&card.what_worked)
        .chain(&card.dead_ends)
        .chain(&card.verification_commands)
    {
        extract_skill_md_references(text, &mut skills);
    }
    if let Some(spans) = events {
        for event in spans {
            extract_skill_md_references(&event.content, &mut skills);
            if event.event_type == EventType::ToolCall
                && let Some(raw_tool) = event.tool_name.as_deref()
                && is_skill_tool(&normalize_tool_name(raw_tool))
            {
                extract_skill_tool_argument(&event.content, &mut skills);
            }
        }
    }
    skills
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

fn is_path_boundary(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | ',' | ';' | '='
        )
}

fn extract_skill_md_references(text: &str, out: &mut BTreeSet<String>) {
    let bytes = text.as_bytes();
    let needle = b"skill.md";
    if bytes.len() < needle.len() + 2 {
        return;
    }
    let mut i = 0;
    while i + needle.len() <= bytes.len() {
        let sep = bytes[i];
        if (sep == b'/' || sep == b'\\')
            && i + 1 + needle.len() <= bytes.len()
            && bytes[i + 1..i + 1 + needle.len()].eq_ignore_ascii_case(needle)
        {
            let after_idx = i + 1 + needle.len();
            let valid_after = text.get(after_idx..).is_none_or(|rest| {
                rest.chars()
                    .next()
                    .is_none_or(|ch| is_path_boundary(ch) || matches!(ch, ':' | '#' | '?'))
            });
            if valid_after && let Some(prefix) = text.get(..i) {
                let trimmed = prefix.trim_end_matches(['/', '\\']);
                let start = trimmed
                    .char_indices()
                    .rev()
                    .find(|&(_, ch)| ch == '/' || ch == '\\' || is_path_boundary(ch) || ch == ':')
                    .map_or(0, |(pos, ch)| pos + ch.len_utf8());
                if let Some(segment) = trimmed.get(start..)
                    && let Some(skill) = normalize_skill_name(segment)
                {
                    out.insert(skill);
                }
            }
            i = after_idx;
            continue;
        }
        i += 1;
    }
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
            for key in ["path", "file_path"] {
                if let Some(text) = obj.get(key).and_then(Value::as_str) {
                    let before = out.len();
                    extract_skill_md_references(text, out);
                    if out.len() > before {
                        return;
                    }
                    if let Some(skill) = normalize_skill_name(text) {
                        out.insert(skill);
                        return;
                    }
                }
            }
        } else if let Some(text) = value.as_str()
            && let Some(skill) = normalize_skill_name(text)
        {
            out.insert(skill);
        }
        return;
    }
    if let Some(first) = content.split_whitespace().next()
        && let Some(skill) = normalize_skill_name(first)
    {
        out.insert(skill);
    }
}
