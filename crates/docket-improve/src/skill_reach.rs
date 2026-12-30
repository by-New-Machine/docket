use crate::{ImproveError, ImproveFilter, trajectory::metrics};
use docket_index::SearchableCardSource;
use docket_spec::{CaseCard, CaseId, EventSpan, EventType};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriggerSpec {
    pub rule_id: String,
    pub match_any_tool: Vec<String>,
    pub match_any_error_tag: Vec<String>,
    pub match_any_text: Vec<String>,
}

/// Cards and spans have no classification. Keep the source so a later
/// reclassification can veto even a previously accepted label.
#[derive(Clone)]
pub struct LabeledTrajectory<'a> {
    pub case_id: CaseId,
    pub should_trigger: bool,
    pub card: CaseCard,
    pub events: Vec<EventSpan>,
    source: &'a dyn SearchableCardSource,
    filter: &'a ImproveFilter,
}

impl fmt::Debug for LabeledTrajectory<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LabeledTrajectory")
            .field("should_trigger", &self.should_trigger)
            .finish_non_exhaustive()
    }
}

impl<'a> LabeledTrajectory<'a> {
    pub fn new(
        source: &'a dyn SearchableCardSource,
        filter: &'a ImproveFilter,
        case_id: CaseId,
        should_trigger: bool,
        events: Vec<EventSpan>,
    ) -> Result<Self, ImproveError> {
        let card = filter.cards(source)?.one(&case_id)?;
        let case = Self {
            case_id,
            should_trigger,
            card,
            events,
            source,
            filter,
        };
        case.check_ids()?;
        Ok(case)
    }

    fn check_ids(&self) -> Result<(), ImproveError> {
        if self.card.case_id != self.case_id
            || self.events.iter().any(|e| e.case_id != self.case_id)
        {
            return Err(ImproveError::EvalFailed(
                "trajectory case ID mismatch".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SkillReachReport {
    pub rule_id: String,
    pub tp: usize,
    pub fp: usize,
    pub fn_count: usize,
    pub tn: usize,
    pub precision_bps: u32,
    pub recall_bps: u32,
    pub f1_bps: u32,
    pub missed_case_ids: Vec<CaseId>,
    pub false_alarm_case_ids: Vec<CaseId>,
}

impl TriggerSpec {
    fn validate(&self) -> Result<(), ImproveError> {
        let mut criteria = self
            .match_any_tool
            .iter()
            .chain(&self.match_any_error_tag)
            .chain(&self.match_any_text)
            .peekable();
        if self.rule_id.trim().is_empty()
            || criteria.peek().is_none()
            || criteria.any(|c| c.trim().is_empty())
        {
            return Err(ImproveError::EvalFailed(
                "rule ID and nonblank trigger criteria required".into(),
            ));
        }
        Ok(())
    }

    fn matches(&self, case: &LabeledTrajectory<'_>) -> bool {
        let card = &case.card;
        let contains = |text: &str| self.match_any_text.iter().any(|part| text.contains(part));
        card.error_tags
            .iter()
            .any(|tag| self.match_any_error_tag.contains(tag))
            || [&card.title, &card.goal, &card.outcome]
                .into_iter()
                .chain(&card.what_worked)
                .chain(&card.dead_ends)
                .chain(&card.verification_commands)
                .any(|s| contains(s))
            || case.events.iter().any(|e| {
                (e.event_type == EventType::ToolCall
                    && e.tool_name
                        .as_ref()
                        .is_some_and(|name| self.match_any_tool.contains(name)))
                    || contains(&e.content)
            })
    }
}

/// Criteria are alternatives. Tools and tags match exactly, text uses a
/// case-sensitive substring. Undefined ratios are zero.
pub fn measure_skill_reach(
    spec: &TriggerSpec,
    cases: &[LabeledTrajectory<'_>],
) -> Result<SkillReachReport, ImproveError> {
    for case in cases {
        case.filter.validate()?;
    }
    spec.validate()?;
    for case in cases {
        let card = case.filter.cards(case.source)?.one(&case.case_id)?;
        if card != case.card {
            return Err(ImproveError::EvalFailed(
                "stale or substituted case card".into(),
            ));
        }
        case.check_ids()?;
    }
    let mut report = SkillReachReport {
        rule_id: spec.rule_id.clone(),
        ..Default::default()
    };
    for case in cases {
        match (case.should_trigger, spec.matches(case)) {
            (true, true) => report.tp += 1,
            (false, false) => report.tn += 1,
            (true, false) => report.missed_case_ids.push(case.case_id.clone()),
            (false, true) => report.false_alarm_case_ids.push(case.case_id.clone()),
        }
    }
    report.fp = report.false_alarm_case_ids.len();
    report.fn_count = report.missed_case_ids.len();
    (report.precision_bps, report.recall_bps, report.f1_bps) = metrics(
        report.tp,
        report.tp + report.fp,
        report.tp + report.fn_count,
    );
    Ok(report)
}
