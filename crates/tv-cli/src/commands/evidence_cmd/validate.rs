//! Check the bounded observation history against aggregate counts and sanitized span metadata.
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use tv_spec::{
    Actor, CheckAttempt, CheckBasis, CheckResult, CheckSummary, EventSpan, EventType,
    RECENT_CHECK_LIMIT,
};

pub(super) fn consistent(c: &CheckSummary) -> bool {
    if c.attempts > tv_vault::DEFAULT_MAX_DECOMPRESSED_BYTES
        || c.passed
            .checked_add(c.failed)
            .and_then(|n| n.checked_add(c.unknown))
            != Some(c.attempts)
        || c.recent.len() as u64 != c.attempts.min(RECENT_CHECK_LIMIT as u64)
        || c.recent.last().map(|a| a.result) != c.last_result
        || (c.tests_passed && c.last_result != Some(CheckResult::Passed))
        || c.retries > c.attempts.saturating_sub(1)
        || c.recoveries > c.retries.min(c.passed).min(c.failed)
        || c.recent.windows(2).any(|p| p[0].call_seq >= p[1].call_seq)
    {
        return false;
    }
    let missing = c.attempts - c.recent.len() as u64;
    let (mut passed, mut failed, mut unknown) = (0, 0, 0);
    let (mut retries, mut recovered, mut uncertain) = (0, 0, 0);
    // Every result and prior attempt can be consumed at most once in this suffix.
    let mut results = BTreeSet::new();
    let mut prior_calls = BTreeSet::new();
    for a in &c.recent {
        if a.result_seq
            .is_some_and(|seq| seq < a.call_seq || !results.insert(seq))
            || (a.result_seq.is_none() && a.basis != CheckBasis::Unknown)
            || (a.result != CheckResult::Unknown
                && (a.result_seq.is_none()
                    || !matches!(a.basis, CheckBasis::ExitCode | CheckBasis::PluginExitCode)))
        {
            return false;
        }
        match a.result {
            CheckResult::Passed => passed += 1,
            CheckResult::Failed => failed += 1,
            CheckResult::Unknown => unknown += 1,
        }
        if let Some(seq) = a.retry_of {
            if seq >= a.call_seq || !prior_calls.insert(seq) {
                return false;
            }
            retries += 1;
            if let Some(prev) = c.recent.iter().find(|p| p.call_seq == seq) {
                if prev.result_seq.is_none_or(|end| end >= a.call_seq) {
                    return false;
                }
                recovered += u64::from(
                    prev.result == CheckResult::Failed && a.result == CheckResult::Passed,
                );
            } else if missing != 0 && c.recent.first().is_some_and(|p| seq < p.call_seq) {
                uncertain += u64::from(a.result == CheckResult::Passed);
            } else {
                return false;
            }
        }
    }
    passed <= c.passed
        && failed <= c.failed
        && unknown <= c.unknown
        && (retries..=retries + missing).contains(&c.retries)
        && (recovered..=recovered + missing + uncertain).contains(&c.recoveries)
}

fn inline(event: &EventSpan) -> bool {
    event.source == "t3"
        && event.tool_name.as_deref() == Some("command_execution")
        && event.actor == Actor::Tool
        && matches!(event.event_type, EventType::ToolResult | EventType::Error)
}

fn call(event: &EventSpan) -> bool {
    inline(event)
        || (event.event_type == EventType::ToolCall
            && event.actor == Actor::Assistant
            && event
                .tool_name
                .as_deref()
                .is_some_and(|name| !name.trim().is_empty()))
}

#[derive(Default)]
pub(super) struct References(BTreeMap<NonZeroU64, Option<EventSpan>>);

impl References {
    pub fn new(c: &CheckSummary) -> Self {
        Self(
            c.recent
                .iter()
                .flat_map(|a| {
                    [Some(a.call_seq), a.result_seq, a.retry_of]
                        .into_iter()
                        .flatten()
                })
                .map(|seq| (seq, None))
                .collect(),
        )
    }

    pub fn observe(&mut self, mut span: EventSpan) {
        if let Some(slot) = self.0.get_mut(&span.seq) {
            span.content = String::new();
            span.reasoning = None;
            *slot = Some(span);
        }
    }

    fn get(&self, seq: NonZeroU64) -> Option<&EventSpan> {
        self.0.get(&seq)?.as_ref()
    }

    pub fn matches(&self, a: &CheckAttempt) -> bool {
        let Some(request) = self.get(a.call_seq).filter(|e| call(e)) else {
            return false;
        };
        if let Some(seq) = a.retry_of
            && !self.get(seq).is_some_and(|prior| {
                call(prior)
                    && prior.source == request.source
                    && prior.tool_name == request.tool_name
            })
        {
            return false;
        }
        let Some(seq) = a.result_seq else {
            return a.result == CheckResult::Unknown;
        };
        let Some(result) = self.get(seq) else {
            return false;
        };
        if result.source != request.source
            || result.actor != Actor::Tool
            || !matches!(result.event_type, EventType::ToolResult | EventType::Error)
            || result
                .tool_name
                .as_ref()
                .is_some_and(|name| Some(name) != request.tool_name.as_ref())
        {
            return false;
        }
        if inline(request) {
            if seq != a.call_seq {
                return false;
            }
        } else if seq <= a.call_seq || result.parent_span_id.as_ref() != Some(&request.span_id) {
            return false;
        }
        match a.result {
            CheckResult::Unknown => true,
            CheckResult::Passed => {
                result.event_type == EventType::ToolResult && result.exit_code == Some(0)
            }
            CheckResult::Failed => result.exit_code.is_some_and(|code| code != 0),
        }
    }
}
