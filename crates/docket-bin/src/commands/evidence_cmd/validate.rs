//! Check the bounded observation history against aggregate counts and sanitized span metadata.
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use docket_spec::{
    Actor, CheckAttempt, CheckBasis, CheckResult, CheckSummary, EventSpan, EventType,
    RECENT_CHECK_LIMIT,
};

pub(super) fn consistent(c: &CheckSummary) -> bool {
    checked_recent_links(c).is_some()
}

pub(crate) struct RecentLinks {
    pub(crate) retries: u64,
    pub(crate) recoveries: u64,
}

/// Only links with both endpoints in the retained history are observable.
/// Aggregate bounds can reject contradictions but cannot prove hidden links.
pub(crate) fn checked_recent_links(c: &CheckSummary) -> Option<RecentLinks> {
    if c.attempts > docket_vault::DEFAULT_MAX_DECOMPRESSED_BYTES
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
        return None;
    }
    let missing = c.attempts - c.recent.len() as u64;
    let (mut passed, mut failed, mut unknown) = (0, 0, 0);
    let (mut retries, mut recovered) = (0, 0);
    let (mut earlier_links, mut passed_after_earlier, mut last_link) = (0, 0_u64, 0);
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
            return None;
        }
        match a.result {
            CheckResult::Passed => passed += 1,
            CheckResult::Failed => failed += 1,
            CheckResult::Unknown => unknown += 1,
        }
        if let Some(seq) = a.retry_of {
            if seq >= a.call_seq || !prior_calls.insert(seq) {
                return None;
            }
            retries += 1;
            if let Some(prev) = c.recent.iter().find(|p| p.call_seq == seq) {
                if prev.result_seq.is_none_or(|end| end >= a.call_seq) {
                    return None;
                }
                recovered += u64::from(
                    prev.result == CheckResult::Failed && a.result == CheckResult::Passed,
                );
            } else if missing != 0 && c.recent.first().is_some_and(|p| seq < p.call_seq) {
                earlier_links += 1;
                last_link = last_link.max(seq.get());
                passed_after_earlier += u64::from(a.result == CheckResult::Passed);
            } else {
                return None;
            }
        }
    }
    let earlier_retries = c.retries.checked_sub(retries)?;
    // Each earlier call can have one successor. The last earlier call has
    // sequence >= missing and can only be retried in the visible window.
    let unused_last = u64::from(last_link < missing);
    if passed > c.passed
        || failed > c.failed
        || unknown > c.unknown
        || c.recent
            .first()
            .is_some_and(|a| a.call_seq.get() <= missing)
        || earlier_retries + earlier_links + unused_last > missing
    {
        return None;
    }
    let earlier_failures = c.failed - failed;
    let earlier_passes = c.passed - passed;
    // Each additional recovery needs an earlier failure and a passing retry.
    // A passing link into a prefix of only failures must be a recovery.
    let mut min = passed_after_earlier.saturating_sub(missing - earlier_failures);
    // If every chain ends in a visible pass and no unknown separates it
    // from an earlier failure, at least one failure-to-pass edge exists.
    if earlier_failures > 0
        && c.unknown == unknown
        && earlier_retries + passed_after_earlier == missing
    {
        min = min.max(1);
    }
    let max = earlier_failures.min(earlier_retries.min(earlier_passes) + passed_after_earlier);
    (recovered + min..=recovered + max)
        .contains(&c.recoveries)
        .then_some(RecentLinks {
            retries: retries - earlier_links,
            recoveries: recovered,
        })
}

fn call(event: &EventSpan) -> bool {
    event.is_inline_t3_command()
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
        if request.is_inline_t3_command() {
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

#[cfg(test)]
mod tests {
    use super::{
        CheckAttempt, CheckBasis, CheckResult, CheckSummary, NonZeroU64, RECENT_CHECK_LIMIT,
        consistent,
    };

    fn recent_passes_after_failures(earlier: u64) -> CheckSummary {
        let passed = RECENT_CHECK_LIMIT as u64;
        let recent = (earlier..earlier + passed)
            .map(|index| {
                let seq = NonZeroU64::MIN.saturating_add(index);
                CheckAttempt {
                    call_seq: seq,
                    result_seq: Some(seq),
                    basis: CheckBasis::ExitCode,
                    result: CheckResult::Passed,
                    retry_of: None,
                }
            })
            .collect();
        CheckSummary {
            attempts: earlier + passed,
            passed,
            failed: earlier,
            recent,
            last_result: Some(CheckResult::Passed),
            ..CheckSummary::default()
        }
    }

    #[test]
    fn a_single_earlier_attempt_cannot_be_a_retry_of_itself() {
        let mut c = recent_passes_after_failures(1);
        assert!(consistent(&c));
        c.retries = 1;
        c.recoveries = 1;
        assert!(!consistent(&c));
        // A visible pass retrying that earlier failure is a real recovery.
        c.recent[0].retry_of = NonZeroU64::new(1);
        assert!(consistent(&c));
        c.recoveries = 0;
        assert!(!consistent(&c));
    }

    #[test]
    fn older_retries_and_crossing_links_cannot_consume_the_same_attempt_twice() {
        let mut c = recent_passes_after_failures(2);
        c.retries = 1;
        assert!(consistent(&c));
        c.recoveries = 1;
        assert!(!consistent(&c), "neither earlier attempt passed");
        c.recent[0].retry_of = NonZeroU64::new(1);
        c.recent[1].retry_of = NonZeroU64::new(2);
        c.retries = 2;
        c.recoveries = 2;
        assert!(consistent(&c));
        c.retries = 3;
        assert!(
            !consistent(&c),
            "both earlier attempts already have a retry"
        );
    }

    #[test]
    fn earlier_references_must_fit_the_available_sequence_numbers() {
        let mut c = recent_passes_after_failures(2);
        c.recent[0].call_seq = NonZeroU64::MIN.saturating_add(1);
        assert!(
            !consistent(&c),
            "only sequence 1 precedes the visible calls"
        );
        let mut c = recent_passes_after_failures(2);
        c.retries = 2;
        c.recoveries = 1;
        c.recent[0].retry_of = NonZeroU64::new(1);
        assert!(!consistent(&c), "the only predecessor for call 2 is taken");
        c.recent[0].retry_of = NonZeroU64::new(2);
        assert!(consistent(&c));
    }

    #[test]
    fn a_hidden_failure_followed_by_a_pass_can_also_recover_entirely_out_of_view() {
        let mut c = recent_passes_after_failures(2);
        c.failed -= 1;
        c.passed += 1;
        c.retries = 1;
        c.recoveries = 1;
        assert!(consistent(&c));
        c.recent[0].retry_of = NonZeroU64::new(2);
        c.retries += 1;
        assert!(consistent(&c));
        c.recoveries = 0;
        assert!(
            !consistent(&c),
            "a chain ending in a pass has to recover from its failure"
        );
    }

    #[test]
    fn a_long_chain_can_recover_before_the_recent_window() {
        let mut c = recent_passes_after_failures(19);
        c.failed = 1;
        c.passed = c.attempts - 1;
        c.retries = c.attempts - 1;
        c.recoveries = 1;
        for check in &mut c.recent {
            check.retry_of = NonZeroU64::new(check.call_seq.get() - 1);
        }
        assert!(consistent(&c));
    }
}
