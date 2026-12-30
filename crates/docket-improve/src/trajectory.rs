use std::collections::{HashMap, VecDeque};

use docket_spec::{EventSpan, EventType};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchMode {
    /// Compare positions and require the same length.
    Exact,
    /// Require the expected subsequence, allowing extra calls.
    InOrder,
    /// Require one distinct call for each expectation, allowing extra calls.
    AnyOrder,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedToolCall {
    pub tool_name: String,
    pub required_arg_substrings: Vec<String>,
    pub expect_success: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActualToolCall {
    pub tool_name: String,
    pub arguments: String,
    pub exit_code: Option<i32>,
    pub success: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrajectoryScore {
    pub matched_count: usize,
    pub expected_count: usize,
    pub actual_count: usize,
    pub precision_bps: u32,
    pub recall_bps: u32,
    pub f1_bps: u32,
    pub passed: bool,
    pub missing: Vec<String>,
    pub unexpected: Vec<String>,
}

/// Extract calls from an already authorized event stream. Missing results have
/// unknown status. An error or nonzero exit cannot be erased by a later result.
#[must_use]
pub fn extract_tool_calls(events: &[EventSpan]) -> Vec<ActualToolCall> {
    let mut calls = Vec::new();
    let mut indices = HashMap::new();
    for event in events
        .iter()
        .filter(|e| e.event_type == EventType::ToolCall)
    {
        indices
            .entry((&event.case_id, event.span_id.as_str()))
            .and_modify(|index| *index = None)
            .or_insert(Some(calls.len()));
        calls.push(ActualToolCall {
            tool_name: event.tool_name.clone().unwrap_or_default(),
            arguments: event.content.clone(),
            exit_code: event.exit_code,
            success: event.exit_code.map(|code| code == 0),
        });
    }
    for event in events
        .iter()
        .filter(|e| matches!(e.event_type, EventType::ToolResult | EventType::Error))
    {
        let Some(parent) = event.parent_span_id.as_deref() else {
            continue;
        };
        let Some(&Some(index)) = indices.get(&(&event.case_id, parent)) else {
            continue;
        };
        let call = &mut calls[index];
        let success =
            event.event_type != EventType::Error && event.exit_code.is_none_or(|code| code == 0);
        if call.exit_code.is_none_or(|code| code == 0) {
            call.exit_code = event.exit_code.or(call.exit_code);
        }
        call.success = Some(success && call.success != Some(false));
    }
    calls
}

impl ExpectedToolCall {
    fn matches(&self, call: &ActualToolCall) -> bool {
        !self.tool_name.is_empty()
            && self.tool_name == call.tool_name
            && self.expect_success.is_none_or(|s| Some(s) == call.success)
            && self
                .required_arg_substrings
                .iter()
                .all(|arg| call.arguments.contains(arg))
    }
}

pub(crate) fn bps(n: usize, d: usize) -> u32 {
    let value = (n as u128 * 10_000)
        .checked_div(d as u128)
        .unwrap_or_default();
    u32::try_from(value.min(10_000)).unwrap_or_default()
}

pub(crate) fn metrics(matched: usize, actual: usize, expected: usize) -> (u32, u32, u32) {
    (
        bps(matched, actual),
        bps(matched, expected),
        bps(2 * matched, actual + expected),
    )
}

// Hirschberg's split recovers a longest common subsequence without allocating
// an expected-by-actual matrix. A missing early step must not mask later hits.
fn lengths(expected: &[ExpectedToolCall], actual: &[ActualToolCall], reverse: bool) -> Vec<usize> {
    let mut row = vec![0; actual.len() + 1];
    for i in 0..expected.len() {
        let e = &expected[if reverse { expected.len() - 1 - i } else { i }];
        let mut diagonal = 0;
        for j in 0..actual.len() {
            let call = &actual[if reverse { actual.len() - 1 - j } else { j }];
            let score = if e.matches(call) {
                diagonal + 1
            } else {
                row[j].max(row[j + 1])
            };
            diagonal = std::mem::replace(&mut row[j + 1], score);
        }
    }
    row
}

fn align(
    expected: &[ExpectedToolCall],
    actual: &[ActualToolCall],
    offset: usize,
    owners: &mut [Option<usize>],
) {
    if expected.is_empty() || actual.is_empty() {
        return;
    }
    if let [only] = expected {
        if let Some(i) = actual.iter().position(|call| only.matches(call)) {
            owners[i] = Some(offset);
        }
        return;
    }
    let (left, right) = expected.split_at(expected.len() / 2);
    let split = {
        let forward = lengths(left, actual, false);
        let backward = lengths(right, actual, true);
        (0..=actual.len())
            .max_by_key(|&i| forward[i] + backward[actual.len() - i])
            .unwrap_or_default()
    };
    align(left, &actual[..split], offset, &mut owners[..split]);
    align(
        right,
        &actual[split..],
        offset + left.len(),
        &mut owners[split..],
    );
}

// Find augmenting paths iteratively. Greedy matching loses valid matches
// when a general expectation precedes a more specific one for the same tool.
fn unordered(expected: &[ExpectedToolCall], actual: &[ActualToolCall]) -> Vec<Option<usize>> {
    let mut owners = vec![None; actual.len()];
    for start in 0..expected.len() {
        let mut queue = VecDeque::from([start]);
        let mut from = vec![None; expected.len()];
        let mut visited = vec![false; actual.len()];
        'search: while let Some(i) = queue.pop_front() {
            for (j, call) in actual.iter().enumerate() {
                if visited[j] || !expected[i].matches(call) {
                    continue;
                }
                visited[j] = true;
                if let Some(owner) = owners[j] {
                    from[owner] = Some((i, j));
                    queue.push_back(owner);
                } else {
                    let mut edge = Some((i, j));
                    while let Some((a, b)) = edge {
                        owners[b] = Some(a);
                        edge = from[a];
                    }
                    break 'search;
                }
            }
        }
    }
    owners
}

/// Pure comparison of previously authorized spans. This function performs no
/// index lookup. Use the evaluation loop for archive-backed scenarios.
#[must_use]
pub fn evaluate_trajectory(
    expected: &[ExpectedToolCall],
    events: &[EventSpan],
    mode: MatchMode,
) -> TrajectoryScore {
    let actual = extract_tool_calls(events);
    let owners = match mode {
        MatchMode::Exact => actual
            .iter()
            .enumerate()
            .map(|(i, call)| expected.get(i).filter(|e| e.matches(call)).map(|_| i))
            .collect(),
        MatchMode::InOrder => {
            let mut owners = vec![None; actual.len()];
            align(expected, &actual, 0, &mut owners);
            owners
        }
        MatchMode::AnyOrder => unordered(expected, &actual),
    };
    let mut found = vec![false; expected.len()];
    let mut unexpected = Vec::new();
    for (owner, call) in owners.into_iter().zip(&actual) {
        if let Some(i) = owner {
            found[i] = true;
        } else {
            unexpected.push(call.tool_name.clone());
        }
    }
    let missing: Vec<_> = expected
        .iter()
        .zip(found)
        .filter(|(_, hit)| !hit)
        .map(|(e, _)| e.tool_name.clone())
        .collect();
    let matched_count = expected.len() - missing.len();
    let (precision_bps, recall_bps, f1_bps) = metrics(matched_count, actual.len(), expected.len());
    TrajectoryScore {
        matched_count,
        expected_count: expected.len(),
        actual_count: actual.len(),
        precision_bps,
        recall_bps,
        f1_bps,
        passed: missing.is_empty() && (mode != MatchMode::Exact || unexpected.is_empty()),
        missing,
        unexpected,
    }
}
