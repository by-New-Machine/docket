mod paths;
mod slice;

use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BinaryHeap, HashMap};
use std::ops::ControlFlow;

use docket_index::SearchableCardSource;
use docket_spec::{Actor, CaseCard, CaseId, EventSpan, EventType};
use serde::{Deserialize, Serialize};

pub(crate) use self::paths::{extract_read_paths, normalize_tool_name};
use self::paths::{extract_read_targets, extract_target_key, extract_write_paths};
use self::slice::ReadSlice;
use crate::cards::for_each_authorized_card;
use crate::trajectory::bps;
use crate::{ImproveError, ImproveFilter};

const MAX_TOP_TOOLS: usize = 20;
/// Default cap on per-case entries retained in [`WasteReport::cases`].
/// Aggregate totals and rates remain exact across arbitrarily many cases.
pub const DEFAULT_MAX_REPORTED_CASES: usize = 200;

/// Read-only source of already-authorized sanitized event spans.
///
/// Implementations must read only through `AgentReadGateway` / `SanitizedVaultReader`
/// and never access `raw-custody`, `client_nda`, `secret`, or policy-vetoed cases.
pub trait SanitizedEventSource {
    /// Load sanitized event spans for an authorized case.
    ///
    /// Returns `Ok(None)` when the case's sanitized vault objects are not yet
    /// uploaded or verified so callers can record it as skipped without failing.
    fn load_sanitized_events(
        &self,
        case_id: &CaseId,
    ) -> Result<Option<Vec<EventSpan>>, ImproveError>;
}

/// Thresholds and bounds for deterministic silent-waste detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasteConfig {
    /// Minimum repeated identical failing tool calls to flag a rework loop (default 3).
    pub min_rework_repeats: usize,
    /// Minimum consecutive reads of the same path without an intervening write (default 3).
    pub min_redundant_reads: usize,
    /// Optional cap on authorized cases analyzed (ordered by `case_id`).
    pub limit_cases: Option<usize>,
}

impl Default for WasteConfig {
    fn default() -> Self {
        Self {
            min_rework_repeats: 3,
            min_redundant_reads: 3,
            limit_cases: None,
        }
    }
}

impl WasteConfig {
    pub fn validate(&self) -> Result<(), ImproveError> {
        if self.min_rework_repeats < 2 {
            return Err(ImproveError::InsufficientEvidence(
                "min_rework_repeats must be at least 2".into(),
            ));
        }
        if self.min_redundant_reads < 2 {
            return Err(ImproveError::InsufficientEvidence(
                "min_redundant_reads must be at least 2".into(),
            ));
        }
        if self.limit_cases == Some(0) {
            return Err(ImproveError::InsufficientEvidence(
                "limit_cases must be positive".into(),
            ));
        }
        Ok(())
    }
}

/// Aggregated silent waste attributed to a normalized tool name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolWasteSummary {
    pub tool_name: String,
    pub wasted_calls: usize,
    pub rework_loops: usize,
    pub redundant_reads: usize,
    pub steering_reworks: usize,
}

/// Deterministic per-case silent-waste counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseWasteSummary {
    pub case_id: CaseId,
    pub repo_id: Option<String>,
    pub rework_loops: usize,
    pub redundant_reads: usize,
    pub steering_reworks: usize,
    pub total_wasted_calls: usize,
}

/// Aggregate silent-waste report across authorized searchable cases.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasteReport {
    pub total_cases: usize,
    pub analyzed_cases: usize,
    pub skipped_cases: usize,
    pub cases_with_waste: usize,
    pub rework_loop_count: usize,
    pub redundant_read_count: usize,
    pub steering_rework_count: usize,
    pub total_wasted_calls: usize,
    pub waste_rate_bps: u32,
    pub top_tools: Vec<ToolWasteSummary>,
    pub cases: Vec<CaseWasteSummary>,
}

#[derive(Debug, Default)]
struct ToolTally {
    wasted_calls: usize,
    rework_loops: usize,
    redundant_reads: usize,
    steering_reworks: usize,
}

struct CaseWasteDetail {
    summary: CaseWasteSummary,
    tools: BTreeMap<String, ToolTally>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TopCaseEntry(CaseWasteSummary);

impl Ord for TopCaseEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        // Ascending order matches final report order (most wasted calls first, then case_id ASC).
        // BinaryHeap pops the greatest item, evicting the least-wasted entry first.
        (Reverse(self.0.total_wasted_calls), &self.0.case_id)
            .cmp(&(Reverse(other.0.total_wasted_calls), &other.0.case_id))
    }
}

impl PartialOrd for TopCaseEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Streaming bounded-memory accumulator for [`WasteReport`].
#[derive(Debug)]
pub struct WasteAccumulator {
    config: WasteConfig,
    max_reported_cases: usize,
    total_cases: usize,
    analyzed_cases: usize,
    skipped_cases: usize,
    cases_with_waste: usize,
    rework_loop_count: usize,
    redundant_read_count: usize,
    steering_rework_count: usize,
    total_wasted_calls: usize,
    tools: BTreeMap<String, ToolTally>,
    top_cases: BinaryHeap<TopCaseEntry>,
}

impl WasteAccumulator {
    pub fn new(config: WasteConfig) -> Result<Self, ImproveError> {
        config.validate()?;
        Ok(Self {
            config,
            max_reported_cases: DEFAULT_MAX_REPORTED_CASES,
            total_cases: 0,
            analyzed_cases: 0,
            skipped_cases: 0,
            cases_with_waste: 0,
            rework_loop_count: 0,
            redundant_read_count: 0,
            steering_rework_count: 0,
            total_wasted_calls: 0,
            tools: BTreeMap::new(),
            top_cases: BinaryHeap::new(),
        })
    }

    /// Bounds the number of per-case entries retained in [`WasteReport::cases`]
    /// (default [`DEFAULT_MAX_REPORTED_CASES`]). Aggregate totals always cover all observed cases.
    #[must_use]
    pub fn with_max_reported_cases(mut self, max_reported_cases: usize) -> Self {
        self.max_reported_cases = max_reported_cases;
        while self.top_cases.len() > self.max_reported_cases {
            let _ = self.top_cases.pop();
        }
        self
    }

    /// Record an authorized case whose sanitized vault objects are not yet available.
    pub const fn record_skipped(&mut self) {
        self.total_cases += 1;
        self.skipped_cases += 1;
    }

    /// Analyze one authorized case's sanitized event stream and merge into totals.
    pub fn observe_case(
        &mut self,
        card: &CaseCard,
        events: &[EventSpan],
    ) -> Result<CaseWasteSummary, ImproveError> {
        let detail = analyze_case_detail(card, events, &self.config)?;
        self.total_cases += 1;
        self.analyzed_cases += 1;
        self.rework_loop_count = self
            .rework_loop_count
            .saturating_add(detail.summary.rework_loops);
        self.redundant_read_count = self
            .redundant_read_count
            .saturating_add(detail.summary.redundant_reads);
        self.steering_rework_count = self
            .steering_rework_count
            .saturating_add(detail.summary.steering_reworks);
        self.total_wasted_calls = self
            .total_wasted_calls
            .saturating_add(detail.summary.total_wasted_calls);
        for (tool, tally) in detail.tools {
            let entry = self.tools.entry(tool).or_default();
            entry.wasted_calls = entry.wasted_calls.saturating_add(tally.wasted_calls);
            entry.rework_loops = entry.rework_loops.saturating_add(tally.rework_loops);
            entry.redundant_reads = entry.redundant_reads.saturating_add(tally.redundant_reads);
            entry.steering_reworks = entry
                .steering_reworks
                .saturating_add(tally.steering_reworks);
        }
        if detail.summary.total_wasted_calls > 0 {
            self.cases_with_waste += 1;
            if self.max_reported_cases > 0 {
                let candidate = TopCaseEntry(detail.summary.clone());
                if self.top_cases.len() < self.max_reported_cases {
                    self.top_cases.push(candidate);
                } else if self
                    .top_cases
                    .peek()
                    .is_some_and(|worst| candidate < *worst)
                {
                    let _ = self.top_cases.pop();
                    self.top_cases.push(candidate);
                }
            }
        }
        Ok(detail.summary)
    }

    #[must_use]
    pub fn finish(self) -> WasteReport {
        let cases = self
            .top_cases
            .into_sorted_vec()
            .into_iter()
            .map(|entry| entry.0)
            .collect();
        let mut top_tools: Vec<ToolWasteSummary> = self
            .tools
            .into_iter()
            .filter(|(_, tally)| tally.wasted_calls > 0)
            .map(|(tool_name, tally)| ToolWasteSummary {
                tool_name,
                wasted_calls: tally.wasted_calls,
                rework_loops: tally.rework_loops,
                redundant_reads: tally.redundant_reads,
                steering_reworks: tally.steering_reworks,
            })
            .collect();
        top_tools.sort_by(|a, b| {
            (Reverse(a.wasted_calls), &a.tool_name).cmp(&(Reverse(b.wasted_calls), &b.tool_name))
        });
        top_tools.truncate(MAX_TOP_TOOLS);
        WasteReport {
            total_cases: self.total_cases,
            analyzed_cases: self.analyzed_cases,
            skipped_cases: self.skipped_cases,
            cases_with_waste: self.cases_with_waste,
            rework_loop_count: self.rework_loop_count,
            redundant_read_count: self.redundant_read_count,
            steering_rework_count: self.steering_rework_count,
            total_wasted_calls: self.total_wasted_calls,
            waste_rate_bps: bps(self.cases_with_waste, self.analyzed_cases),
            top_tools,
            cases,
        }
    }
}

/// Analyze a single authorized case's sanitized event stream.
pub fn analyze_case_waste(
    card: &CaseCard,
    events: &[EventSpan],
    config: &WasteConfig,
) -> Result<CaseWasteSummary, ImproveError> {
    config.validate()?;
    Ok(analyze_case_detail(card, events, config)?.summary)
}

/// Analyze all authorized searchable cases using a read-only sanitized event source.
pub fn analyze_waste(
    source: &dyn SearchableCardSource,
    events: &dyn SanitizedEventSource,
    filter: &ImproveFilter,
    config: &WasteConfig,
) -> Result<WasteReport, ImproveError> {
    config.validate()?;
    let mut acc = WasteAccumulator::new(*config)?;
    let mut processed = 0usize;
    for_each_authorized_card(source, filter, |card| {
        if config.limit_cases.is_some_and(|limit| processed >= limit) {
            return Ok(ControlFlow::Break(()));
        }
        match events.load_sanitized_events(&card.case_id)? {
            Some(spans) => {
                acc.observe_case(&card, &spans)?;
            }
            None => acc.record_skipped(),
        }
        processed += 1;
        if config.limit_cases.is_some_and(|limit| processed >= limit) {
            Ok(ControlFlow::Break(()))
        } else {
            Ok(ControlFlow::Continue(()))
        }
    })?;
    Ok(acc.finish())
}

struct ResolvedCall {
    tool_name: String,
    arguments: String,
    failed: bool,
    user_turn_epoch: usize,
}

fn resolve_stream_calls(events: &[EventSpan]) -> Vec<ResolvedCall> {
    let mut calls: Vec<ResolvedCall> = Vec::new();
    let mut indices: HashMap<(&CaseId, &str), Option<usize>> = HashMap::new();
    let mut user_turn_epoch = 0usize;

    for event in events {
        if event.actor == Actor::User && event.event_type == EventType::Message {
            user_turn_epoch += 1;
            continue;
        }
        if event.event_type == EventType::ToolCall {
            let tool_name = normalize_tool_name(event.tool_name.as_deref().unwrap_or_default());
            indices
                .entry((&event.case_id, event.span_id.as_str()))
                .and_modify(|slot| *slot = None)
                .or_insert(Some(calls.len()));
            calls.push(ResolvedCall {
                tool_name,
                arguments: event.content.clone(),
                failed: event.exit_code.is_some_and(|code| code != 0),
                user_turn_epoch,
            });
            continue;
        }
        if matches!(event.event_type, EventType::ToolResult | EventType::Error) {
            let is_failure = event.event_type == EventType::Error
                || event.exit_code.is_some_and(|code| code != 0);
            if let Some(parent) = event.parent_span_id.as_deref() {
                if let Some(&Some(index)) = indices.get(&(&event.case_id, parent))
                    && is_failure
                {
                    calls[index].failed = true;
                }
                continue;
            }
            if event.is_inline_t3_command()
                || (event.event_type == EventType::Error && event.tool_name.is_some())
            {
                let tool_name = normalize_tool_name(event.tool_name.as_deref().unwrap_or_default());
                if !tool_name.is_empty() {
                    calls.push(ResolvedCall {
                        tool_name,
                        arguments: event.content.clone(),
                        failed: is_failure,
                        user_turn_epoch,
                    });
                }
            }
        }
    }
    calls
}

struct ReadCluster {
    covered: ReadSlice,
    tools: Vec<String>,
}

fn flush_read_clusters(
    clusters: Vec<ReadCluster>,
    min_redundant_reads: usize,
    redundant_reads: &mut usize,
    total_wasted_calls: &mut usize,
    tools: &mut BTreeMap<String, ToolTally>,
) {
    for cluster in clusters {
        flush_redundant_reads(
            cluster.tools,
            min_redundant_reads,
            redundant_reads,
            total_wasted_calls,
            tools,
        );
    }
}

fn paths_match_for_reset(read_path: &str, write_path: &str) -> bool {
    if read_path == write_path {
        return true;
    }
    let is_suffix_match = |abs: &str, rel: &str| {
        abs.starts_with('/')
            && !rel.starts_with('/')
            && abs.ends_with(rel)
            && abs.as_bytes().get(abs.len().saturating_sub(rel.len() + 1)) == Some(&b'/')
    };
    is_suffix_match(read_path, write_path) || is_suffix_match(write_path, read_path)
}

fn flush_matching_reads(
    read_runs: &mut BTreeMap<String, Vec<ReadCluster>>,
    write_path: &str,
    min_redundant_reads: usize,
    redundant_reads: &mut usize,
    total_wasted_calls: &mut usize,
    tools: &mut BTreeMap<String, ToolTally>,
) {
    let keys: Vec<String> = read_runs
        .keys()
        .filter(|read_path| paths_match_for_reset(read_path, write_path))
        .cloned()
        .collect();
    for key in keys {
        if let Some(prev_reads) = read_runs.remove(&key) {
            flush_read_clusters(
                prev_reads,
                min_redundant_reads,
                redundant_reads,
                total_wasted_calls,
                tools,
            );
        }
    }
}

fn record_read_target(
    runs: &mut BTreeMap<String, Vec<ReadCluster>>,
    path: String,
    slice: ReadSlice,
    tool_name: String,
) {
    let clusters = runs.entry(path).or_default();
    let mut merged: Option<ReadCluster> = None;
    let mut retained = Vec::with_capacity(clusters.len() + 1);
    for cluster in clusters.drain(..) {
        if cluster.covered.covers_or_overlaps(&slice) {
            if let Some(mut acc) = merged.take() {
                acc.covered.merge_overlapping(&cluster.covered);
                acc.tools.extend(cluster.tools);
                merged = Some(acc);
            } else {
                merged = Some(cluster);
            }
        } else {
            retained.push(cluster);
        }
    }
    if let Some(mut acc) = merged {
        acc.covered.merge_overlapping(&slice);
        acc.tools.push(tool_name);
        retained.push(acc);
    } else {
        retained.push(ReadCluster {
            covered: slice,
            tools: vec![tool_name],
        });
    }
    *clusters = retained;
}

fn flush_redundant_reads(
    reads: Vec<String>,
    min_redundant_reads: usize,
    redundant_reads: &mut usize,
    total_wasted_calls: &mut usize,
    tools: &mut BTreeMap<String, ToolTally>,
) {
    if reads.len() < min_redundant_reads {
        return;
    }
    *redundant_reads += 1;
    let wasted = reads.len() - 1;
    *total_wasted_calls += wasted;
    if let Some(first) = reads.first() {
        tools.entry(first.clone()).or_default().redundant_reads += 1;
    }
    for tool in reads.into_iter().skip(1) {
        tools.entry(tool).or_default().wasted_calls += 1;
    }
}

fn analyze_case_detail(
    card: &CaseCard,
    events: &[EventSpan],
    config: &WasteConfig,
) -> Result<CaseWasteDetail, ImproveError> {
    if events.iter().any(|event| event.case_id != card.case_id) {
        return Err(ImproveError::EvalFailed(
            "sanitized event case ID mismatch".into(),
        ));
    }

    let calls = resolve_stream_calls(events);
    let mut tools: BTreeMap<String, ToolTally> = BTreeMap::new();
    let mut rework_loops = 0usize;
    let mut redundant_reads = 0usize;
    let mut steering_reworks = 0usize;
    let mut total_wasted_calls = 0usize;

    // 1. Rework loops: repeated failing tool calls with same (tool_name, target/command key).
    let mut fail_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    for call in &calls {
        if !call.failed || call.tool_name.is_empty() {
            continue;
        }
        let target_key = extract_target_key(&call.arguments);
        *fail_counts
            .entry((call.tool_name.clone(), target_key))
            .or_default() += 1;
    }
    for ((tool_name, _), count) in fail_counts {
        if count >= config.min_rework_repeats {
            let wasted = count - 1;
            rework_loops += 1;
            total_wasted_calls += wasted;
            let entry = tools.entry(tool_name).or_default();
            entry.rework_loops += 1;
            entry.wasted_calls += wasted;
        }
    }

    // 2. Redundant reads & 3. Steering reworks in chronological call order.
    let mut read_runs: BTreeMap<String, Vec<ReadCluster>> = BTreeMap::new();
    let mut last_edit_epoch: BTreeMap<String, usize> = BTreeMap::new();

    for call in &calls {
        let write_paths = extract_write_paths(&call.tool_name, &call.arguments);
        if !write_paths.is_empty() {
            if !call.failed {
                for path in write_paths {
                    flush_matching_reads(
                        &mut read_runs,
                        &path,
                        config.min_redundant_reads,
                        &mut redundant_reads,
                        &mut total_wasted_calls,
                        &mut tools,
                    );
                    if let Some(&prev_epoch) = last_edit_epoch.get(&path)
                        && prev_epoch < call.user_turn_epoch
                    {
                        steering_reworks += 1;
                        total_wasted_calls += 1;
                        let entry = tools.entry(call.tool_name.clone()).or_default();
                        entry.steering_reworks += 1;
                        entry.wasted_calls += 1;
                    }
                    last_edit_epoch.insert(path, call.user_turn_epoch);
                }
            }
            continue;
        }

        let read_targets = extract_read_targets(&call.tool_name, &call.arguments);
        for target in read_targets {
            record_read_target(
                &mut read_runs,
                target.path,
                target.slice,
                call.tool_name.clone(),
            );
        }
    }

    for (_, prev_reads) in read_runs {
        flush_read_clusters(
            prev_reads,
            config.min_redundant_reads,
            &mut redundant_reads,
            &mut total_wasted_calls,
            &mut tools,
        );
    }

    Ok(CaseWasteDetail {
        summary: CaseWasteSummary {
            case_id: card.case_id.clone(),
            repo_id: card.repo_id.clone(),
            rework_loops,
            redundant_reads,
            steering_reworks,
            total_wasted_calls,
        },
        tools,
    })
}
