use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use docket_index::SearchableCardSource;
use docket_spec::{Actor, CaseCard, CaseId, EventSpan, EventType};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cards::authorized_cards;
use crate::trajectory::bps;
use crate::{ImproveError, ImproveFilter};

const MAX_KEY_CHARS: usize = 256;
const MAX_TOP_TOOLS: usize = 20;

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

/// Streaming bounded-memory accumulator for [`WasteReport`].
#[derive(Debug)]
pub struct WasteAccumulator {
    config: WasteConfig,
    total_cases: usize,
    analyzed_cases: usize,
    skipped_cases: usize,
    rework_loop_count: usize,
    redundant_read_count: usize,
    steering_rework_count: usize,
    total_wasted_calls: usize,
    tools: BTreeMap<String, ToolTally>,
    cases: Vec<CaseWasteSummary>,
}

impl WasteAccumulator {
    pub fn new(config: WasteConfig) -> Result<Self, ImproveError> {
        config.validate()?;
        Ok(Self {
            config,
            total_cases: 0,
            analyzed_cases: 0,
            skipped_cases: 0,
            rework_loop_count: 0,
            redundant_read_count: 0,
            steering_rework_count: 0,
            total_wasted_calls: 0,
            tools: BTreeMap::new(),
            cases: Vec::new(),
        })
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
            self.cases.push(detail.summary.clone());
        }
        Ok(detail.summary)
    }

    #[must_use]
    pub fn finish(mut self) -> WasteReport {
        self.cases.sort_by(|a, b| {
            (Reverse(a.total_wasted_calls), &a.case_id)
                .cmp(&(Reverse(b.total_wasted_calls), &b.case_id))
        });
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
        let cases_with_waste = self.cases.len();
        WasteReport {
            total_cases: self.total_cases,
            analyzed_cases: self.analyzed_cases,
            skipped_cases: self.skipped_cases,
            cases_with_waste,
            rework_loop_count: self.rework_loop_count,
            redundant_read_count: self.redundant_read_count,
            steering_rework_count: self.steering_rework_count,
            total_wasted_calls: self.total_wasted_calls,
            waste_rate_bps: bps(cases_with_waste, self.analyzed_cases),
            top_tools,
            cases: self.cases,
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
    let mut cards = authorized_cards(source, filter)?;
    if let Some(limit) = config.limit_cases {
        cards.truncate(limit);
    }
    let mut acc = WasteAccumulator::new(*config)?;
    for card in &cards {
        match events.load_sanitized_events(&card.case_id)? {
            Some(spans) => {
                acc.observe_case(card, &spans)?;
            }
            None => acc.record_skipped(),
        }
    }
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
            if let Some(parent) = event.parent_span_id.as_deref()
                && let Some(&Some(index)) = indices.get(&(&event.case_id, parent))
            {
                if is_failure {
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
    let mut read_runs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut last_edit_epoch: BTreeMap<String, usize> = BTreeMap::new();

    for call in &calls {
        let write_paths = extract_write_paths(&call.tool_name, &call.arguments);
        if !write_paths.is_empty() {
            for path in write_paths {
                if let Some(prev_reads) = read_runs.remove(&path) {
                    flush_redundant_reads(
                        prev_reads,
                        config.min_redundant_reads,
                        &mut redundant_reads,
                        &mut total_wasted_calls,
                        &mut tools,
                    );
                }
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
            continue;
        }

        let read_paths = extract_read_paths(&call.tool_name, &call.arguments);
        for path in read_paths {
            read_runs
                .entry(path)
                .or_default()
                .push(call.tool_name.clone());
        }
    }

    for (_, prev_reads) in read_runs {
        flush_redundant_reads(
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

pub(crate) fn normalize_tool_name(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed
        .rsplit_once(':')
        .map_or(trimmed, |(_, suffix)| suffix);
    stripped.trim().to_ascii_lowercase()
}

fn collapse_bounded(raw: &str) -> String {
    let mut out = String::new();
    let mut chars = 0usize;
    for part in raw.split_whitespace() {
        if !out.is_empty() {
            if chars + 1 > MAX_KEY_CHARS {
                break;
            }
            out.push(' ');
            chars += 1;
        }
        for ch in part.chars() {
            if chars >= MAX_KEY_CHARS {
                return out;
            }
            out.push(ch);
            chars += 1;
        }
    }
    out
}

fn extract_shell_command(arguments: &str) -> Option<String> {
    if let Ok(value) = serde_json::from_str::<Value>(arguments) {
        if let Some(obj) = value.as_object() {
            for key in ["cmd", "command", "CommandLine", "script", "shell_command"] {
                if let Some(val) = obj.get(key) {
                    if let Some(text) = val.as_str() {
                        let cleaned = collapse_bounded(text);
                        if !cleaned.is_empty() {
                            return Some(cleaned);
                        }
                    } else if let Some(arr) = val.as_array() {
                        let joined = arr
                            .iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(" ");
                        let cleaned = collapse_bounded(&joined);
                        if !cleaned.is_empty() {
                            return Some(cleaned);
                        }
                    }
                }
            }
        } else if let Some(text) = value.as_str() {
            let cleaned = collapse_bounded(text);
            if !cleaned.is_empty() {
                return Some(cleaned);
            }
        }
    }
    let first_line = arguments
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())?;
    let stripped = first_line.strip_prefix("$ ").unwrap_or(first_line);
    let cleaned = collapse_bounded(stripped);
    (!cleaned.is_empty()).then_some(cleaned)
}

fn extract_target_key(arguments: &str) -> String {
    if let Ok(value) = serde_json::from_str::<Value>(arguments)
        && let Some(obj) = value.as_object()
    {
        for key in ["cmd", "command", "CommandLine", "script", "shell_command"] {
            if let Some(val) = obj.get(key) {
                if let Some(text) = val.as_str() {
                    return collapse_bounded(text);
                }
                if let Some(arr) = val.as_array() {
                    let joined = arr
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" ");
                    return collapse_bounded(&joined);
                }
            }
        }
        for key in [
            "file_path",
            "path",
            "Path",
            "target_file",
            "TargetFile",
            "file",
            "filename",
            "AbsolutePath",
            "target",
            "uri",
            "url",
            "query",
            "pattern",
        ] {
            if let Some(text) = obj.get(key).and_then(Value::as_str) {
                if let Some(norm) = normalize_path(text) {
                    return norm;
                }
                return collapse_bounded(text);
            }
        }
    }
    extract_shell_command(arguments).unwrap_or_else(|| collapse_bounded(arguments))
}

pub(crate) fn normalize_path(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '`' | ',' | ';'));
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
    {
        return None;
    }
    let replaced = trimmed.replace('\\', "/");
    let mut normalized = replaced.as_str();
    while let Some(rest) = normalized.strip_prefix("./") {
        normalized = rest;
    }
    let mut collapsed = String::with_capacity(normalized.len());
    let mut prev_slash = false;
    for ch in normalized.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
            }
            prev_slash = true;
        } else {
            prev_slash = false;
            collapsed.push(ch);
        }
    }
    let cleaned = collapsed.trim_end_matches('/');
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return None;
    }
    Some(cleaned.chars().take(MAX_KEY_CHARS).collect())
}

fn extract_json_paths(arguments: &str) -> Vec<String> {
    let Ok(value) = serde_json::from_str::<Value>(arguments) else {
        return Vec::new();
    };
    let Some(obj) = value.as_object() else {
        return Vec::new();
    };
    let mut out = BTreeSet::new();
    for key in [
        "file_path",
        "path",
        "Path",
        "target_file",
        "TargetFile",
        "file",
        "filename",
        "AbsolutePath",
    ] {
        if let Some(text) = obj.get(key).and_then(Value::as_str)
            && let Some(path) = normalize_path(text)
        {
            out.insert(path);
        }
    }
    for key in ["paths", "files"] {
        if let Some(arr) = obj.get(key).and_then(Value::as_array) {
            for item in arr.iter().filter_map(Value::as_str) {
                if let Some(path) = normalize_path(item) {
                    out.insert(path);
                }
            }
        }
    }
    out.into_iter().collect()
}

fn is_shell_tool(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "shell"
            | "bash"
            | "sh"
            | "zsh"
            | "exec_command"
            | "run_command"
            | "command_execution"
            | "terminal"
            | "execute_command"
    )
}

fn is_read_tool(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "read_file"
            | "read"
            | "view_file"
            | "open_file"
            | "view_file_outline"
            | "get_file"
            | "get_file_contents"
            | "read_text_file"
            | "file_read"
            | "cat"
            | "head"
            | "tail"
            | "less"
            | "nl"
    )
}

fn is_write_tool(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "write_file"
            | "write"
            | "edit_file"
            | "edit"
            | "multi_edit"
            | "multiedit"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "write_to_file"
            | "create_file"
            | "patch"
            | "apply_patch"
            | "apply_diff"
            | "str_replace"
            | "str_replace_editor"
            | "str_replace_based_edit_tool"
            | "update_file"
            | "notebook_edit"
            | "file_write"
            | "file_edit"
            | "insert_code"
            | "delete_file"
    )
}

fn extract_patch_paths(text: &str) -> Vec<String> {
    let mut paths = BTreeSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        for prefix in [
            "*** Update File:",
            "*** Add File:",
            "*** Delete File:",
            "+++ b/",
        ] {
            if let Some(rest) = trimmed.strip_prefix(prefix)
                && let Some(path) = normalize_path(rest)
            {
                paths.insert(path);
            }
        }
    }
    paths.into_iter().collect()
}

fn unwrap_shell_wrapper(cmd: &str) -> &str {
    let trimmed = cmd.trim();
    for prefix in [
        "bash -lc ",
        "bash -c ",
        "sh -lc ",
        "sh -c ",
        "zsh -lc ",
        "zsh -c ",
    ] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return rest.trim().trim_matches(|c| c == '\'' || c == '"');
        }
    }
    trimmed
}

fn extract_shell_read_paths(cmd: &str) -> Vec<String> {
    let inner = unwrap_shell_wrapper(cmd);
    if inner.contains('>') || inner.contains("tee ") || inner.contains("sed -i") {
        return Vec::new();
    }
    let segment = inner.split('|').next().unwrap_or(inner).trim();
    let tokens: Vec<&str> = segment.split_whitespace().collect();
    let Some(&program) = tokens.first() else {
        return Vec::new();
    };
    let bin = program.rsplit('/').next().unwrap_or(program);
    let mut out = BTreeSet::new();
    match bin {
        "cat" | "bat" | "less" | "nl" => {
            for token in tokens.iter().skip(1) {
                if !token.starts_with('-')
                    && let Some(path) = normalize_path(token)
                {
                    out.insert(path);
                }
            }
        }
        "head" | "tail" => {
            let mut skip_next = false;
            for token in tokens.iter().skip(1) {
                if skip_next {
                    skip_next = false;
                    continue;
                }
                if matches!(*token, "-n" | "-c") {
                    skip_next = true;
                    continue;
                }
                if !token.starts_with('-')
                    && let Some(path) = normalize_path(token)
                {
                    out.insert(path);
                }
            }
        }
        "sed" => {
            // `sed -n '1,20p' path/to/file`
            if let Some(last) = tokens
                .last()
                .filter(|t| tokens.len() >= 3 && !t.starts_with('-'))
                && let Some(path) = normalize_path(last)
            {
                out.insert(path);
            }
        }
        _ => {}
    }
    out.into_iter().collect()
}

fn extract_shell_write_paths(cmd: &str) -> Vec<String> {
    let inner = unwrap_shell_wrapper(cmd);
    let tokens: Vec<&str> = inner.split_whitespace().collect();
    let mut out = BTreeSet::new();
    for (idx, token) in tokens.iter().enumerate() {
        if matches!(*token, ">" | ">>" | "1>" | "1>>") {
            if let Some(target) = tokens.get(idx + 1)
                && let Some(path) = normalize_path(target)
            {
                out.insert(path);
            }
            continue;
        }
        if let Some(rest) = token.strip_prefix(">>").or_else(|| token.strip_prefix('>'))
            && !rest.is_empty()
            && let Some(path) = normalize_path(rest)
        {
            out.insert(path);
        }
    }
    if let Some(&first) = tokens.first() {
        let bin = first.rsplit('/').next().unwrap_or(first);
        if bin == "tee" {
            for token in tokens.iter().skip(1) {
                if !token.starts_with('-')
                    && let Some(path) = normalize_path(token)
                {
                    out.insert(path);
                }
            }
        } else if bin == "sed"
            && tokens.iter().any(|t| *t == "-i" || t.starts_with("-i"))
            && let Some(last) = tokens.last()
            && let Some(path) = normalize_path(last)
        {
            out.insert(path);
        } else if matches!(bin, "touch" | "rm") {
            for token in tokens.iter().skip(1) {
                if !token.starts_with('-')
                    && let Some(path) = normalize_path(token)
                {
                    out.insert(path);
                }
            }
        } else if matches!(bin, "cp" | "mv")
            && tokens.len() >= 3
            && let Some(last) = tokens.last()
            && let Some(path) = normalize_path(last)
        {
            out.insert(path);
        }
    }
    out.into_iter().collect()
}

fn extract_read_paths(tool_name: &str, arguments: &str) -> Vec<String> {
    if is_read_tool(tool_name) {
        let json_paths = extract_json_paths(arguments);
        if !json_paths.is_empty() {
            return json_paths;
        }
        if let Some(cmd) = extract_shell_command(arguments) {
            let shell_paths = extract_shell_read_paths(&cmd);
            if !shell_paths.is_empty() {
                return shell_paths;
            }
            if let Some(path) = normalize_path(&cmd) {
                return vec![path];
            }
        }
        return Vec::new();
    }
    if is_shell_tool(tool_name)
        && let Some(cmd) = extract_shell_command(arguments)
    {
        return extract_shell_read_paths(&cmd);
    }
    Vec::new()
}

fn extract_write_paths(tool_name: &str, arguments: &str) -> Vec<String> {
    if is_write_tool(tool_name) {
        let mut paths: BTreeSet<String> = extract_json_paths(arguments).into_iter().collect();
        if matches!(tool_name, "apply_patch" | "patch" | "apply_diff") {
            paths.extend(extract_patch_paths(arguments));
            if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(arguments) {
                for key in ["patch", "input", "diff", "content"] {
                    if let Some(text) = obj.get(key).and_then(Value::as_str) {
                        paths.extend(extract_patch_paths(text));
                    }
                }
            }
        }
        return paths.into_iter().collect();
    }
    if is_shell_tool(tool_name)
        && let Some(cmd) = extract_shell_command(arguments)
    {
        return extract_shell_write_paths(&cmd);
    }
    Vec::new()
}
