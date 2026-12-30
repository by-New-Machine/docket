//! Observations of checks in sanitized spans. No command execution or assessment input.
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::num::NonZeroU64;

use serde::Deserialize;
use tv_spec::{
    Actor, CaseEvidence, CheckAttempt, CheckBasis, CheckResult, CheckSummary, EventSpan, EventType,
    OutcomeOrigin, RECENT_CHECK_LIMIT,
};

use crate::{BLOB_THRESHOLD_BYTES, hash::parse_iso_epoch_ms};

const MAX_COMMAND_INPUT_BYTES: usize = BLOB_THRESHOLD_BYTES;

#[derive(Deserialize)]
struct CommandInput {
    #[serde(alias = "cmd", alias = "command_line", alias = "CommandLine")]
    command: Option<String>,
    #[serde(alias = "arguments", alias = "params")]
    input: Option<Box<Self>>,
    // Flatten forces object syntax even in nested inputs. Positional arrays are ambiguous.
    #[serde(flatten)]
    _other: serde::de::IgnoredAny,
}

impl CommandInput {
    fn single(self) -> Option<String> {
        match (self.command, self.input) {
            (Some(command), None) => Some(command),
            (None, Some(nested)) => nested.single(),
            _ => None,
        }
    }
}

fn shell_command(input: &str) -> Option<String> {
    if input.len() > MAX_COMMAND_INPUT_BYTES {
        return None;
    }
    let input = input.trim();
    if input.starts_with('{') {
        return serde_json::from_str::<CommandInput>(input).ok()?.single();
    }
    Some(input.to_owned())
}

fn t3_command(content: &str) -> Option<String> {
    let input = content.strip_prefix("$ ")?;
    let end = input
        .bytes()
        .take(MAX_COMMAND_INPUT_BYTES + 1)
        .position(|byte| byte == b'\n')
        .unwrap_or(input.len());
    (end <= MAX_COMMAND_INPUT_BYTES).then(|| input[..end].to_owned())
}

// Intentionally narrower than the display-only command list in the distiller.
// A compound shell status cannot establish the result of an individual check.
fn is_test(command: &str) -> Option<bool> {
    if command.is_empty()
        || !command
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b" \t_/=-.:,+@".contains(&c))
    {
        return None;
    }
    let words: Vec<_> = command.split_ascii_whitespace().collect();
    if words.iter().any(|arg| {
        matches!(
            arg.split_once('=').map_or(*arg, |(flag, _)| flag),
            "--help"
                | "-h"
                | "--version"
                | "-V"
                | "--no-run"
                | "--dry-run"
                | "--list"
                | "--collect-only"
                | "--co"
                | "--listTests"
                | "--list-tests"
                | "--showConfig"
                | "--if-present"
                | "--passWithNoTests"
        )
    }) {
        return None;
    }
    match words.as_slice() {
        ["go", "test", args @ ..]
            if args.iter().any(|a| {
                matches!(*a, "-c" | "-n" | "-list" | "-test.list" | "-help")
                    || a.starts_with("-list=")
                    || a.starts_with("-test.list=")
            }) =>
        {
            None
        }
        ["make", _, args @ ..]
            if args
                .iter()
                .any(|a| matches!(*a, "-n" | "-q" | "--just-print" | "--question" | "--recon")) =>
        {
            None
        }
        ["cargo", "nextest", "run", ..]
        | [
            "cargo" | "go" | "swift" | "deno" | "dotnet" | "make" | "just" | "npm" | "pnpm"
            | "yarn" | "bun",
            "test",
            ..,
        ]
        | ["pytest" | "jest" | "vitest" | "rspec", ..]
        | ["python" | "python3", "-m", "pytest", ..]
        | ["uv", "run", "pytest", ..]
        | ["npx" | "bunx", "vitest" | "jest", ..]
        | ["npm" | "pnpm" | "yarn" | "bun", "run", "test", ..] => Some(true),
        ["cargo", "check" | "clippy" | "build" | "kani", ..]
        | ["cargo", "fmt", "--check", ..]
        | ["cargo", "deny", "check", ..]
        | ["go", "vet" | "build", ..]
        | ["make" | "just" | "deno", "check" | "lint", ..]
        | ["ruff" | "biome", "check", ..]
        | ["golangci-lint", "run", ..]
        | ["mypy" | "flake8" | "shellcheck" | "eslint" | "tsc", ..]
        | [
            "npm" | "pnpm" | "yarn" | "bun",
            "check" | "lint" | "typecheck" | "build",
            ..,
        ]
        | [
            "npm" | "pnpm" | "yarn" | "bun",
            "run",
            "check" | "lint" | "typecheck" | "build",
            ..,
        ] => Some(false),
        _ => None,
    }
}

#[derive(Hash, PartialEq, Eq, Clone)]
struct Span {
    session: usize,
    source: String,
    id: String,
}

struct Reply {
    span: Span,
    seq: NonZeroU64,
    tool: Option<String>,
    basis: CheckBasis,
    result: CheckResult,
}

impl Reply {
    fn new(span: Span, event: &EventSpan, basis: CheckBasis) -> Self {
        let basis = if event.exit_code.is_some() {
            basis
        } else {
            CheckBasis::Unknown
        };
        let result = match (basis, event.actor, event.event_type, event.exit_code) {
            (
                CheckBasis::ExitCode | CheckBasis::PluginExitCode,
                Actor::Tool,
                EventType::ToolResult,
                Some(0),
            ) => CheckResult::Passed,
            (
                CheckBasis::ExitCode | CheckBasis::PluginExitCode,
                Actor::Tool,
                EventType::ToolResult | EventType::Error,
                Some(c),
            ) if c != 0 => CheckResult::Failed,
            _ => CheckResult::Unknown,
        };
        Self {
            span,
            seq: event.seq,
            tool: event.tool_name.clone(),
            basis,
            result,
        }
    }
}

struct Call {
    span: Span,
    seq: NonZeroU64,
    tool: String,
    command: String,
    test: bool,
    inline: Option<InlineCheck>,
}

struct InlineCheck {
    times_ms: Option<(i64, i64)>,
    reply: Option<Reply>,
}

impl InlineCheck {
    fn new(span: Span, event: &EventSpan, basis: CheckBasis) -> Self {
        // T3 may put a fallback timestamp in ts. A duration is available only
        // when both the actual start and completion times were supplied.
        let times_ms = parse_iso_epoch_ms(&event.ts)
            .zip(event.duration_ms.and_then(|ms| i64::try_from(ms).ok()))
            .and_then(|(start, duration)| start.checked_add(duration).map(|end| (start, end)));
        let reply = (event.exit_code.is_some() || basis == CheckBasis::ToolStatus)
            .then(|| Reply::new(span, event, basis));
        Self { times_ms, reply }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Position {
    Seq(NonZeroU64),
    TimeMs(i64),
}

impl Call {
    fn start(&self) -> Option<Position> {
        match &self.inline {
            Some(inline) => inline.times_ms.map(|(start, _)| Position::TimeMs(start)),
            None => Some(Position::Seq(self.seq)),
        }
    }

    fn completion(&self, reply: &Reply) -> Option<Position> {
        match &self.inline {
            Some(inline) => inline.times_ms.map(|(_, end)| Position::TimeMs(end)),
            None => Some(Position::Seq(reply.seq)),
        }
    }
}

/// Ephemeral correlation state for one revision. Only the bounded summary is archived.
#[derive(Default)]
pub struct CheckObserver {
    seen: HashSet<Span>,
    ambiguous: HashSet<Span>,
    calls: Vec<Call>,
    replies: HashMap<Span, Option<Reply>>,
}

impl fmt::Debug for CheckObserver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CheckObserver")
            .field("attempts", &self.calls.len())
            .finish_non_exhaustive()
    }
}

impl CheckObserver {
    /// Legacy native adapters could synthesize a status or parse it from output.
    /// Their events lack the information to distinguish an actual process exit.
    pub fn observe_legacy(&mut self, event: &EventSpan) {
        let basis = match event.source.as_str() {
            "codex" | "claude" | "opencode" | "gemini" | "gemini-cli" | "gemini_cli" | "zed"
            | "t3" => CheckBasis::Unknown,
            _ => CheckBasis::PluginExitCode,
        };
        self.observe(event, 0, basis);
    }

    pub(crate) fn observe(&mut self, event: &EventSpan, session: usize, basis: CheckBasis) {
        if !matches!(
            event.event_type,
            EventType::ToolCall | EventType::ToolResult | EventType::Error
        ) {
            return;
        }
        let span = Span {
            session,
            source: event.source.clone(),
            id: event.span_id.clone(),
        };
        if !self.seen.insert(span.clone()) || basis == CheckBasis::Ambiguous {
            self.ambiguous.insert(span.clone());
        }
        let tool = event.tool_name.as_deref().unwrap_or_default();
        let (command, inline) = if event.event_type == EventType::ToolCall {
            if event.actor != Actor::Assistant
                || event.blob_ref.is_some()
                || !matches!(
                    tool.to_ascii_lowercase().as_str(),
                    "shell"
                        | "bash"
                        | "terminal"
                        | "exec_command"
                        | "run_shell_command"
                        | "run_command"
                        | "shell_command"
                )
            {
                return;
            }
            (shell_command(&event.content), None)
        } else if event.source == "t3"
            && tool == "command_execution"
            && event.actor == Actor::Tool
            && matches!(
                basis,
                CheckBasis::ExitCode | CheckBasis::ToolStatus | CheckBasis::Ambiguous
            )
            && event.blob_ref.is_none()
        {
            (
                t3_command(&event.content),
                Some(InlineCheck::new(span.clone(), event, basis)),
            )
        } else {
            if let Some(parent) = &event.parent_span_id {
                let key = Span {
                    session,
                    source: event.source.clone(),
                    id: parent.clone(),
                };
                self.replies
                    .entry(key)
                    .and_modify(|slot| *slot = None)
                    .or_insert_with(|| {
                        (event.actor == Actor::Tool
                            && (event.exit_code.is_some() || basis == CheckBasis::ToolStatus))
                            .then(|| Reply::new(span, event, basis))
                    });
            }
            return;
        };
        if let Some(command) = command
            && let Some(test) = is_test(command.trim())
        {
            self.calls.push(Call {
                span,
                seq: event.seq,
                tool: tool.to_owned(),
                command: command.trim().to_owned(),
                test,
                inline,
            });
        }
    }

    fn reply<'a>(&'a self, call: &'a Call) -> Option<&'a Reply> {
        if let Some(inline) = &call.inline {
            return inline.reply.as_ref();
        }
        let reply = self.replies.get(&call.span)?.as_ref()?;
        if reply.seq <= call.seq
            || reply.span.id.trim().is_empty()
            || self.ambiguous.contains(&reply.span)
            || reply.tool.as_ref().is_some_and(|tool| tool != &call.tool)
        {
            return None;
        }
        Some(reply)
    }

    #[must_use]
    pub fn finish(self, outcome_origin: OutcomeOrigin) -> CaseEvidence {
        let mut checks = CheckSummary::default();
        let mut last = HashMap::<_, (CheckAttempt, Option<Position>)>::new();
        let mut has_test = false;
        let mut unresolved_overlap = false;
        let start = self.calls.len().saturating_sub(RECENT_CHECK_LIMIT);
        for (index, call) in self.calls.iter().enumerate() {
            // Both the result and the link to an earlier attempt need a unique call.
            let unique = !call.span.id.trim().is_empty() && !self.ambiguous.contains(&call.span);
            let reply = if unique { self.reply(call) } else { None };
            let mut completion = reply.and_then(|reply| call.completion(reply));
            let key = (
                call.span.session,
                &call.span.source,
                &call.tool,
                &call.command,
            );
            let result = reply.map_or(CheckResult::Unknown, |r| r.result);
            let mut attempt = CheckAttempt {
                call_seq: call.seq,
                result_seq: reply.map(|r| r.seq),
                basis: reply.map_or(CheckBasis::Unknown, |r| r.basis),
                result,
                retry_of: None,
            };
            if let Some((prior, latest_completion)) = last.get(&key) {
                if unique
                    && latest_completion
                        .zip(call.start())
                        .is_some_and(|(end, start)| end < start)
                {
                    attempt.retry_of = Some(prior.call_seq);
                    checks.retries += 1;
                    if prior.result == CheckResult::Failed && result == CheckResult::Passed {
                        checks.recoveries += 1;
                    }
                } else {
                    unresolved_overlap = true;
                }
                // Every earlier attempt must be accounted for. A pending
                // attempt or a longer overlapping run can outlast the last call.
                completion = latest_completion
                    .zip(completion)
                    .map(|(prior, current)| prior.max(current));
            }
            checks.attempts += 1;
            match result {
                CheckResult::Passed => checks.passed += 1,
                CheckResult::Failed => checks.failed += 1,
                CheckResult::Unknown => checks.unknown += 1,
            }
            has_test |= call.test;
            checks.last_result = Some(result);
            if index >= start {
                checks.recent.push(attempt.clone());
            }
            last.insert(key, (attempt, completion));
        }
        checks.tests_passed = has_test
            && !unresolved_overlap
            && last
                .values()
                .all(|(attempt, _)| attempt.result == CheckResult::Passed);
        CaseEvidence {
            outcome_origin,
            checks,
        }
    }
}
