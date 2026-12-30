use std::fs::File;
use std::io::{BufRead, BufWriter, Write};

use docket_spec::{Actor, CaseId, DataRights, EventType, HexDigest64, RevisionNumber};
use serde::Serialize;

use crate::ExportError;
use crate::exporter::Trajectory;
use crate::training_review::CaseProvenance;

/// Version tag emitted in every `audit-pack` JSONL record.
pub const AUDIT_PACK_VERSION: &str = "docket-audit-pack-v1";
/// Maximum number of sanitized tool/error trace entries retained per case.
pub const AUDIT_PACK_MAX_TRACE_ENTRIES: usize = 200;
/// Maximum number of Unicode scalar values retained in each trace step preview.
pub const AUDIT_PACK_MAX_PREVIEW_CHARS: usize = 240;

#[derive(Serialize)]
struct AuditPackRecord {
    audit_pack_version: &'static str,
    case_id: CaseId,
    revision: RevisionNumber,
    manifest_sha256: HexDigest64,
    source: String,
    repo_id: Option<String>,
    outcome: String,
    data_rights: DataRights,
    title: String,
    goal: String,
    error_tags: Vec<String>,
    what_worked: Vec<String>,
    dead_ends: Vec<String>,
    verification_commands: Vec<String>,
    metrics: AuditPackMetrics,
    tool_trace: Vec<AuditPackTraceStep>,
    tool_trace_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    provenance: Option<CaseProvenance>,
}

#[derive(Serialize)]
struct AuditPackMetrics {
    event_count: usize,
    turn_count: usize,
    user_turns: usize,
    assistant_turns: usize,
    tool_calls: u64,
    error_events: usize,
    duration_sec: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    models: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    total_tokens: Option<u64>,
}

#[derive(Serialize)]
struct AuditPackTraceStep {
    seq: u64,
    actor: Actor,
    event_type: EventType,
    tool_name: Option<String>,
    exit_code: Option<i32>,
    preview: String,
}

fn truncate_preview(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut chars = text.char_indices();
    if chars.nth(max_chars).is_none() {
        return text.to_owned();
    }
    let keep = max_chars.saturating_sub(3);
    if keep == 0 {
        return ".".repeat(max_chars);
    }
    match text.char_indices().nth(keep) {
        Some((byte_idx, _)) => format!("{}...", &text[..byte_idx]),
        None => text.to_owned(),
    }
}

pub(super) struct AuditPackWriter<'a> {
    output: BufWriter<&'a mut File>,
}

impl<'a> AuditPackWriter<'a> {
    pub(super) fn new(file: &'a mut File) -> Self {
        Self {
            output: BufWriter::new(file),
        }
    }

    pub(super) fn write(
        &mut self,
        data: &Trajectory,
        reader: impl BufRead,
    ) -> Result<usize, ExportError> {
        let mut first_event_source: Option<String> = None;
        let mut user_turns = 0usize;
        let mut assistant_turns = 0usize;
        let mut tool_calls = 0u64;
        let mut error_events = 0usize;
        let mut tool_trace = Vec::new();
        let mut tool_trace_truncated = false;

        let event_count = data.events(reader, |event| {
            if first_event_source.is_none() && !event.source.is_empty() {
                first_event_source = Some(event.source.clone());
            }
            if event.event_type == EventType::Message {
                match event.actor {
                    Actor::User => user_turns += 1,
                    Actor::Assistant => assistant_turns += 1,
                    Actor::Tool | Actor::System => {}
                }
            }
            tool_calls += u64::from(event.is_tool_invocation());
            let is_error = event.event_type == EventType::Error
                || event.exit_code.is_some_and(|code| code != 0);
            if is_error {
                error_events += 1;
            }
            let include_in_trace = matches!(
                event.event_type,
                EventType::ToolCall | EventType::ToolResult | EventType::Error
            ) || is_error;
            if include_in_trace {
                if tool_trace.len() < AUDIT_PACK_MAX_TRACE_ENTRIES {
                    tool_trace.push(AuditPackTraceStep {
                        seq: event.seq.get(),
                        actor: event.actor,
                        event_type: event.event_type,
                        tool_name: event.tool_name,
                        exit_code: event.exit_code,
                        preview: truncate_preview(&event.content, AUDIT_PACK_MAX_PREVIEW_CHARS),
                    });
                } else {
                    tool_trace_truncated = true;
                }
            }
            Ok(())
        })?;

        let card = &data.card;
        let source = data
            .source
            .clone()
            .or(first_event_source)
            .unwrap_or_else(|| "unknown".to_owned());
        let record = AuditPackRecord {
            audit_pack_version: AUDIT_PACK_VERSION,
            case_id: card.case_id.clone(),
            revision: data.revision,
            manifest_sha256: data.manifest_sha256.clone(),
            source,
            repo_id: card.repo_id.clone(),
            outcome: card.outcome.clone(),
            data_rights: data.rights,
            title: card.title.clone(),
            goal: card.goal.clone(),
            error_tags: card.error_tags.clone(),
            what_worked: card.what_worked.clone(),
            dead_ends: card.dead_ends.clone(),
            verification_commands: card.verification_commands.clone(),
            metrics: AuditPackMetrics {
                event_count,
                turn_count: user_turns.saturating_add(assistant_turns),
                user_turns,
                assistant_turns,
                tool_calls,
                error_events,
                duration_sec: card.metrics.duration_sec,
                models: card.metrics.models.clone(),
                total_tokens: card.metrics.total_tokens,
            },
            tool_trace,
            tool_trace_truncated,
            provenance: data.provenance.clone(),
        };
        serde_json::to_writer(&mut self.output, &record).map_err(std::io::Error::other)?;
        self.output.write_all(b"\n")?;
        Ok(event_count)
    }

    pub(super) fn finish(mut self) -> Result<(), ExportError> {
        self.output.flush()?;
        Ok(())
    }
}
