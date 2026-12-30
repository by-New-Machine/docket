use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufWriter, Write};

use crate::binding::sha256_hex;
use docket_spec::{
    Actor, ContentOrigin, DataRights, EventSpan, EventType, HexDigest64, RevisionNumber,
};
use serde::Serialize;
use serde_json::Value;

use crate::exporter::Trajectory;
use crate::tar_writer::ZstdTarWriter;
use crate::training_review::CaseProvenance;
use crate::{ATIF_V2_SCHEMA_VERSION, ExportError};

const EXPORTER_NAME: &str = "docket";
const EXPORTER_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Serialize)]
struct AtifMetaEnvelope<'a> {
    #[serde(rename = "type")]
    record_type: &'static str,
    meta: AtifMetaBody<'a>,
}

#[derive(Serialize)]
struct AtifMetaBody<'a> {
    schema_version: &'static str,
    document_type: &'static str,
    extensions: DocketMetaExtensions<'a>,
}

#[derive(Serialize)]
struct DocketMetaExtensions<'a> {
    #[serde(rename = "dev.docket")]
    dev_docket: DocketMeta<'a>,
}

#[derive(Serialize)]
struct DocketMeta<'a> {
    exporter: &'a str,
    exporter_version: &'a str,
}

#[derive(Serialize)]
struct AtifTrajectoryEnvelope {
    #[serde(rename = "type")]
    record_type: &'static str,
    trajectory: AtifV2Trajectory,
}

#[derive(Serialize)]
struct AtifV2Trajectory {
    schema_version: &'static str,
    session_id: String,
    agent: AtifAgent,
    steps: Vec<AtifStep>,
    final_metrics: AtifFinalMetrics,
    extensions: DocketTrajectoryExtensions,
}

#[derive(Serialize)]
struct AtifAgent {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    model_name: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    models: Vec<String>,
}

#[derive(Serialize)]
struct AtifStep {
    step_id: u64,
    source: &'static str,
    timestamp: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reasoning_content: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    actions: Vec<AtifAction>,
    extensions: DocketStepExtensions,
}

#[derive(Serialize)]
struct AtifAction {
    action_id: String,
    #[serde(rename = "type")]
    action_type: &'static str,
    name: String,
    arguments: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    output: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    duration_ms: Option<u64>,
    extensions: DocketActionExtensions,
}

#[derive(Serialize)]
struct DocketActionExtensions {
    #[serde(rename = "dev.docket")]
    dev_docket: DocketActionMeta,
}

#[derive(Serialize)]
struct DocketActionMeta {
    seq: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    result_seq: Option<u64>,
    source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    blob_ref: Option<HexDigest64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    result_blob_ref: Option<HexDigest64>,
}

#[derive(Serialize)]
struct DocketStepExtensions {
    #[serde(rename = "dev.docket")]
    dev_docket: DocketStepMeta,
}

#[derive(Serialize)]
struct DocketStepMeta {
    seq: u64,
    span_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_span_id: Option<String>,
    source: String,
    event_type: EventType,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    blob_ref: Option<HexDigest64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    content_origin: Option<ContentOrigin>,
}

#[derive(Serialize)]
struct AtifFinalMetrics {
    total_steps: usize,
    total_events: usize,
    total_tool_calls: u64,
    duration_sec: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    total_tokens: Option<u64>,
}

#[derive(Serialize)]
struct DocketTrajectoryExtensions {
    #[serde(rename = "dev.docket")]
    dev_docket: DocketTrajectoryMeta,
}

#[derive(Serialize)]
struct DocketTrajectoryMeta {
    case_id: String,
    revision: RevisionNumber,
    data_rights: DataRights,
    #[serde(skip_serializing_if = "Option::is_none")]
    repo_id: Option<String>,
    outcome: String,
    title: String,
    goal: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    error_tags: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    verification_commands: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    canonical_models: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    estimated_cost_micros: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provenance: Option<CaseProvenance>,
}

#[derive(Serialize)]
struct TarManifest {
    schema_version: &'static str,
    exporter: &'static str,
    exporter_version: &'static str,
    exported_cases: usize,
    exported_events: usize,
    entries: Vec<TarManifestEntry>,
}

#[derive(Serialize)]
struct TarManifestEntry {
    case_id: String,
    revision: RevisionNumber,
    path: String,
    size_bytes: u64,
    sha256: String,
}

fn atif_source(actor: Actor) -> &'static str {
    match actor {
        Actor::User => "user",
        Actor::Assistant => "agent",
        Actor::Tool | Actor::System => "system",
    }
}

fn parse_arguments(raw: &str) -> Value {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Value::Object(serde_json::Map::new());
    }
    serde_json::from_str(trimmed).unwrap_or_else(|_| Value::String(raw.to_owned()))
}

fn write_meta_line(output: &mut impl Write) -> Result<(), ExportError> {
    let envelope = AtifMetaEnvelope {
        record_type: "meta",
        meta: AtifMetaBody {
            schema_version: ATIF_V2_SCHEMA_VERSION,
            document_type: "trajectories",
            extensions: DocketMetaExtensions {
                dev_docket: DocketMeta {
                    exporter: EXPORTER_NAME,
                    exporter_version: EXPORTER_VERSION,
                },
            },
        },
    };
    serde_json::to_writer(&mut *output, &envelope).map_err(std::io::Error::other)?;
    output.write_all(b"\n")?;
    Ok(())
}

fn push_event(
    event: EventSpan,
    with_provenance: bool,
    steps: &mut Vec<AtifStep>,
    pending_calls: &mut HashMap<String, Option<(usize, usize)>>,
) {
    if matches!(event.event_type, EventType::ToolResult | EventType::Error)
        && let Some(parent_id) = event.parent_span_id.as_deref()
        && let Some(&Some((step_idx, action_idx))) = pending_calls.get(parent_id)
        && let Some(step) = steps.get_mut(step_idx)
        && let Some(action) = step.actions.get_mut(action_idx)
        && action.output.is_none()
    {
        action.exit_code = event.exit_code.or(action.exit_code);
        let is_err =
            event.event_type == EventType::Error || action.exit_code.is_some_and(|code| code != 0);
        action.output = Some(event.content);
        action.status = Some(if is_err { "error" } else { "ok" });
        if action.duration_ms.is_none() {
            action.duration_ms = event.duration_ms;
        }
        action.extensions.dev_docket.result_seq = Some(event.seq.get());
        action.extensions.dev_docket.result_blob_ref = event.blob_ref;
        if let Some(origin) = step.extensions.dev_docket.content_origin.as_mut() {
            *origin = origin.combine(ContentOrigin::from_actor(event.actor));
        }
        pending_calls.insert(parent_id.to_owned(), None);
        return;
    }

    let step_idx = steps.len();
    let step_ext = DocketStepExtensions {
        dev_docket: DocketStepMeta {
            seq: event.seq.get(),
            span_id: event.span_id.clone(),
            parent_span_id: event.parent_span_id.clone(),
            source: event.source.clone(),
            event_type: event.event_type,
            exit_code: event.exit_code,
            blob_ref: event.blob_ref.clone(),
            content_origin: with_provenance.then(|| ContentOrigin::from_actor(event.actor)),
        },
    };
    if event.event_type == EventType::ToolCall {
        let action_id = event.span_id;
        let action = AtifAction {
            action_id: action_id.clone(),
            action_type: "tool",
            name: event.tool_name.unwrap_or_else(|| "unknown_tool".to_owned()),
            arguments: parse_arguments(&event.content),
            output: None,
            status: None,
            exit_code: event.exit_code,
            duration_ms: event.duration_ms,
            extensions: DocketActionExtensions {
                dev_docket: DocketActionMeta {
                    seq: event.seq.get(),
                    result_seq: None,
                    source: event.source,
                    blob_ref: event.blob_ref,
                    result_blob_ref: None,
                },
            },
        };
        steps.push(AtifStep {
            step_id: (step_idx as u64).saturating_add(1),
            source: atif_source(event.actor),
            timestamp: event.ts,
            message: None,
            reasoning_content: event.reasoning,
            actions: vec![action],
            extensions: step_ext,
        });
        if !action_id.is_empty() {
            pending_calls
                .entry(action_id)
                .and_modify(|slot| *slot = None)
                .or_insert(Some((step_idx, 0)));
        }
        return;
    }

    steps.push(AtifStep {
        step_id: (step_idx as u64).saturating_add(1),
        source: atif_source(event.actor),
        timestamp: event.ts,
        message: Some(event.content),
        reasoning_content: event.reasoning,
        actions: Vec::new(),
        extensions: step_ext,
    });
}

fn build_trajectory(
    data: &Trajectory,
    reader: impl BufRead,
) -> Result<(AtifTrajectoryEnvelope, usize), ExportError> {
    let mut steps: Vec<AtifStep> = Vec::new();
    let mut pending_calls: HashMap<String, Option<(usize, usize)>> = HashMap::new();
    let mut primary_source: Option<String> = None;
    let mut total_tool_calls = 0;

    let with_provenance = data.provenance.is_some();
    let event_count = data.events(reader, |event| {
        if primary_source.is_none() && !event.source.is_empty() {
            primary_source = Some(event.source.clone());
        }
        total_tool_calls += u64::from(event.is_tool_invocation());
        push_event(event, with_provenance, &mut steps, &mut pending_calls);
        Ok(())
    })?;

    let card = &data.card;
    let total_steps = steps.len();
    let envelope = AtifTrajectoryEnvelope {
        record_type: "trajectory",
        trajectory: AtifV2Trajectory {
            schema_version: ATIF_V2_SCHEMA_VERSION,
            session_id: card.case_id.as_str().to_owned(),
            agent: AtifAgent {
                name: primary_source.unwrap_or_else(|| EXPORTER_NAME.to_owned()),
                model_name: card.metrics.models.first().cloned(),
                models: card.metrics.models.clone(),
            },
            steps,
            final_metrics: AtifFinalMetrics {
                total_steps,
                total_events: event_count,
                total_tool_calls,
                duration_sec: card.metrics.duration_sec,
                total_tokens: card.metrics.total_tokens,
            },
            extensions: DocketTrajectoryExtensions {
                dev_docket: DocketTrajectoryMeta {
                    case_id: card.case_id.as_str().to_owned(),
                    revision: data.revision,
                    data_rights: data.rights,
                    repo_id: card.repo_id.clone(),
                    outcome: card.outcome.clone(),
                    title: card.title.clone(),
                    goal: card.goal.clone(),
                    error_tags: card.error_tags.clone(),
                    verification_commands: card.verification_commands.clone(),
                    canonical_models: card.metrics.canonical_models.clone(),
                    estimated_cost_micros: card.metrics.estimated_cost_micros,
                    provenance: data.provenance.clone(),
                },
            },
        },
    };
    Ok((envelope, event_count))
}

pub(super) struct AtifV2JsonlWriter<'a> {
    output: BufWriter<&'a mut File>,
}

impl<'a> AtifV2JsonlWriter<'a> {
    pub(super) fn new(file: &'a mut File) -> Result<Self, ExportError> {
        let mut output = BufWriter::new(file);
        write_meta_line(&mut output)?;
        Ok(Self { output })
    }

    pub(super) fn write(
        &mut self,
        data: &Trajectory,
        reader: impl BufRead,
    ) -> Result<usize, ExportError> {
        let (envelope, count) = build_trajectory(data, reader)?;
        serde_json::to_writer(&mut self.output, &envelope).map_err(std::io::Error::other)?;
        self.output.write_all(b"\n")?;
        Ok(count)
    }

    pub(super) fn finish(mut self) -> Result<(), ExportError> {
        self.output.flush()?;
        Ok(())
    }
}

pub(super) struct AtifV2TarZstWriter<'a> {
    tar: ZstdTarWriter<'a, BufWriter<&'a mut File>>,
    entries: Vec<TarManifestEntry>,
    exported_events: usize,
}

fn tar_member_path(case_id: &str) -> String {
    const EXT: &str = ".atif.jsonl";
    const MAX_NAME: usize = 100;
    if case_id.len() + EXT.len() <= MAX_NAME {
        return format!("trajectories/{case_id}{EXT}");
    }
    // Distinct `trajectories/long/` prefix prevents collisions with untruncated CaseIds;
    // CaseId is ASCII [A-Za-z0-9._-]{3,128}, so 72 + 1 + 16 + 11 == 100 bytes fits ustar name.
    let digest = sha256_hex(case_id.as_bytes());
    format!(
        "trajectories/long/{}_{}{EXT}",
        &case_id[..72],
        &digest[..16]
    )
}

impl<'a> AtifV2TarZstWriter<'a> {
    pub(super) fn new(file: &'a mut File) -> Result<Self, ExportError> {
        let tar = ZstdTarWriter::new(BufWriter::new(file))?;
        Ok(Self {
            tar,
            entries: Vec::new(),
            exported_events: 0,
        })
    }

    pub(super) fn write(
        &mut self,
        data: &Trajectory,
        reader: impl BufRead,
    ) -> Result<usize, ExportError> {
        let (envelope, count) = build_trajectory(data, reader)?;
        let mut member_bytes = Vec::new();
        write_meta_line(&mut member_bytes)?;
        serde_json::to_writer(&mut member_bytes, &envelope).map_err(std::io::Error::other)?;
        member_bytes.push(b'\n');

        let member_path = tar_member_path(data.card.case_id.as_str());
        let size_bytes = u64::try_from(member_bytes.len())
            .map_err(|_| ExportError::Io("member size overflow".into()))?;
        let sha256 = sha256_hex(&member_bytes);
        self.tar.append_bytes(&member_path, &member_bytes)?;
        self.entries.push(TarManifestEntry {
            case_id: data.card.case_id.as_str().to_owned(),
            revision: data.revision,
            path: member_path,
            size_bytes,
            sha256,
        });
        self.exported_events = self.exported_events.saturating_add(count);
        Ok(count)
    }

    pub(super) fn finish(mut self) -> Result<(), ExportError> {
        let manifest = TarManifest {
            schema_version: ATIF_V2_SCHEMA_VERSION,
            exporter: EXPORTER_NAME,
            exporter_version: EXPORTER_VERSION,
            exported_cases: self.entries.len(),
            exported_events: self.exported_events,
            entries: self.entries,
        };
        let mut manifest_bytes =
            serde_json::to_vec_pretty(&manifest).map_err(std::io::Error::other)?;
        manifest_bytes.push(b'\n');
        self.tar.append_bytes("manifest.json", &manifest_bytes)?;
        let mut buffered = self.tar.finish()?;
        buffered.flush()?;
        Ok(())
    }
}
