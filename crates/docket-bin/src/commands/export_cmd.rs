use std::path::PathBuf;

use clap::{Args, ValueEnum};
use docket_export::{
    ExportError, ExportFilter, ExportFormat, ExportRequest, ExportSplit, SplitConfig,
    VaultTrajectoryExporter, parse_eval_ratio,
};
use docket_index::SqliteIndex;
use docket_spec::CaseId;

use super::{CliDataRights, CommandResult, failure, invalid_argument, json_output, open_primary};
use crate::paths::VaultPaths;

/// Supported dataset formats.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliExportFormat {
    Parquet,
    Atif,
    AtifV2Jsonl,
    AtifV2TarZst,
    Sft,
    Dpo,
    Rlvr,
    SweBench,
    AuditPack,
}

impl From<CliExportFormat> for ExportFormat {
    fn from(format: CliExportFormat) -> Self {
        match format {
            CliExportFormat::Parquet => Self::Parquet,
            CliExportFormat::Atif => Self::AtifJson,
            CliExportFormat::AtifV2Jsonl => Self::AtifV2Jsonl,
            CliExportFormat::AtifV2TarZst => Self::AtifV2TarZst,
            CliExportFormat::Sft => Self::SftJsonl,
            CliExportFormat::Dpo => Self::DpoJsonl,
            CliExportFormat::Rlvr => Self::RlvrJsonl,
            CliExportFormat::SweBench => Self::SweBench,
            CliExportFormat::AuditPack => Self::AuditPack,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliExportSplit {
    Train,
    Eval,
}

/// Export destination, rights and case selection.
#[derive(Debug, Args)]
pub struct ExportArgs {
    /// Choose the output format.
    #[arg(long, value_enum)]
    pub format: CliExportFormat,
    /// Write the exported dataset to this file.
    #[arg(long)]
    pub output: PathBuf,
    /// Allow rights tiers, repeated or comma-separated. Client NDA is forbidden.
    #[arg(long, value_enum, value_delimiter = ',')]
    pub allow_rights: Vec<CliDataRights>,
    /// Select a case ID. Repeat to include more cases.
    #[arg(long)]
    pub case_id: Vec<String>,
    /// Restrict export to this repository ID.
    #[arg(long)]
    pub repo: Option<String>,
    /// Restrict export to this source-reported outcome.
    #[arg(long)]
    pub outcome: Option<String>,
    /// Export at most this many eligible cases.
    #[arg(long)]
    pub limit: Option<u32>,
    /// Keep one deterministic partition, grouping cases by verified repository ID.
    #[arg(long, value_enum)]
    pub split: Option<CliExportSplit>,
    /// Evaluation fraction with 1 to 6 decimal places, excluding 0 and 1 (default 0.1).
    #[arg(long, requires = "split", value_name = "DECIMAL", value_parser = parse_eval_ratio)]
    pub eval_ratio: Option<u32>,
    /// Seed for repository assignment (default 0).
    #[arg(long, requires = "split", value_name = "U64")]
    pub split_seed: Option<u64>,
    /// Grant export only if the vault has no policy.toml.
    #[arg(long)]
    pub allow_export: bool,
    /// Private JSONL of independent verdicts for exact revisions (RLVR only).
    #[arg(long, value_name = "FILE")]
    pub assessments: Option<PathBuf>,
    /// Attach content provenance and training-eligibility metadata to supported exports.
    #[arg(long)]
    pub with_provenance: bool,
    /// Private JSONL of training-rights approvals for exact revisions (implies --with-provenance).
    #[arg(long, value_name = "FILE")]
    pub training_reviews: Option<PathBuf>,
}

fn export_error(error: ExportError) -> (u8, String) {
    match error {
        ExportError::RightsViolation
        | ExportError::EmptyRightsFilter
        | ExportError::InvalidEvalRatio
        | ExportError::UnsupportedProvenanceFormat(_)
        | ExportError::InvalidAssessments(_)
        | ExportError::InvalidTrainingReviews(_) => invalid_argument(error),
        ExportError::UnverifiedRevision(id) => failure(format!(
            "case {id} has no verified revision. Run docket upload-and-verify {id} first."
        )),
        ExportError::CaseNotFound(id) => failure(format!("case not found: {id}")),
        _ => failure(error),
    }
}

fn split_config(
    split: Option<CliExportSplit>,
    eval_ratio: Option<u32>,
    split_seed: Option<u64>,
) -> Option<SplitConfig> {
    split.map(|split| SplitConfig {
        split: match split {
            CliExportSplit::Train => ExportSplit::Train,
            CliExportSplit::Eval => ExportSplit::Eval,
        },
        eval_ratio_ppm: eval_ratio.unwrap_or(SplitConfig::DEFAULT_EVAL_RATIO_PPM),
        seed: split_seed.unwrap_or(SplitConfig::DEFAULT_SEED),
    })
}

pub(super) async fn run(paths: &VaultPaths, args: ExportArgs, as_json: bool) -> CommandResult {
    let request = ExportRequest {
        format: args.format.into(),
        output_path: args.output,
        allowed_rights: args.allow_rights.into_iter().map(Into::into).collect(),
        with_provenance: args.with_provenance || args.training_reviews.is_some(),
    };
    request.validate().map_err(export_error)?;
    let rlvr = matches!(request.format, ExportFormat::RlvrJsonl);
    let audit_pack = matches!(request.format, ExportFormat::AuditPack);
    if !rlvr && args.assessments.is_some() {
        return Err(invalid_argument("--assessments requires --format rlvr"));
    }
    let validated_policy = paths.load_validated_policy().map_err(invalid_argument)?;
    let policy_allow_export = validated_policy
        .as_ref()
        .map_or(args.allow_export, |(policy, _)| policy.allow_export());
    if !policy_allow_export {
        return Err(export_error(ExportError::RightsViolation));
    }
    let filter = ExportFilter {
        case_ids: args
            .case_id
            .into_iter()
            .map(CaseId::parse)
            .collect::<Result<_, _>>()
            .map_err(invalid_argument)?,
        repo_id: args.repo,
        outcome: args.outcome,
        limit: args.limit,
        policy_allow_export,
    };
    let index = SqliteIndex::open_readonly(&paths.index_db).map_err(failure)?;
    let (vault, keys) = open_primary(paths)?;
    let mut exporter = VaultTrajectoryExporter::new(index, vault, keys).with_filter(filter);
    if let Some(config) = split_config(args.split, args.eval_ratio, args.split_seed) {
        exporter = exporter.with_split(config);
    }
    let assessment_source = if rlvr {
        let (records, source) = super::evidence_cmd::assessments(args.assessments)?;
        exporter = exporter.with_assessments(records);
        source
    } else {
        super::evidence_cmd::PrivateJsonlSource::none("assessments")
    };
    let has_training_reviews = args.training_reviews.is_some();
    let training_source = if has_training_reviews {
        let (reviews, source) = super::evidence_cmd::training_reviews(args.training_reviews)?;
        if let Some(reviews) = reviews {
            exporter = exporter.with_training_reviews(reviews);
        }
        source
    } else {
        super::evidence_cmd::PrivateJsonlSource::none("training reviews")
    };
    if rlvr || audit_pack || has_training_reviews {
        let paths = paths.clone();
        let original = validated_policy.as_ref().map(|(policy, _)| policy.clone());
        exporter = exporter.with_publication_guard(move || {
            assessment_source.unchanged()
                && training_source.unchanged()
                && paths.load_policy().is_ok_and(|current| current == original)
        });
    }
    if let Some((policy, rules)) = validated_policy
        && (!policy.repo_rules().is_empty() || policy.explicit_unmatched_data_rights().is_some())
    {
        let allowed_rights = request.allowed_rights.clone();
        exporter = exporter.with_repo_export_veto(move |repo_id| {
            rules.vetoes_repo_export_for_rights(&policy, repo_id, &allowed_rights)
        });
    }
    let report = exporter
        .export_report(&request)
        .await
        .map_err(export_error)?;
    if as_json {
        return json_output(&report);
    }
    let unassessed = report
        .skipped_unassessed
        .map_or_else(String::new, |n| format!(", {n} unassessed"));
    let unapproved = report
        .skipped_unapproved
        .map_or_else(String::new, |n| format!(", {n} unapproved"));
    Ok(format!(
        "Exported {} cases ({} events, {} skipped{unassessed}{unapproved}) to {}",
        report.exported_cases,
        report.exported_events,
        report.skipped_cases,
        report.output_path.display()
    ))
}
