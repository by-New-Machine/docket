use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use docket_adapters::CompiledPolicyRules;
use docket_gateway::{AgentReadGateway, GatewayError, ReadCaseRequest};
use docket_improve::{
    CardProposalEngine, HoldoutConfig, ImproveError, ImproveFilter, ModelCatalog, ProposalEngine,
    ProposalGateConfig, SkillCoverageAccumulator, SkillCoverageConfig, SkillCoverageReport,
    WasteAccumulator, WasteConfig, WasteReport, authorized_cards, format_usd_micros,
    summarize_cost_efficiency, write_proposal_atomic,
};
use docket_index::{
    IndexError, ReadOnlySqliteIndex, SearchableCardRecord, SearchableCardSource, SqliteIndex,
};
use docket_spec::{ArchivePolicy, CaseCard, CaseId, DataRights, EventSpan, ReadView};
use docket_vault::{AgeSanitizedKeyRing, VaultError};

use super::{
    CliDataRights, CommandResult, failure, invalid_argument, json_output, open_sanitized_gateway,
};
use crate::backend::Backend;
use crate::paths::VaultPaths;

struct PolicyFilteredCardSource<'a> {
    inner: &'a ReadOnlySqliteIndex,
    policy: &'a ArchivePolicy,
    rules: &'a CompiledPolicyRules,
    effective_rights: Vec<DataRights>,
}

impl PolicyFilteredCardSource<'_> {
    fn allows(&self, record: &SearchableCardRecord) -> Result<bool, IndexError> {
        let card = serde_json::from_str::<CaseCard>(&record.card_json)
            .map_err(|_| IndexError::Storage("invalid indexed card JSON".into()))?;
        Ok(!self.rules.vetoes_repo_read_for_rights(
            self.policy,
            card.repo_id.as_deref(),
            &self.effective_rights,
        ))
    }
}

impl SearchableCardSource for PolicyFilteredCardSource<'_> {
    fn list_searchable_cards(
        &self,
        allowed_rights: Option<&[DataRights]>,
        repo_id: Option<&str>,
    ) -> Result<Vec<SearchableCardRecord>, IndexError> {
        let rows = self.inner.list_searchable_cards(allowed_rights, repo_id)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            if self.allows(&row)? {
                out.push(row);
            }
        }
        Ok(out)
    }

    fn get_searchable_card(
        &self,
        case_id: &CaseId,
        allowed_rights: Option<&[DataRights]>,
    ) -> Result<Option<SearchableCardRecord>, IndexError> {
        let Some(row) = self.inner.get_searchable_card(case_id, allowed_rights)? else {
            return Ok(None);
        };
        Ok(self.allows(&row)?.then_some(row))
    }
}

/// Shared analysis filters and requested operation.
#[derive(Debug, Args)]
pub struct ImproveArgs {
    /// Minimum number of cases required per failure cluster.
    #[arg(long, global = true, default_value_t = HoldoutConfig::default().min_cases_per_cluster)]
    pub min_cases: usize,
    /// Include these rights tiers, repeated or comma-separated. Client NDA is forbidden.
    #[arg(long, global = true, value_enum, value_delimiter = ',')]
    pub allow_rights: Vec<CliDataRights>,
    /// Restrict every analysis step to one repository ID.
    #[arg(long, global = true)]
    pub repo: Option<String>,
    /// Include subagent sessions in clustering and holdout evaluation.
    #[arg(long, global = true)]
    pub include_subagents: bool,
    #[command(subcommand)]
    pub command: ImproveCommand,
}

/// Analysis and proposal operations on searchable cases.
#[derive(Debug, Subcommand)]
pub enum ImproveCommand {
    /// Group searchable cases by failure tag.
    Cluster,
    /// Draft a Fix Ladder proposal for each cluster without applying changes.
    Propose {
        /// Save each proposal as a Markdown file here.
        #[arg(long)]
        output_dir: Option<PathBuf>,
        /// Emit the structured gate report (accepted proposals and skipped clusters) in JSON mode.
        #[arg(long)]
        gate_report: bool,
    },
    /// Measure failure cluster coverage on held-out cases.
    Eval {
        /// Percentage of cases to hold out (1 to 50).
        #[arg(long, default_value_t = HoldoutConfig::default().holdout_ratio_pct)]
        holdout_ratio: u8,
    },
    /// Summarize offline model cost attribution and loop-burn efficiency.
    Costs,
    /// Detect deterministic silent waste (rework loops, redundant reads, steering reworks).
    Waste {
        /// Minimum repeated identical failing tool calls to flag a rework loop.
        #[arg(long, default_value_t = WasteConfig::default().min_rework_repeats)]
        min_rework_repeats: usize,
        /// Minimum consecutive reads of the same path without an intervening write.
        #[arg(long, default_value_t = WasteConfig::default().min_redundant_reads)]
        min_redundant_reads: usize,
        /// Analyze at most this many authorized cases (ordered by case ID).
        #[arg(long)]
        limit_cases: Option<usize>,
    },
    /// Measure skill/guide usage coverage, success deltas, and waste rates.
    SkillCoverage {
        /// Restrict output to these skill names (repeatable).
        #[arg(long = "skill")]
        skills: Vec<String>,
    },
}

fn improve_error(error: ImproveError) -> (u8, String) {
    match error {
        ImproveError::InsufficientEvidence(_) | ImproveError::ClientNdaNotAllowed => {
            invalid_argument(error)
        }
        _ => failure(error),
    }
}

fn propose(
    engine: &CardProposalEngine<'_>,
    min_cases: usize,
    output_dir: Option<&Path>,
    gate_report: bool,
    as_json: bool,
) -> CommandResult {
    let clusters = engine.cluster_failures(min_cases).map_err(improve_error)?;
    let gate_config = ProposalGateConfig {
        min_cases,
        strict: true,
    };
    let report = engine
        .draft_proposals_checked(&clusters, &gate_config)
        .map_err(improve_error)?;
    if let Some(dir) = output_dir {
        for draft in &report.proposals {
            write_proposal_atomic(dir, draft).map_err(improve_error)?;
        }
    }
    if as_json {
        if gate_report {
            return json_output(&report);
        }
        return json_output(&report.proposals);
    }
    if report.proposals.is_empty() && report.skipped.is_empty() {
        return Ok("No qualifying failure clusters.".into());
    }
    let mut sections: Vec<String> = report.proposals.into_iter().map(|d| d.markdown).collect();
    if !report.skipped.is_empty() {
        let mut lines = vec!["Skipped clusters (no_change_justified):".to_owned()];
        for skipped in &report.skipped {
            lines.push(format!(
                "  {} ({} cases) [{}]: {}",
                crate::terminal_field(&skipped.error_tag),
                skipped.case_ids.len(),
                skipped.reason.as_str(),
                crate::terminal_field(&skipped.detail)
            ));
        }
        sections.push(lines.join("\n"));
    }
    Ok(sections.join("\n"))
}

fn costs(
    source: &(dyn SearchableCardSource + Sync),
    filter: &ImproveFilter,
    as_json: bool,
) -> CommandResult {
    let catalog = ModelCatalog::embedded().map_err(improve_error)?;
    let report = summarize_cost_efficiency(source, filter, &catalog).map_err(improve_error)?;
    if as_json {
        return json_output(&report);
    }
    let mut lines = vec![format!(
        "{} cases ({} priced, {} unpriced) · {} tokens · est. {} · loop burn {:.2}%",
        report.total_cases,
        report.priced_cases,
        report.unpriced_cases,
        report.total_tokens,
        format_usd_micros(report.total_estimated_cost_micros),
        f64::from(report.loop_burn_bps) / 100.0
    )];
    if let Some(per_success) = report.cost_per_success_micros {
        lines.push(format!(
            "cost per success: {}",
            format_usd_micros(per_success)
        ));
    }
    for row in &report.by_model {
        lines.push(format!(
            "  {}  {} cases ({} priced)  {} tokens  {}",
            crate::terminal_field(&row.canonical_model_id),
            row.total_cases,
            row.priced_cases,
            row.total_tokens,
            format_usd_micros(row.estimated_cost_micros)
        ));
    }
    Ok(lines.join("\n"))
}

async fn load_case_events(
    gateway: &AgentReadGateway<ReadOnlySqliteIndex, Backend, AgeSanitizedKeyRing>,
    case_id: &CaseId,
) -> CommandResult<Option<Vec<EventSpan>>> {
    let mut events = Vec::new();
    let mut offset = 0u32;
    loop {
        let resp = match gateway
            .read_case_unframed(&ReadCaseRequest {
                case_id: case_id.clone(),
                revision: None,
                view: ReadView::Events,
                offset,
                limit: 200,
                blob_ref: None,
            })
            .await
        {
            Ok(resp) => resp,
            Err(
                GatewayError::NotFound(_)
                | GatewayError::Vault(VaultError::NotFound(_))
                | GatewayError::AccessDenied(_),
            ) => return Ok(None),
            Err(err) => return Err(failure(err)),
        };
        for line in resp.content.lines().filter(|line| !line.trim().is_empty()) {
            let span: EventSpan = serde_json::from_str(line)
                .map_err(|err| failure(format!("corrupt sanitized event JSON: {err}")))?;
            if &span.case_id != case_id {
                return Err(failure("sanitized event case ID mismatch"));
            }
            events.push(span);
        }
        let Some(page) = resp.page else {
            break;
        };
        if !page.has_more || page.returned == 0 {
            break;
        }
        let returned = u32::try_from(page.returned).map_err(failure)?;
        offset = offset.saturating_add(returned);
    }
    Ok(Some(events))
}

fn format_waste_report(report: &WasteReport) -> String {
    let mut lines = vec![format!(
        "{}/{} cases analyzed ({} skipped) · {} with waste ({:.2}%) · {} wasted calls (rework_loops={}, redundant_reads={}, steering_reworks={})",
        report.analyzed_cases,
        report.total_cases,
        report.skipped_cases,
        report.cases_with_waste,
        f64::from(report.waste_rate_bps) / 100.0,
        report.total_wasted_calls,
        report.rework_loop_count,
        report.redundant_read_count,
        report.steering_rework_count,
    )];
    if !report.top_tools.is_empty() {
        lines.push("Top tools:".into());
        for tool in &report.top_tools {
            lines.push(format!(
                "  {}  {} wasted calls (rework={}, reads={}, steering={})",
                crate::terminal_field(&tool.tool_name),
                tool.wasted_calls,
                tool.rework_loops,
                tool.redundant_reads,
                tool.steering_reworks,
            ));
        }
    }
    if !report.cases.is_empty() {
        lines.push("Cases with waste:".into());
        for item in &report.cases {
            let repo = item
                .repo_id
                .as_deref()
                .map_or_else(String::new, |r| format!("  [{}]", crate::terminal_field(r)));
            lines.push(format!(
                "  {}  {} wasted calls (rework={}, reads={}, steering={}){repo}",
                item.case_id,
                item.total_wasted_calls,
                item.rework_loops,
                item.redundant_reads,
                item.steering_reworks,
            ));
        }
    }
    lines.join("\n")
}

async fn waste(
    paths: &VaultPaths,
    source: &(dyn SearchableCardSource + Sync),
    filter: &ImproveFilter,
    config: WasteConfig,
    as_json: bool,
) -> CommandResult {
    let mut cards = authorized_cards(source, filter).map_err(improve_error)?;
    if let Some(limit) = config.limit_cases {
        cards.truncate(limit);
    }
    let mut acc = WasteAccumulator::new(config).map_err(improve_error)?;
    if !cards.is_empty() {
        let gateway = open_sanitized_gateway(paths)?;
        for card in &cards {
            match load_case_events(&gateway, &card.case_id).await? {
                Some(events) => {
                    acc.observe_case(card, &events).map_err(improve_error)?;
                }
                None => acc.record_skipped(),
            }
        }
    }
    let report = acc.finish();
    if as_json {
        return json_output(&report);
    }
    Ok(format_waste_report(&report))
}

fn format_skill_coverage_report(report: &SkillCoverageReport) -> String {
    let mut lines = vec![format!(
        "{}/{} cases used a skill ({:.2}%) · {} event streams analyzed ({} skipped)",
        report.cases_with_any_skill,
        report.total_cases,
        f64::from(report.coverage_bps) / 100.0,
        report.analyzed_cases,
        report.skipped_cases,
    )];
    for row in &report.skills {
        lines.push(format!(
            "  {}  {} cases ({:.2}%)  success {:.2}% vs baseline {:.2}%  waste {} ({:.2}%)",
            crate::terminal_field(&row.skill_name),
            row.case_count,
            f64::from(row.coverage_bps) / 100.0,
            f64::from(row.success_rate_bps) / 100.0,
            f64::from(row.baseline_success_rate_bps) / 100.0,
            row.waste_case_count,
            f64::from(row.waste_rate_bps) / 100.0,
        ));
    }
    lines.join("\n")
}

async fn skill_coverage(
    paths: &VaultPaths,
    source: &(dyn SearchableCardSource + Sync),
    filter: &ImproveFilter,
    config: SkillCoverageConfig,
    as_json: bool,
) -> CommandResult {
    let cards = authorized_cards(source, filter).map_err(improve_error)?;
    let mut acc = SkillCoverageAccumulator::new(config).map_err(improve_error)?;
    if !cards.is_empty() {
        let gateway = open_sanitized_gateway(paths)?;
        for card in &cards {
            let events = load_case_events(&gateway, &card.case_id).await?;
            acc.observe_case(card, events.as_deref())
                .map_err(improve_error)?;
        }
    }
    let report = acc.finish();
    if as_json {
        return json_output(&report);
    }
    Ok(format_skill_coverage_report(&report))
}

fn validate_command_args(args: &ImproveArgs) -> CommandResult<HoldoutConfig> {
    let mut config = HoldoutConfig {
        min_cases_per_cluster: args.min_cases,
        ..HoldoutConfig::default()
    };
    match &args.command {
        ImproveCommand::Eval { holdout_ratio } => {
            config.holdout_ratio_pct = *holdout_ratio;
        }
        ImproveCommand::Waste {
            min_rework_repeats,
            min_redundant_reads,
            limit_cases,
        } => {
            WasteConfig {
                min_rework_repeats: *min_rework_repeats,
                min_redundant_reads: *min_redundant_reads,
                limit_cases: *limit_cases,
            }
            .validate()
            .map_err(invalid_argument)?;
        }
        ImproveCommand::SkillCoverage { skills } => {
            SkillCoverageConfig {
                skills: skills.clone(),
                waste: WasteConfig::default(),
            }
            .validate()
            .map_err(invalid_argument)?;
        }
        ImproveCommand::Cluster | ImproveCommand::Propose { .. } | ImproveCommand::Costs => {}
    }
    config.validate().map_err(invalid_argument)?;
    Ok(config)
}

fn cluster(engine: &CardProposalEngine<'_>, min_cases: usize, as_json: bool) -> CommandResult {
    let clusters = engine.cluster_failures(min_cases).map_err(improve_error)?;
    if as_json {
        return json_output(&clusters);
    }
    if clusters.is_empty() {
        return Ok("No qualifying failure clusters.".into());
    }
    Ok(clusters
        .iter()
        .map(|c| format!("{}  {}", c.error_tag, c.summary))
        .collect::<Vec<_>>()
        .join("\n"))
}

fn eval_holdout(
    engine: &CardProposalEngine<'_>,
    config: &HoldoutConfig,
    as_json: bool,
) -> CommandResult {
    let report = engine.evaluate_holdout(config).map_err(improve_error)?;
    if as_json {
        return json_output(&report);
    }
    Ok(format!(
        "{} training cases, {} clusters, {} holdout cases, {}/{} tagged cases covered ({:.2}%)",
        report.train_cases,
        report.train_clusters,
        report.holdout_cases,
        report.holdout_covered_cases,
        report.holdout_total_tagged_cases,
        f64::from(report.coverage_bps) / 100.0
    ))
}

pub(super) async fn run(paths: &VaultPaths, args: &ImproveArgs, as_json: bool) -> CommandResult {
    let config = validate_command_args(args)?;
    let filter = ImproveFilter {
        allowed_rights: (!args.allow_rights.is_empty())
            .then(|| args.allow_rights.iter().copied().map(Into::into).collect()),
        repo_id: args.repo.clone(),
        include_subagents: args.include_subagents,
    };
    filter.validate().map_err(invalid_argument)?;
    let validated_policy = paths.load_validated_policy().map_err(invalid_argument)?;
    let index = SqliteIndex::open_readonly(&paths.index_db).map_err(failure)?;
    let effective_rights = filter
        .allowed_rights
        .clone()
        .unwrap_or_else(|| vec![DataRights::OwnOpen, DataRights::OwnPrivate]);
    let filtered;
    let source: &(dyn SearchableCardSource + Sync) = if let Some((policy, rules)) =
        validated_policy.as_ref()
        && (!policy.repo_rules().is_empty() || policy.explicit_unmatched_data_rights().is_some())
    {
        filtered = PolicyFilteredCardSource {
            inner: &index,
            policy,
            rules,
            effective_rights,
        };
        &filtered
    } else {
        &index
    };
    match &args.command {
        ImproveCommand::Costs => costs(source, &filter, as_json),
        ImproveCommand::Waste {
            min_rework_repeats,
            min_redundant_reads,
            limit_cases,
        } => {
            waste(
                paths,
                source,
                &filter,
                WasteConfig {
                    min_rework_repeats: *min_rework_repeats,
                    min_redundant_reads: *min_redundant_reads,
                    limit_cases: *limit_cases,
                },
                as_json,
            )
            .await
        }
        ImproveCommand::SkillCoverage { skills } => {
            skill_coverage(
                paths,
                source,
                &filter,
                SkillCoverageConfig {
                    skills: skills.clone(),
                    waste: WasteConfig::default(),
                },
                as_json,
            )
            .await
        }
        ImproveCommand::Cluster => {
            let engine = CardProposalEngine::new(source).with_filter(filter);
            cluster(&engine, args.min_cases, as_json)
        }
        ImproveCommand::Propose {
            output_dir,
            gate_report,
        } => {
            let engine = CardProposalEngine::new(source).with_filter(filter);
            propose(
                &engine,
                args.min_cases,
                output_dir.as_deref(),
                *gate_report,
                as_json,
            )
        }
        ImproveCommand::Eval { .. } => {
            let engine = CardProposalEngine::new(source).with_filter(filter);
            eval_holdout(&engine, &config, as_json)
        }
    }
}
