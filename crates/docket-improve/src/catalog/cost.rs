use super::ModelCatalog;
use crate::{ImproveError, ImproveFilter};
use docket_index::SearchableCardSource;
use docket_spec::CaseCard;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    /// Uncached input only.
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardCostEstimate {
    pub canonical_models: Vec<String>,
    pub min_context_window_tokens: Option<u64>,
    pub estimated_cost_micros: Option<u64>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelCostSummary {
    pub canonical_model_id: String,
    pub total_cases: u64,
    pub priced_cases: u64,
    pub total_tokens: u64,
    pub estimated_cost_micros: u64,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CostEfficiencyReport {
    pub total_cases: u64,
    pub priced_cases: u64,
    pub unpriced_cases: u64,
    pub successful_cases: u64,
    pub failed_cases: u64,
    pub total_tokens: u64,
    pub total_estimated_cost_micros: u64,
    pub success_cost_micros: u64,
    pub failed_cost_micros: u64,
    pub loop_burn_bps: u32,
    pub cost_per_success_micros: Option<u64>,
    pub by_model: Vec<ModelCostSummary>,
}

const MILLION: u128 = 1_000_000;
fn capped(value: u128) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}
fn product(a: u64, b: u64) -> u128 {
    u128::from(a) * u128::from(b)
}

#[must_use]
pub fn format_usd_micros(micros: u64) -> String {
    let units = (u128::from(micros) + 50) / 100;
    format!("${}.{:04}", units / 10000, units % 10000)
}

struct Attribution {
    estimate: CardCostEstimate,
    rates: Vec<u64>,
}

impl ModelCatalog {
    #[must_use]
    pub fn estimate_usage_cost_micros(&self, raw_model: &str, usage: TokenUsage) -> Option<u64> {
        let model = self.normalize_model_id(raw_model);
        let p = &model.entry?.pricing;
        if model.is_free_tier {
            return Some(0);
        }
        let sum = product(usage.input_tokens, p.input_micros_per_mtok)
            .saturating_add(product(usage.output_tokens, p.output_micros_per_mtok))
            .saturating_add(product(
                usage.cache_read_tokens,
                p.cache_read_micros_per_mtok,
            ));
        Some(capped(sum.saturating_add(MILLION / 2) / MILLION))
    }

    #[must_use]
    pub fn estimate_card_cost(&self, card: &CaseCard) -> CardCostEstimate {
        self.attribute(card).estimate
    }

    fn attribute(&self, card: &CaseCard) -> Attribution {
        let metrics = &card.metrics;
        let mut models = BTreeMap::new();
        let mut context = None;
        let mut known = true;
        let ids = if metrics.models.is_empty() {
            &metrics.canonical_models
        } else {
            &metrics.models
        };
        for raw in ids {
            let model = self.normalize_model_id(raw);
            let mut rate = 0;
            if let Some(entry) = model.entry {
                context = Some(context.map_or(entry.context_window_tokens, |n: u64| {
                    n.min(entry.context_window_tokens)
                }));
                if !model.is_free_tier {
                    rate = entry.pricing.blended_micros_per_mtok;
                }
            } else {
                known = false;
            }
            if !model.canonical_id.is_empty() {
                // A free alias must not erase a paid occurrence of the same model.
                let current = models.entry(model.canonical_id).or_insert(0_u64);
                *current = (*current).max(rate);
            }
        }
        let (canonical_models, mut rates): (Vec<_>, Vec<_>) = models.into_iter().unzip();
        let estimated_cost_micros = metrics.estimated_cost_micros.or_else(|| {
            if !known || rates.is_empty() {
                return None;
            }
            let tokens = metrics.total_tokens?;
            let sum = rates.iter().copied().map(u128::from).sum::<u128>();
            let count = rates.len() as u128;
            // Divide the rate first, retaining the fractional remainder for a single rounding.
            let scaled =
                (sum / count) * u128::from(tokens) + (sum % count) * u128::from(tokens) / count;
            Some(capped(scaled.saturating_add(MILLION / 2) / MILLION))
        });
        if !known || rates.iter().all(|r| *r == 0) {
            rates.fill(1);
        }
        Attribution {
            estimate: CardCostEstimate {
                canonical_models,
                min_context_window_tokens: context,
                estimated_cost_micros,
            },
            rates,
        }
    }
}

// Carry the remainder so integer shares always add back to the card total.
fn add_models(rows: &mut BTreeMap<String, ModelCostSummary>, card: Attribution, tokens: u64) {
    let cost = card.estimate.estimated_cost_micros;
    if card.estimate.canonical_models.is_empty() {
        if tokens > 0 || cost.is_some() {
            let row = rows
                .entry("unknown".to_owned())
                .or_insert_with(|| ModelCostSummary {
                    canonical_model_id: "unknown".to_owned(),
                    ..Default::default()
                });
            row.total_cases += 1;
            row.total_tokens = row.total_tokens.saturating_add(tokens);
            if let Some(amount) = cost {
                row.priced_cases += 1;
                row.estimated_cost_micros = row.estimated_cost_micros.saturating_add(amount);
            }
        }
        return;
    }
    let weight = card.rates.iter().copied().map(u128::from).sum::<u128>();
    let count = card.rates.len() as u64;
    let mut carry = 0;
    for (i, (id, rate)) in card
        .estimate
        .canonical_models
        .into_iter()
        .zip(card.rates)
        .enumerate()
    {
        let row = rows.entry(id.clone()).or_insert_with(|| ModelCostSummary {
            canonical_model_id: id,
            ..Default::default()
        });
        row.total_cases += 1;
        let share = tokens / count + u64::from((i as u64) < tokens % count);
        row.total_tokens = row.total_tokens.saturating_add(share);
        if let Some(amount) = cost {
            row.priced_cases += 1;
            let scaled = product(amount, rate);
            carry += scaled % weight;
            row.estimated_cost_micros = row
                .estimated_cost_micros
                .saturating_add(capped(scaled / weight + carry / weight));
            carry %= weight;
        }
    }
}

pub fn summarize_cost_efficiency(
    source: &dyn SearchableCardSource,
    filter: &ImproveFilter,
    catalog: &ModelCatalog,
) -> Result<CostEfficiencyReport, ImproveError> {
    let mut report = CostEfficiencyReport::default();
    let mut rows = BTreeMap::new();
    let mut successes = 0;
    let mut total = 0_u128;
    let mut failed = 0_u128;
    filter.cards(source)?.for_each(|card| {
        let ok = card.outcome == "success";
        let tokens = card.metrics.total_tokens.unwrap_or_default();
        report.total_cases += 1;
        report.successful_cases += u64::from(ok);
        report.total_tokens = report.total_tokens.saturating_add(tokens);
        let attributed = catalog.attribute(&card);
        if let Some(cost) = attributed.estimate.estimated_cost_micros {
            report.priced_cases += 1;
            total += u128::from(cost);
            if ok {
                successes += 1;
            } else {
                failed += u128::from(cost);
            }
        }
        add_models(&mut rows, attributed, tokens);
        Ok(std::ops::ControlFlow::Continue(()))
    })?;
    report.failed_cases = report.total_cases - report.successful_cases;
    report.unpriced_cases = report.total_cases - report.priced_cases;
    report.total_estimated_cost_micros = capped(total);
    report.success_cost_micros = capped(total - failed);
    report.failed_cost_micros = capped(failed);
    report.loop_burn_bps =
        u32::try_from((failed * 10_000).checked_div(total).unwrap_or_default()).unwrap_or(10_000);
    report.cost_per_success_micros = total.checked_div(successes).map(capped);
    report.by_model = rows.into_values().collect();
    report
        .by_model
        .sort_by_key(|row| std::cmp::Reverse(row.estimated_cost_micros));
    Ok(report)
}
