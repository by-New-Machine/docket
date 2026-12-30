use std::collections::HashSet;

use docket_spec::CaseCard;
use docket_vault::cas::blake3_hash_slices;
use serde::Serialize;

use crate::ExportError;

const MILLION: u32 = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ExportSplit {
    Train,
    Eval,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitConfig {
    pub split: ExportSplit,
    pub eval_ratio_ppm: u32,
    pub seed: u64,
}

impl SplitConfig {
    pub const DEFAULT_EVAL_RATIO_PPM: u32 = 100_000;
    pub const DEFAULT_SEED: u64 = 0;

    pub(super) fn validate(self) -> Result<(), ExportError> {
        if !(1..MILLION).contains(&self.eval_ratio_ppm) {
            return Err(ExportError::InvalidEvalRatio);
        }
        Ok(())
    }
}

/// Parse a strict decimal fraction into parts per million without rounding.
pub fn parse_eval_ratio(value: &str) -> Result<u32, ExportError> {
    let digits = value
        .strip_prefix("0.")
        .ok_or(ExportError::InvalidEvalRatio)?;
    if !(1..=6).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ExportError::InvalidEvalRatio);
    }
    let mut ppm = digits
        .parse::<u32>()
        .map_err(|_| ExportError::InvalidEvalRatio)?;
    if ppm == 0 {
        return Err(ExportError::InvalidEvalRatio);
    }
    for _ in digits.len()..6 {
        ppm *= 10;
    }
    Ok(ppm)
}

fn decimal_ratio(ppm: u32) -> String {
    format!("0.{ppm:06}").trim_end_matches('0').to_owned()
}

fn classify(hash: u64, ppm: u32) -> ExportSplit {
    if u128::from(hash) * u128::from(MILLION) < u128::from(ppm) * (1_u128 << 64) {
        ExportSplit::Eval
    } else {
        ExportSplit::Train
    }
}

/// Assign a verified card's repository, or its case ID when the repository is unknown.
/// The v1 domain, byte order and threshold are part of the reproducibility contract.
/// Callers must validate `eval_ratio_ppm` via [`parse_eval_ratio`] or [`SplitConfig::validate`]
/// (`1..1_000_000`).
#[must_use]
pub fn assign_split(
    seed: u64,
    repo_id: Option<&str>,
    case_id: &str,
    eval_ratio_ppm: u32,
) -> ExportSplit {
    let (domain, id) = match repo_id {
        None | Some("") => (b"case\0", case_id),
        Some(repo) => (b"repo\0", repo),
    };
    let hash = blake3_hash_slices(&[
        b"docket-split-v1\0",
        &seed.to_be_bytes(),
        domain,
        id.as_bytes(),
    ]);
    let mut prefix = [0; 8];
    prefix.copy_from_slice(&hash[..8]);
    classify(u64::from_be_bytes(prefix), eval_ratio_ppm)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SplitSummary {
    pub split: ExportSplit,
    /// Canonical decimal string, preserving the exact threshold used for assignment.
    pub eval_ratio: String,
    pub seed: u64,
    pub train_cases: usize,
    pub eval_cases: usize,
    pub train_repos: usize,
    pub eval_repos: usize,
    pub cases_without_repo: usize,
}

pub(super) struct SplitCounter {
    ppm: u32,
    seen: HashSet<String>,
    pub summary: SplitSummary,
}

impl SplitCounter {
    pub fn new(config: SplitConfig) -> Self {
        Self {
            ppm: config.eval_ratio_ppm,
            seen: HashSet::new(),
            summary: SplitSummary {
                split: config.split,
                eval_ratio: decimal_ratio(config.eval_ratio_ppm),
                seed: config.seed,
                train_cases: 0,
                eval_cases: 0,
                train_repos: 0,
                eval_repos: 0,
                cases_without_repo: 0,
            },
        }
    }

    /// Count all eligible cards, including those omitted by the split or write limit.
    pub fn includes(&mut self, card: &CaseCard) -> bool {
        let repo = card.repo_id.as_deref().filter(|id| !id.is_empty());
        let assigned = assign_split(self.summary.seed, repo, card.case_id.as_str(), self.ppm);
        let (cases, repos) = match assigned {
            ExportSplit::Train => (&mut self.summary.train_cases, &mut self.summary.train_repos),
            ExportSplit::Eval => (&mut self.summary.eval_cases, &mut self.summary.eval_repos),
        };
        *cases += 1;
        if let Some(id) = repo {
            *repos += usize::from(self.seen.insert(id.to_owned()));
        } else {
            self.summary.cases_without_repo += 1;
        }
        assigned == self.summary.split
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ExportSplit::{Eval, Train},
        assign_split, classify, decimal_ratio, parse_eval_ratio,
    };

    #[test]
    fn split_vectors_straddle_the_first_eight_blake3_bytes() {
        // Independent one-shot BLAKE3 hashes of the complete v1 inputs.
        for (seed, repo, case, ppm) in [
            (0, Some("alpha"), "ignored", 893_741), // e4cc39fb0ef3a0df
            (42, Some("beta"), "ignored", 259_083), // 425350e606d2a396
            (u64::MAX, Some("delta"), "ignored", 165_348), // 2a544a41bacdf611
            (0, None, "alpha", 514_116),            // 839d2142c676b9bb
            (42, Some(""), "alpha", 374_780),       // 5ff197d43c2ef00b
        ] {
            assert_eq!(assign_split(seed, repo, case, ppm), Train);
            assert_eq!(assign_split(seed, repo, case, ppm + 1), Eval);
        }
        assert_eq!(
            assign_split(42, None, "alpha", 374_780),
            assign_split(42, Some(""), "alpha", 374_780)
        );
        assert_eq!(
            assign_split(42, None, "alpha", 374_781),
            assign_split(42, Some(""), "alpha", 374_781)
        );
    }

    #[test]
    fn split_threshold_is_strict_to_the_last_bit() {
        for (ppm, first_train) in [
            (1, 18_446_744_073_710),
            (500_000, 1_u64 << 63),
            (999_999, 18_446_725_626_965_477_907),
        ] {
            assert_eq!(classify(first_train - 1, ppm), Eval);
            assert_eq!(classify(first_train, ppm), Train);
        }
    }

    #[test]
    fn split_is_stable_across_order_unrelated_repos_and_case_ids() {
        let partition = |repos: &[&str], case| {
            repos
                .iter()
                .map(|repo| assign_split(42, Some(repo), case, 500_000))
                .collect::<Vec<_>>()
        };
        let original = partition(&["alpha", "beta"], "first");
        assert_eq!(original, [Train, Eval]);
        let extended = partition(&["beta", "gamma", "alpha"], "another");
        assert_eq!([extended[2], extended[0]], original[..]);
    }

    #[test]
    fn split_ratio_decimal_round_trip_and_refusals() {
        for ppm in (1..1_000_000).step_by(97).chain([100_000, 999_999]) {
            assert_eq!(parse_eval_ratio(&decimal_ratio(ppm)).ok(), Some(ppm));
        }
        assert_eq!(parse_eval_ratio("0.100000").ok(), Some(100_000));
        for value in [
            "",
            "0",
            "1",
            "0.",
            ".1",
            "00.1",
            "+0.1",
            "0.+1",
            "0.1 ",
            " 0.1",
            "-0.1",
            "0.0",
            "1.5",
            "1e-1",
            "NaN",
            "inf",
            "Inf",
            "0.１２",
            "0.1234567",
        ] {
            assert!(parse_eval_ratio(value).is_err(), "{value:?}");
        }
        assert!(parse_eval_ratio(&format!("0.{}", "1".repeat(100_000))).is_err());
    }
}
