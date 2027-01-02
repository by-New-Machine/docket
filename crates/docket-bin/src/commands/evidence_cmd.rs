mod source;
mod store;
mod validate;

pub(crate) use validate::checked_recent_links;

use std::fs;
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use docket_export::{
    Acceptance, Assessment, AssessmentSet, ExportError, TrainingReviewSet, Verification,
};
use docket_index::EvidenceRevision;
use docket_spec::{CaseId, OutcomeOrigin, RevisionNumber};
use serde::Serialize;
use serde_json::json;

use self::source::Source;
use self::store::{Dataset, Record, Store};
use super::{CommandResult, failure, invalid_argument, json_output};
use crate::paths::{VaultPaths, open_regular_file};

#[derive(Debug, Args)]
pub struct EvidenceArgs {
    #[command(subcommand)]
    pub command: EvidenceCommand,
}

#[derive(Debug, Subcommand)]
pub enum EvidenceCommand {
    /// Rebuild a separate encrypted file from readable verified revisions (dry run by default).
    Migrate {
        /// Publish the verified result locally. Leaves the index and archive unchanged.
        #[arg(long)]
        apply: bool,
    },
    /// Inspect a readable verified revision and its assessment key.
    Show {
        /// Case identifier.
        case_id: String,
        /// Defaults to the latest verified revision.
        #[arg(long, value_name = "N")]
        revision: Option<u32>,
        /// Read explicit independent and human decisions from this private JSONL.
        #[arg(long, value_name = "FILE")]
        assessments: Option<PathBuf>,
    },
    /// Count currently readable records in the last local migration.
    Summary {
        /// Read explicit independent and human decisions from this private JSONL.
        #[arg(long, value_name = "FILE")]
        assessments: Option<PathBuf>,
    },
}

pub(super) struct PrivateJsonlSource {
    label: &'static str,
    file: Option<(PathBuf, blake3::Hash)>,
}

struct HashingReader<R> {
    inner: R,
    hasher: blake3::Hasher,
}

impl<R> HashingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: blake3::Hasher::new(),
        }
    }

    fn finalize(self) -> blake3::Hash {
        self.hasher.finalize()
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }
}

fn open_private_jsonl(path: &Path, label: &'static str) -> CommandResult<fs::File> {
    open_regular_file(path, label, true)
        .map_err(invalid_argument)?
        .ok_or_else(|| invalid_argument(format!("{label} file is missing")))
}

fn hash_private_jsonl(path: &Path, label: &'static str) -> CommandResult<blake3::Hash> {
    let mut file = open_private_jsonl(path, label)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => return Ok(hasher.finalize()),
            Ok(n) => {
                hasher.update(&buf[..n]);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(failure(format!("read {label} failed: {err}"))),
        }
    }
}

impl PrivateJsonlSource {
    pub fn none(label: &'static str) -> Self {
        Self { label, file: None }
    }

    fn load<T>(
        path: Option<PathBuf>,
        label: &'static str,
        parse: impl FnOnce(&mut BufReader<HashingReader<fs::File>>) -> Result<T, ExportError>,
    ) -> CommandResult<(Option<T>, Self)> {
        let Some(path) = path else {
            return Ok((None, Self::none(label)));
        };
        let file = open_private_jsonl(&path, label)?;
        let mut reader = BufReader::new(HashingReader::new(file));
        let records = parse(&mut reader).map_err(invalid_argument)?;
        let hash = reader.into_inner().finalize();
        Ok((
            Some(records),
            Self {
                label,
                file: Some((path, hash)),
            },
        ))
    }

    pub fn unchanged(&self) -> bool {
        self.file.as_ref().is_none_or(|(path, hash)| {
            hash_private_jsonl(path, self.label).is_ok_and(|current| current == *hash)
        })
    }

    fn recheck(&self) -> CommandResult<()> {
        if self.unchanged() {
            Ok(())
        } else {
            let name = self.label.strip_suffix('s').unwrap_or(self.label);
            Err(failure(format!("{name} file changed, retry")))
        }
    }
}

pub(super) fn assessments(
    path: Option<PathBuf>,
) -> CommandResult<(AssessmentSet, PrivateJsonlSource)> {
    let (records, source) =
        PrivateJsonlSource::load(path, "assessments", |r| AssessmentSet::parse_reader(r))?;
    Ok((records.unwrap_or_default(), source))
}

pub(super) fn training_reviews(
    path: Option<PathBuf>,
) -> CommandResult<(Option<TrainingReviewSet>, PrivateJsonlSource)> {
    PrivateJsonlSource::load(path, "training reviews", |r| {
        TrainingReviewSet::parse_reader(r)
    })
}

fn decision(set: &AssessmentSet, row: &EvidenceRevision) -> Assessment {
    set.get(&row.case_id, row.revision, &row.manifest_sha256)
        .cloned()
        .unwrap_or_else(|| Assessment {
            case_id: row.case_id.clone(),
            revision: row.revision,
            manifest_sha256: row.manifest_sha256.clone(),
            verification: Verification::Unknown,
            acceptance: Acceptance::Unknown,
            human_corrections: None,
        })
}

#[derive(Default, Serialize)]
struct Totals {
    total: usize,
    eligible: usize,
    skipped: usize,
    legacy: usize,
    attempts: u64,
    passed: u64,
    failed: u64,
    unknown: u64,
    retries: u64,
    recoveries: u64,
}

impl Totals {
    fn new(total: usize) -> Self {
        Self {
            total,
            skipped: total,
            ..Self::default()
        }
    }

    fn include(&mut self, record: &Record) {
        self.eligible += 1;
        self.skipped -= 1;
        self.legacy += usize::from(record.evidence.outcome_origin == OutcomeOrigin::Unknown);
        let c = &record.evidence.checks;
        self.attempts += c.attempts;
        self.passed += c.passed;
        self.failed += c.failed;
        self.unknown += c.unknown;
        self.retries += c.retries;
        self.recoveries += c.recoveries;
    }
}

#[derive(Serialize)]
struct Migration {
    #[serde(flatten)]
    totals: Totals,
    applied: bool,
    would_change: bool,
    changed: bool,
}

async fn migrate(
    paths: &VaultPaths,
    source: &Source<'_>,
    store: &Store,
    apply: bool,
    as_json: bool,
) -> CommandResult {
    let mut records = Vec::new();
    let mut totals = Totals::new(source.total);
    for row in &source.rows {
        if let Some(card) = source.card(row).await? {
            let record = source.derive(row, card).await?;
            totals.include(&record);
            records.push(record);
        }
    }
    let data = Dataset::new(records);
    let sealed = data.seal(&source.keys)?;
    let would_change = store.current.as_ref() != Some(&data);
    let changed = apply && would_change;
    if changed {
        store.publish(paths, &sealed, || source.recheck())?;
    } else {
        source.recheck()?;
    }
    if as_json {
        return json_output(&Migration {
            totals,
            applied: apply,
            would_change,
            changed,
        });
    }
    let action = match (apply, changed) {
        (false, _) => "Dry run, no files written",
        (true, true) => "Published evidence-v1.age",
        (true, false) => "Evidence already up to date",
    };
    Ok(format!(
        "{action}. {} eligible revisions of {}, {} skipped. {} checks, {} unknown results.",
        totals.eligible, totals.total, totals.skipped, totals.attempts, totals.unknown
    ))
}

async fn show(
    source: &Source<'_>,
    store: &Store,
    id: &str,
    number: Option<u32>,
    path: Option<PathBuf>,
    as_json: bool,
) -> CommandResult {
    let case = CaseId::parse(id).map_err(|_| invalid_argument("invalid case identifier"))?;
    let revision = number
        .map(RevisionNumber::new)
        .transpose()
        .map_err(invalid_argument)?;
    let unavailable = || failure("no readable verified revision");
    let row = source
        .rows
        .iter()
        .rev()
        .find(|row| row.case_id == case && revision.is_none_or(|n| n == row.revision))
        .ok_or_else(unavailable)?;
    let card = source.card(row).await?.ok_or_else(unavailable)?;
    let (set, assertions) = assessments(path)?;
    let assessment = decision(&set, row);
    let observation = if let Some(saved) = store.current.as_ref().and_then(|d| d.get(row)) {
        saved.evidence.clone()
    } else {
        source.derive(row, card).await?.evidence
    };
    source.recheck()?;
    assertions.recheck()?;
    if as_json {
        return json_output(&json!({"evidence":observation,"assessment":assessment}));
    }
    let checks = observation.checks;
    Ok(format!(
        "{} revision {} ({})\nChecks: {} passed, {} failed, {} unknown. {} retries, {} recoveries.\nIndependent verification: {:?}. Human acceptance: {:?}.",
        row.case_id,
        row.revision,
        row.manifest_sha256,
        checks.passed,
        checks.failed,
        checks.unknown,
        checks.retries,
        checks.recoveries,
        assessment.verification,
        assessment.acceptance
    ))
}

#[derive(Default, Serialize)]
struct Decisions {
    verified_passed: usize,
    verified_failed: usize,
    unassessed: usize,
    accepted: usize,
    rejected: usize,
    acceptance_unknown: usize,
}

#[derive(Serialize)]
struct Summary {
    #[serde(flatten)]
    totals: Totals,
    #[serde(flatten)]
    decisions: Decisions,
}

async fn summary(
    source: &Source<'_>,
    store: &Store,
    path: Option<PathBuf>,
    as_json: bool,
) -> CommandResult {
    let data = store
        .current
        .as_ref()
        .ok_or_else(|| failure("no local evidence, run docket evidence migrate --apply first"))?;
    let (set, assertions) = assessments(path)?;
    let mut totals = Totals::new(source.total);
    let mut decisions = Decisions::default();
    for row in &source.rows {
        let Some(record) = data.get(row) else {
            continue;
        };
        if source.card(row).await?.is_none() {
            continue;
        }
        totals.include(record);
        let assessment = decision(&set, row);
        match assessment.verification {
            Verification::Passed => decisions.verified_passed += 1,
            Verification::Failed => decisions.verified_failed += 1,
            Verification::Unknown => decisions.unassessed += 1,
        }
        match assessment.acceptance {
            Acceptance::Accepted => decisions.accepted += 1,
            Acceptance::Rejected => decisions.rejected += 1,
            Acceptance::Unknown => decisions.acceptance_unknown += 1,
        }
    }
    source.recheck()?;
    assertions.recheck()?;
    if as_json {
        return json_output(&Summary { totals, decisions });
    }
    Ok(format!(
        "{} readable migrated revisions of {}. {} checks. {} independently passed, {} failed, {} unassessed. {} accepted, {} rejected.",
        totals.eligible,
        totals.total,
        totals.attempts,
        decisions.verified_passed,
        decisions.verified_failed,
        decisions.unassessed,
        decisions.accepted,
        decisions.rejected
    ))
}

pub(super) async fn run(paths: &VaultPaths, args: EvidenceArgs, as_json: bool) -> CommandResult {
    let source = Source::open(paths)?;
    let store = Store::load(paths, &source.keys)?;
    match args.command {
        EvidenceCommand::Migrate { apply } => migrate(paths, &source, &store, apply, as_json).await,
        EvidenceCommand::Show {
            case_id,
            revision,
            assessments,
        } => show(&source, &store, &case_id, revision, assessments, as_json).await,
        EvidenceCommand::Summary { assessments } => {
            summary(&source, &store, assessments, as_json).await
        }
    }
}
