use std::collections::{BTreeSet, HashSet};
use std::fmt;
use std::fs;
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use docket_index::directory::{MissingDirectory, checked_directory};
use docket_index::{
    EvidenceRevision, IndexReader, IndexedCaseSummary, IndexedRevisionRecord, ReadOnlySqliteIndex,
};
use docket_spec::{
    Blake3Digest, CaseCard, CaseId, CaseManifest, Classification, ContentOrigin, DataRights,
    EventSpan, HexDigest64, RevisionNumber, RlvrGate, SafeRelPath, Sensitivity,
    TrainingEligibility, TrainingReviewRecord, can_export_with_training_gate,
};
use docket_vault::{
    DEFAULT_MAX_DECOMPRESSED_BYTES, SanitizedKeyRing, SanitizedVaultReader, open_sanitized_object,
};
use tempfile::NamedTempFile;

use crate::formats::Writer;
use crate::split::{SplitConfig, SplitCounter, SplitSummary};
use crate::training_review::CaseProvenance;
use crate::{
    AssessmentSet, BoxFuture, ExportError, ExportFilter, ExportFormat, ExportReport, ExportRequest,
    TrainingReviewSet, TrajectoryExporter,
};

type RepoVetoFn = Arc<dyn Fn(Option<&str>) -> bool + Send + Sync>;
type PublicationGuard = Box<dyn Fn() -> bool + Send + Sync>;

pub struct VaultTrajectoryExporter<I, V, K> {
    index: I,
    vault: V,
    key_ring: K,
    filter: ExportFilter,
    split: Option<SplitConfig>,
    repo_veto: Option<RepoVetoFn>,
    assessments: AssessmentSet,
    training_reviews: Option<TrainingReviewSet>,
    publication_guard: Option<PublicationGuard>,
}

impl<I, V, K> fmt::Debug for VaultTrajectoryExporter<I, V, K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultTrajectoryExporter")
            .finish_non_exhaustive()
    }
}

pub(super) struct Trajectory {
    pub card: CaseCard,
    pub revision: RevisionNumber,
    pub manifest_sha256: HexDigest64,
    pub source: Option<String>,
    pub rights: DataRights,
    pub rlvr_reward: Option<f64>,
    pub provenance: Option<CaseProvenance>,
}

impl Trajectory {
    pub fn events(
        &self,
        mut reader: impl BufRead,
        mut emit: impl FnMut(EventSpan) -> Result<(), ExportError>,
    ) -> Result<usize, ExportError> {
        let mut line = Vec::new();
        let mut count = 0;
        loop {
            line.clear();
            if reader.read_until(b'\n', &mut line)? == 0 {
                return Ok(count);
            }
            if matches!(line.as_slice(), b"\n" | b"\r\n") {
                continue;
            }
            let event: EventSpan = serde_json::from_slice(&line)
                .map_err(|_| ExportError::InvalidTrajectory("event JSON"))?;
            if event.case_id != self.card.case_id {
                return Err(ExportError::InvalidTrajectory("event case ID"));
            }
            emit(event)?;
            count += 1;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SelectionMode {
    Bulk,
    ExplicitIds,
}

impl SelectionMode {
    fn from_filter(filter: &ExportFilter) -> Self {
        if filter.case_ids.is_empty() {
            Self::Bulk
        } else {
            Self::ExplicitIds
        }
    }
}

#[derive(Default)]
struct SelectedCases {
    cases: Vec<(Selection, bool)>,
    skipped: usize,
}

#[derive(Default)]
struct StagedCases {
    checked: Vec<(Selection, Option<String>)>,
    exported_cases: usize,
    exported_events: usize,
    skipped_cases: usize,
    skipped_unassessed: usize,
    skipped_unapproved: usize,
    split: Option<SplitSummary>,
}

#[derive(PartialEq, Eq)]
struct Selection {
    binding: EvidenceRevision,
    classification: Classification,
}

impl Selection {
    fn from_revision(
        rev: &IndexedRevisionRecord,
        repo_id: Option<String>,
    ) -> Result<Self, ExportError> {
        Ok(Self {
            binding: EvidenceRevision {
                case_id: rev.case_id.clone(),
                revision: rev.revision,
                manifest_sha256: rev.manifest_sha256.clone(),
                card: digest(rev, "distilled/card.json")?,
                events: digest(rev, "sanitized/events.jsonl")?,
                repo_id,
            },
            classification: rev.classification,
        })
    }
}

impl ExportFilter {
    fn matches(&self, repo_id: Option<&str>, outcome: &str) -> bool {
        (self.repo_id.is_none() || self.repo_id.as_deref() == repo_id)
            && self.outcome.as_deref().is_none_or(|value| value == outcome)
    }
}

fn digest(record: &IndexedRevisionRecord, path: &'static str) -> Result<Blake3Digest, ExportError> {
    let rel = SafeRelPath::parse(path)?;
    if !rel.is_agent_readable_layer() {
        return Err(ExportError::RightsViolation);
    }
    record
        .sanitized_objects
        .get(&rel)
        .cloned()
        .ok_or(ExportError::InvalidTrajectory(path))
}

fn output_parent(path: &Path) -> Result<PathBuf, ExportError> {
    if path.file_name().is_none() {
        return Err(ExportError::Io("expected an output filename".into()));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = checked_directory(parent, MissingDirectory::Reject)?;
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => {
            Err(ExportError::Io("expected a regular output file".into()))
        }
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(parent),
    }
}

#[cfg(unix)]
fn check_staging_identity(
    directory: &fs::File,
    parent: &Path,
    staged: &mut NamedTempFile,
) -> Result<(), ExportError> {
    use std::os::unix::fs::MetadataExt;

    let original_dir = directory.metadata()?;
    let same_dir = parent.symlink_metadata().is_ok_and(|current| {
        current.is_dir()
            && (current.dev(), current.ino()) == (original_dir.dev(), original_dir.ino())
    });
    let original_file = staged.as_file().metadata()?;
    let same_file = staged.path().symlink_metadata().is_ok_and(|current| {
        current.is_file()
            && (current.dev(), current.ino()) == (original_file.dev(), original_file.ino())
    });
    if !same_dir || !same_file {
        // The held handle still identifies our data, but the cleanup path may name someone else's.
        staged.disable_cleanup(true);
        staged.as_file().set_len(0)?;
        return Err(ExportError::Io("output staging path changed".into()));
    }
    if original_file.nlink() != 1 || original_file.mode() & 0o077 != 0 {
        staged.as_file().set_len(0)?;
        return Err(ExportError::Io("output staging file is not private".into()));
    }
    Ok(())
}

fn compute_provenance(
    data: &Trajectory,
    bytes: &[u8],
    sensitivity: Sensitivity,
    review: Option<&TrainingReviewRecord>,
) -> Result<CaseProvenance, ExportError> {
    let mut content_origin = ContentOrigin::Unknown;
    let mut sources = BTreeSet::new();
    data.events(bytes, |event| {
        content_origin = content_origin.combine(ContentOrigin::from_actor(event.actor));
        if !event.source.is_empty() {
            sources.insert(event.source);
        }
        Ok(())
    })?;
    let models = data
        .card
        .metrics
        .models
        .iter()
        .filter(|m| !m.is_empty())
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let (training_eligibility, provider, terms_reference) = match review {
        Some(record) => (
            record.training_eligibility,
            record.provider.clone(),
            record.terms_reference.clone(),
        ),
        None => (TrainingEligibility::Unknown, None, None),
    };
    Ok(CaseProvenance {
        content_origin,
        sources: sources.into_iter().collect(),
        models,
        sensitivity,
        training_eligibility,
        provider,
        terms_reference,
    })
}

fn validate(
    request: &ExportRequest,
    filter: &ExportFilter,
    has_training_reviews: bool,
    split: Option<SplitConfig>,
) -> Result<(), ExportError> {
    request.validate()?;
    if has_training_reviews && !request.format.supports_provenance() {
        return Err(ExportError::UnsupportedProvenanceFormat(request.format));
    }
    if let Some(config) = split {
        config.validate()?;
    }
    if !filter.policy_allow_export {
        return Err(ExportError::RightsViolation);
    }
    Ok(())
}

impl<I: IndexReader, V: SanitizedVaultReader, K: SanitizedKeyRing>
    VaultTrajectoryExporter<I, V, K>
{
    #[must_use]
    pub fn new(index: I, vault: V, key_ring: K) -> Self {
        Self {
            index,
            vault,
            key_ring,
            filter: ExportFilter::default(),
            split: None,
            repo_veto: None,
            assessments: AssessmentSet::default(),
            training_reviews: None,
            publication_guard: None,
        }
    }

    #[must_use]
    pub fn with_filter(mut self, filter: ExportFilter) -> Self {
        self.filter = filter;
        self
    }

    #[must_use]
    pub fn with_split(mut self, config: SplitConfig) -> Self {
        self.split = Some(config);
        self
    }

    #[must_use]
    pub fn with_repo_export_veto(
        mut self,
        veto: impl Fn(Option<&str>) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.repo_veto = Some(Arc::new(veto));
        self
    }

    #[must_use]
    pub fn with_assessments(mut self, assessments: AssessmentSet) -> Self {
        self.assessments = assessments;
        self
    }

    #[must_use]
    pub fn with_training_reviews(mut self, training_reviews: TrainingReviewSet) -> Self {
        self.training_reviews = Some(training_reviews);
        self
    }

    fn strict_binding(&self, request: &ExportRequest) -> bool {
        matches!(
            request.format,
            ExportFormat::RlvrJsonl | ExportFormat::AuditPack
        ) || self.training_reviews.is_some()
    }

    fn provenance_enabled(&self, request: &ExportRequest) -> bool {
        request.with_provenance || self.training_reviews.is_some()
    }

    /// Requires the live policy to still permit publication, including empty exports.
    #[must_use]
    pub fn with_publication_guard(
        mut self,
        guard: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Self {
        self.publication_guard = Some(Box::new(guard));
        self
    }

    fn is_repo_vetoed(&self, repo_id: Option<&str>) -> bool {
        self.repo_veto.as_ref().is_some_and(|check| check(repo_id))
    }

    /// Restricts export to candidate IDs and reloads their permissions from the index.
    pub async fn export_filtered(
        &self,
        request: &ExportRequest,
        candidates: &[IndexedCaseSummary],
        filter: &ExportFilter,
    ) -> Result<ExportReport, ExportError> {
        validate(request, filter, self.training_reviews.is_some(), self.split)?;
        let selected =
            self.select_ids(request, filter, candidates.iter().map(|case| &case.case_id))?;
        self.write_cases(request, filter, selected).await
    }

    fn current_case(&self, id: &CaseId) -> Result<IndexedCaseSummary, ExportError> {
        let case = self
            .index
            .get_case(id)?
            .ok_or_else(|| ExportError::CaseNotFound(id.clone()))?;
        if &case.case_id != id {
            return Err(ExportError::InvalidTrajectory("index binding"));
        }
        Ok(case)
    }

    fn verified_revision(
        &self,
        request: &ExportRequest,
        filter: &ExportFilter,
        case: &IndexedCaseSummary,
    ) -> Result<IndexedRevisionRecord, ExportError> {
        let allowed = filter.policy_allow_export
            && case.allow_export
            && !self.is_repo_vetoed(case.repo_id.as_deref());
        request.allows_case(case.classification, allowed)?;
        let unverified = || ExportError::UnverifiedRevision(case.case_id.clone());
        let number = RevisionNumber::new(case.latest_verified_revision.ok_or_else(unverified)?)?;
        if number.get() > case.latest_revision.get() {
            return Err(ExportError::InvalidTrajectory("index binding"));
        }
        let mut rev = self
            .index
            .get_revision(&case.case_id, Some(number))?
            .ok_or_else(unverified)?;
        if rev.case_id != case.case_id || rev.revision != number {
            return Err(ExportError::InvalidTrajectory("index binding"));
        }
        rev.classification = case
            .classification
            .ratchet(rev.classification)
            .ratchet(rev.original_classification);
        request.allows_case(rev.classification, allowed && rev.allow_export)?;
        if rev
            .verified_at
            .as_deref()
            .is_none_or(|t| t.trim().is_empty())
            || !rev.state.is_verified()
        {
            return Err(unverified());
        }
        Ok(rev)
    }

    fn select(
        &self,
        request: &ExportRequest,
        filter: &ExportFilter,
        mode: SelectionMode,
        case: &IndexedCaseSummary,
        selected: &mut SelectedCases,
    ) -> Result<(), ExportError> {
        let rev = match self.verified_revision(request, filter, case) {
            Err(ExportError::RightsViolation | ExportError::UnverifiedRevision(_))
                if mode == SelectionMode::Bulk =>
            {
                selected.skipped += 1;
                return Ok(());
            }
            result => result?,
        };
        // The summary describes the newest revision, which may still be unverified.
        let matches_summary = case.latest_revision != rev.revision
            || filter.matches(case.repo_id.as_deref(), &case.outcome);
        // Explicit strict-binding selections must also authorize the historical card before any omission.
        if !(mode == SelectionMode::ExplicitIds && self.strict_binding(request))
            && ((self.split.is_none() && filter.limit == Some(0)) || !matches_summary)
        {
            return Ok(());
        }
        selected.cases.push((
            Selection::from_revision(&rev, case.repo_id.clone())?,
            matches_summary,
        ));
        Ok(())
    }

    fn select_ids<'a>(
        &self,
        request: &ExportRequest,
        filter: &ExportFilter,
        ids: impl Iterator<Item = &'a CaseId>,
    ) -> Result<SelectedCases, ExportError> {
        let mode = SelectionMode::from_filter(filter);
        let mut requested: HashSet<_> = filter.case_ids.iter().collect();
        let mut seen = HashSet::new();
        let mut selected = SelectedCases::default();
        for id in ids {
            let include = match mode {
                SelectionMode::Bulk => seen.insert(id),
                SelectionMode::ExplicitIds => requested.remove(id),
            };
            if include {
                self.select(
                    request,
                    filter,
                    mode,
                    &self.current_case(id)?,
                    &mut selected,
                )?;
            }
        }
        if let Some(id) = filter.case_ids.iter().find(|id| requested.contains(*id)) {
            return Err(ExportError::CaseNotFound(id.clone()));
        }
        Ok(selected)
    }

    async fn read(&self, digest: &Blake3Digest) -> Result<Bytes, ExportError> {
        let encrypted = self.vault.get_sanitized_object(digest).await?;
        Ok(open_sanitized_object(
            digest,
            &encrypted,
            &self.key_ring,
            DEFAULT_MAX_DECOMPRESSED_BYTES,
        )?)
    }

    async fn load(
        &self,
        selection: &Selection,
        manifest: Option<&CaseManifest>,
        effective_classification: Classification,
    ) -> Result<Trajectory, ExportError> {
        let card: CaseCard = serde_json::from_slice(&self.read(&selection.binding.card).await?)
            .map_err(|_| ExportError::InvalidTrajectory("card JSON"))?;
        if card.case_id != selection.binding.case_id {
            return Err(ExportError::InvalidTrajectory("card case ID"));
        }
        let source = manifest.and_then(|m| {
            m.provenance()
                .clients
                .iter()
                .find(|client| !client.is_empty())
                .cloned()
        });
        Ok(Trajectory {
            card,
            revision: selection.binding.revision,
            manifest_sha256: selection.binding.manifest_sha256.clone(),
            source,
            rights: effective_classification.data_rights(),
            rlvr_reward: None,
            provenance: None,
        })
    }

    fn recheck_selected(
        &self,
        request: &ExportRequest,
        filter: &ExportFilter,
        checked: &[(Selection, Option<String>)],
    ) -> Result<(), ExportError> {
        let strict_binding = self.strict_binding(request);
        for (case, historical_repo) in checked {
            let current = self.current_case(&case.binding.case_id)?;
            let rev = self.verified_revision(request, filter, &current)?;
            if Selection::from_revision(&rev, current.repo_id)? != *case
                || (strict_binding && self.is_repo_vetoed(historical_repo.as_deref()))
            {
                return Err(ExportError::RightsViolation);
            }
        }
        Ok(())
    }

    fn check_training_and_rlvr_gates<'a>(
        &'a self,
        request: &ExportRequest,
        policy_allowed: bool,
        case: &Selection,
        manifest: Option<&CaseManifest>,
        data: &mut Trajectory,
    ) -> (
        bool,
        Classification,
        Option<&'a TrainingReviewRecord>,
        bool,
        bool,
    ) {
        let rlvr = request.format == ExportFormat::RlvrJsonl;
        let binding = &case.binding;
        if rlvr {
            // ADR-0001: only independent verification of this revision can assign a reward.
            data.rlvr_reward = self
                .assessments
                .get(&binding.case_id, binding.revision, &binding.manifest_sha256)
                .and_then(|record| record.verification.reward());
        }
        let review = self.training_reviews.as_ref().and_then(|reviews| {
            reviews.get(&binding.case_id, binding.revision, &binding.manifest_sha256)
        });
        let training_gate = self.training_reviews.as_ref().map(|_| {
            review.map_or(TrainingEligibility::Unknown, |record| {
                record.training_eligibility
            })
        });
        let classification = manifest.map_or(case.classification, |m| {
            case.classification.ratchet(m.classification())
        });
        data.rights = classification.data_rights();
        let allow_export = manifest.is_none_or(CaseManifest::allow_export);
        let rights_allowed = !request
            .allowed_rights
            .iter()
            .any(|r| matches!(r, DataRights::ClientNda))
            && request
                .allowed_rights
                .contains(&classification.data_rights());
        let rlvr_gate = if !rlvr {
            RlvrGate::NotRequired
        } else if data.rlvr_reward.is_some() {
            RlvrGate::Verified
        } else {
            RlvrGate::Unverified
        };
        let permitted = can_export_with_training_gate(
            classification,
            allow_export,
            policy_allowed,
            rights_allowed,
            rlvr_gate,
            training_gate,
        );
        let unassessed = rlvr && data.rlvr_reward.is_none();
        let unapproved = training_gate.is_some_and(|eligibility| !eligibility.is_approved());
        (permitted, classification, review, unassessed, unapproved)
    }

    async fn load_authorized_case(
        &self,
        request: &ExportRequest,
        mode: SelectionMode,
        strict_binding: bool,
        case: &Selection,
    ) -> Result<Option<(Option<CaseManifest>, Trajectory)>, ExportError> {
        let (manifest, effective_classification) = if strict_binding {
            let manifest =
                crate::verified_evidence_manifest(&self.vault, &self.key_ring, &case.binding)
                    .await?;
            let classification = case.classification.ratchet(manifest.classification());
            request.allows_case(classification, manifest.allow_export())?;
            (Some(manifest), classification)
        } else {
            (None, case.classification)
        };
        let data = self
            .load(case, manifest.as_ref(), effective_classification)
            .await?;
        let manifest_repo_vetoed = manifest.as_ref().is_some_and(|m| {
            m.project().repo_id != data.card.repo_id
                && self.is_repo_vetoed(m.project().repo_id.as_deref())
        });
        if manifest_repo_vetoed {
            return Err(ExportError::RightsViolation);
        }
        if self.is_repo_vetoed(data.card.repo_id.as_deref()) {
            return match mode {
                SelectionMode::Bulk => Ok(None),
                SelectionMode::ExplicitIds => Err(ExportError::RightsViolation),
            };
        }
        Ok(Some((manifest, data)))
    }

    async fn stage_rows(
        &self,
        request: &ExportRequest,
        filter: &ExportFilter,
        selected: SelectedCases,
        file: &mut fs::File,
    ) -> Result<StagedCases, ExportError> {
        let mode = SelectionMode::from_filter(filter);
        let strict_binding = self.strict_binding(request);
        let with_provenance = self.provenance_enabled(request);
        let mut staged = StagedCases {
            skipped_cases: selected.skipped,
            ..StagedCases::default()
        };
        let mut writer = Writer::new(request.format, with_provenance, file)?;
        let mut split = self.split.map(SplitCounter::new);
        for (case, matches_summary) in selected.cases {
            let at_limit = filter
                .limit
                .is_some_and(|max| staged.exported_cases >= max as usize);
            let stop_counting = at_limit && split.is_none();
            let explicit_strict = strict_binding && mode == SelectionMode::ExplicitIds;
            if stop_counting && !explicit_strict {
                break;
            }
            let Some((manifest, mut data)) = self
                .load_authorized_case(request, mode, strict_binding, &case)
                .await?
            else {
                staged.skipped_cases += 1;
                continue;
            };
            // Match select(): filter-excluded cases are omitted, not counted as skipped.
            if stop_counting
                || !matches_summary
                || !filter.matches(data.card.repo_id.as_deref(), &data.card.outcome)
            {
                if explicit_strict {
                    staged.checked.push((case, data.card.repo_id));
                }
                continue;
            }
            let (permitted, effective_classification, review, unassessed, unapproved) = self
                .check_training_and_rlvr_gates(
                    request,
                    filter.policy_allow_export,
                    &case,
                    manifest.as_ref(),
                    &mut data,
                );
            if !permitted {
                if explicit_strict {
                    staged.checked.push((case, data.card.repo_id));
                }
                staged.skipped_unassessed += usize::from(unassessed);
                staged.skipped_unapproved += usize::from(unapproved);
                staged.skipped_cases += 1;
                continue;
            }
            if !writer.accepts(&data.card) {
                if explicit_strict {
                    staged.checked.push((case, data.card.repo_id));
                }
                staged.skipped_cases += 1;
                continue;
            }
            let included = split
                .as_mut()
                .is_none_or(|counter| counter.includes(&data.card));
            if included && !at_limit {
                let bytes = self.read(&case.binding.events).await?;
                if with_provenance {
                    data.provenance = Some(compute_provenance(
                        &data,
                        bytes.as_ref(),
                        effective_classification.sensitivity(),
                        review,
                    )?);
                }
                staged.exported_events += writer.write(&data, bytes.as_ref())?;
                staged.exported_cases += 1;
            }
            // Counted cases also contribute to the public report and need a final recheck.
            staged.checked.push((case, data.card.repo_id));
        }
        staged.split = split.map(|counter| counter.summary);
        writer.finish()?;
        file.sync_all()?;
        Ok(staged)
    }

    async fn write_cases(
        &self,
        request: &ExportRequest,
        filter: &ExportFilter,
        selected: SelectedCases,
    ) -> Result<ExportReport, ExportError> {
        let rlvr = request.format == ExportFormat::RlvrJsonl;
        let strict_binding = self.strict_binding(request);
        let parent = output_parent(&request.output_path)?;
        #[cfg(unix)]
        let directory = strict_binding
            .then(|| fs::File::open(&parent))
            .transpose()?;
        let mut temp = NamedTempFile::new_in(&parent)?;
        let staged = self
            .stage_rows(request, filter, selected, temp.as_file_mut())
            .await
            .and_then(|staged| {
                if output_parent(&request.output_path)? != parent {
                    return Err(ExportError::Io("output directory changed".into()));
                }
                let publication = if strict_binding {
                    self.index.lock_publication()?
                } else {
                    None
                };
                self.recheck_selected(request, filter, &staged.checked)?;
                // Read the mutable owner files last, while the SQLite writer lock is held.
                if self
                    .publication_guard
                    .as_ref()
                    .is_some_and(|guard| !guard())
                {
                    return Err(ExportError::RightsViolation);
                }
                Ok((staged, publication))
            });
        // Even a rejected publication must not clean up someone else's replacement file.
        #[cfg(unix)]
        if let Some(dir) = &directory {
            check_staging_identity(dir, &parent, &mut temp)?;
        }
        let (staged, _publication) = staged?;
        if strict_binding {
            temp.persist_noclobber(&request.output_path)
                .map_err(|e| e.error)?;
        } else {
            temp.persist(&request.output_path).map_err(|e| e.error)?;
        }
        #[cfg(unix)]
        match directory {
            Some(dir) => dir.sync_all()?,
            None => fs::File::open(&parent)?.sync_all()?,
        }
        Ok(ExportReport {
            format: request.format,
            output_path: request.output_path.clone(),
            exported_cases: staged.exported_cases,
            exported_events: staged.exported_events,
            skipped_cases: staged.skipped_cases,
            skipped_unassessed: rlvr.then_some(staged.skipped_unassessed),
            skipped_unapproved: self
                .training_reviews
                .is_some()
                .then_some(staged.skipped_unapproved),
            split: staged.split,
        })
    }
}

impl<I, V, K> VaultTrajectoryExporter<I, V, K>
where
    I: IndexReader + AsRef<ReadOnlySqliteIndex>,
    V: SanitizedVaultReader,
    K: SanitizedKeyRing,
{
    /// Exports the latest verified revisions. Bulk requests skip denied and unverified cases.
    /// Explicit IDs must all pass the access and verification checks, even beyond the limit.
    pub async fn export_report(
        &self,
        request: &ExportRequest,
    ) -> Result<ExportReport, ExportError> {
        validate(
            request,
            &self.filter,
            self.training_reviews.is_some(),
            self.split,
        )?;
        let selected = match SelectionMode::from_filter(&self.filter) {
            SelectionMode::Bulk => self.select_all(request)?,
            SelectionMode::ExplicitIds => {
                self.select_ids(request, &self.filter, self.filter.case_ids.iter())?
            }
        };
        self.write_cases(request, &self.filter, selected).await
    }

    fn select_all(&self, request: &ExportRequest) -> Result<SelectedCases, ExportError> {
        const PAGE: u32 = 500;
        let mut selected = SelectedCases::default();
        let mut seen = HashSet::new();
        let mut offset = 0u32;
        loop {
            let page = self.index.as_ref().list_cases_paged(PAGE, offset)?;
            let last = page.len() < PAGE as usize;
            for case in page {
                if seen.insert(case.case_id.clone()) {
                    self.select(
                        request,
                        &self.filter,
                        SelectionMode::Bulk,
                        &case,
                        &mut selected,
                    )?;
                }
            }
            if last {
                break;
            }
            offset = offset
                .checked_add(PAGE)
                .ok_or(ExportError::InvalidTrajectory("case count"))?;
        }
        selected
            .cases
            .sort_unstable_by(|(a, _), (b, _)| a.binding.case_id.cmp(&b.binding.case_id));
        Ok(selected)
    }
}

impl<I, V, K> TrajectoryExporter for VaultTrajectoryExporter<I, V, K>
where
    I: IndexReader + AsRef<ReadOnlySqliteIndex>,
    V: SanitizedVaultReader,
    K: SanitizedKeyRing,
{
    fn export<'a>(
        &'a self,
        request: &'a ExportRequest,
    ) -> BoxFuture<'a, Result<usize, ExportError>> {
        Box::pin(async move { Ok(self.export_report(request).await?.exported_cases) })
    }
}
