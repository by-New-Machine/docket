use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use tempfile::NamedTempFile;
use tv_index::directory::{MissingDirectory, checked_directory};
use tv_index::{
    EvidenceRevision, IndexReader, IndexedCaseSummary, IndexedRevisionRecord, ReadOnlySqliteIndex,
};
use tv_spec::{Blake3Digest, CaseCard, CaseId, DataRights, EventSpan, RevisionNumber, SafeRelPath};
use tv_vault::{
    DEFAULT_MAX_DECOMPRESSED_BYTES, SanitizedKeyRing, SanitizedVaultReader, open_sanitized_object,
};

use crate::formats::Writer;
use crate::{
    AssessmentSet, BoxFuture, ExportError, ExportFilter, ExportFormat, ExportReport, ExportRequest,
    TrajectoryExporter,
};

type RepoVetoFn = Arc<dyn Fn(Option<&str>) -> bool + Send + Sync>;
type PublicationGuard = Box<dyn Fn() -> bool + Send + Sync>;

pub struct VaultTrajectoryExporter<I, V, K> {
    index: I,
    vault: V,
    key_ring: K,
    filter: ExportFilter,
    repo_veto: Option<RepoVetoFn>,
    assessments: AssessmentSet,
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
    pub rights: DataRights,
    pub rlvr_reward: Option<f64>,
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
}

#[derive(PartialEq, Eq)]
struct Selection {
    binding: EvidenceRevision,
    rights: DataRights,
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
            rights: rev.classification.data_rights(),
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

fn validate(request: &ExportRequest, filter: &ExportFilter) -> Result<(), ExportError> {
    request.validate()?;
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
            repo_veto: None,
            assessments: AssessmentSet::default(),
            publication_guard: None,
        }
    }

    #[must_use]
    pub fn with_filter(mut self, filter: ExportFilter) -> Self {
        self.filter = filter;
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
        validate(request, filter)?;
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
        // Explicit RLVR selections must also authorize the historical card before any omission.
        if !(mode == SelectionMode::ExplicitIds && request.format == ExportFormat::RlvrJsonl)
            && (filter.limit == Some(0) || !matches_summary)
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

    async fn load(&self, selection: &Selection) -> Result<Trajectory, ExportError> {
        let card: CaseCard = serde_json::from_slice(&self.read(&selection.binding.card).await?)
            .map_err(|_| ExportError::InvalidTrajectory("card JSON"))?;
        if card.case_id != selection.binding.case_id {
            return Err(ExportError::InvalidTrajectory("card case ID"));
        }
        Ok(Trajectory {
            card,
            revision: selection.binding.revision,
            rights: selection.rights,
            rlvr_reward: None,
        })
    }

    fn recheck_selected(
        &self,
        request: &ExportRequest,
        filter: &ExportFilter,
        checked: &[(Selection, Option<String>)],
    ) -> Result<(), ExportError> {
        for (case, historical_repo) in checked {
            let current = self.current_case(&case.binding.case_id)?;
            let rev = self.verified_revision(request, filter, &current)?;
            if Selection::from_revision(&rev, current.repo_id)? != *case
                || (request.format == ExportFormat::RlvrJsonl
                    && self.is_repo_vetoed(historical_repo.as_deref()))
            {
                return Err(ExportError::RightsViolation);
            }
        }
        Ok(())
    }

    async fn stage_rows(
        &self,
        request: &ExportRequest,
        filter: &ExportFilter,
        selected: SelectedCases,
        file: &mut fs::File,
    ) -> Result<StagedCases, ExportError> {
        let mode = SelectionMode::from_filter(filter);
        let rlvr = request.format == ExportFormat::RlvrJsonl;
        let mut staged = StagedCases {
            skipped_cases: selected.skipped,
            ..StagedCases::default()
        };
        let mut writer = Writer::new(request.format, file)?;
        for (case, matches_summary) in selected.cases {
            let at_limit = filter
                .limit
                .is_some_and(|max| staged.exported_cases >= max as usize);
            if at_limit && !(rlvr && mode == SelectionMode::ExplicitIds) {
                break;
            }
            let binding = &case.binding;
            let manifest = if rlvr {
                let manifest =
                    crate::verified_evidence_manifest(&self.vault, &self.key_ring, binding).await?;
                let classification =
                    tv_spec::Classification::new(case.rights, tv_spec::Sensitivity::Normal)
                        .ratchet(manifest.classification());
                request.allows_case(classification, manifest.allow_export())?;
                Some(manifest)
            } else {
                None
            };
            let mut data = self.load(&case).await?;
            if manifest.as_ref().is_some_and(|m| {
                m.project().repo_id != data.card.repo_id
                    && self.is_repo_vetoed(m.project().repo_id.as_deref())
            }) {
                return Err(ExportError::RightsViolation);
            }
            if self.is_repo_vetoed(data.card.repo_id.as_deref()) {
                match mode {
                    SelectionMode::Bulk => {
                        staged.skipped_cases += 1;
                        continue;
                    }
                    SelectionMode::ExplicitIds => return Err(ExportError::RightsViolation),
                }
            }
            let explicit_rlvr = rlvr && mode == SelectionMode::ExplicitIds;
            // Match select(): filter-excluded cases are omitted, not counted as skipped.
            if at_limit
                || !matches_summary
                || !filter.matches(data.card.repo_id.as_deref(), &data.card.outcome)
            {
                if explicit_rlvr {
                    staged.checked.push((case, data.card.repo_id));
                }
                continue;
            }
            if rlvr {
                // ADR-0001: only independent verification of this revision can assign a reward.
                data.rlvr_reward = self
                    .assessments
                    .get(&binding.case_id, binding.revision, &binding.manifest_sha256)
                    .and_then(|record| record.verification.reward());
                if data.rlvr_reward.is_none() {
                    if explicit_rlvr {
                        staged.checked.push((case, data.card.repo_id));
                    }
                    staged.skipped_unassessed += 1;
                    staged.skipped_cases += 1;
                    continue;
                }
            }
            if !writer.accepts(&data.card) {
                staged.skipped_cases += 1;
                continue;
            }
            let bytes = self.read(&case.binding.events).await?;
            staged.exported_events += writer.write(&data, bytes.as_ref())?;
            staged.exported_cases += 1;
            staged.checked.push((case, data.card.repo_id));
        }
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
        let parent = output_parent(&request.output_path)?;
        #[cfg(unix)]
        let directory = rlvr.then(|| fs::File::open(&parent)).transpose()?;
        let mut temp = NamedTempFile::new_in(&parent)?;
        let staged = self
            .stage_rows(request, filter, selected, temp.as_file_mut())
            .await
            .and_then(|staged| {
                if output_parent(&request.output_path)? != parent {
                    return Err(ExportError::Io("output directory changed".into()));
                }
                let publication = if rlvr {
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
        if rlvr {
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
        validate(request, &self.filter)?;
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
