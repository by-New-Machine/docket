use std::ops::ControlFlow;
use std::sync::Arc;

use docket_export::verified_evidence_manifest;
use docket_improve::{ImproveFilter, for_each_authorized_card};
use docket_index::{
    EvidenceRevision, IndexError, IndexReader, ReadOnlySqliteIndex, SearchableCardRecord,
    SearchableCardSource,
};
use docket_pipeline::CompiledPolicyRules;
use docket_spec::{
    ArchivePolicy, Blake3Digest, CaseCard, CaseId, Classification, DataRights, EventSpan,
    RevisionNumber, SafeRelPath,
};
use docket_vault::{
    AgeSanitizedKeyRing, DEFAULT_MAX_DECOMPRESSED_BYTES, SanitizedVaultReader, VaultError,
    open_sanitized_object,
};
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};

use super::improve_error;
use crate::backend::Backend;
use crate::commands::{CommandResult, failure, open_primary};
use crate::paths::VaultPaths;

pub(super) const IMPROVE_BATCH_SIZE: usize = 32;
pub(super) const IMPROVE_CONCURRENCY: usize = 8;

#[derive(serde::Deserialize)]
struct CardPolicyFields {
    case_id: CaseId,
    #[serde(default)]
    repo_id: Option<String>,
}

pub(super) struct PolicyFilteredCardSource<'a> {
    pub(super) inner: &'a ReadOnlySqliteIndex,
    pub(super) policy: &'a ArchivePolicy,
    pub(super) rules: &'a CompiledPolicyRules,
    pub(super) effective_rights: &'a [DataRights],
}

pub(super) fn policy_vetoes_case(
    policy: &ArchivePolicy,
    rules: &CompiledPolicyRules,
    card_repo_id: Option<&str>,
    case_repo_id: Option<&str>,
    rights: &[DataRights],
) -> bool {
    policy.classification().is_vault_only()
        || policy
            .explicit_data_rights()
            .is_some_and(|required| !rights.contains(&required))
        || rules.vetoes_repo_read_for_rights(policy, card_repo_id, rights)
        || rules.vetoes_repo_read_for_rights(policy, case_repo_id, rights)
}

impl PolicyFilteredCardSource<'_> {
    fn policy_vetoes_all(&self, rights: &[DataRights]) -> bool {
        self.policy.classification().is_vault_only()
            || self
                .policy
                .explicit_data_rights()
                .is_some_and(|required| !rights.contains(&required))
    }

    fn has_repo_dependent_rules(&self, rights: &[DataRights]) -> bool {
        !self.policy.repo_rules().is_empty()
            || self
                .policy
                .explicit_unmatched_data_rights()
                .is_some_and(|fallback| !rights.contains(&fallback))
    }

    fn allows(
        &self,
        record: &SearchableCardRecord,
        rights: &[DataRights],
        queried_repo_id: Option<&str>,
    ) -> Result<bool, IndexError> {
        if self.policy_vetoes_all(rights) {
            return Ok(false);
        }
        if !self.has_repo_dependent_rules(rights) {
            return Ok(true);
        }
        let fields = serde_json::from_str::<CardPolicyFields>(&record.card_json)
            .map_err(|_| IndexError::Storage("invalid indexed card JSON".into()))?;
        if fields.case_id != record.case_id {
            return Err(IndexError::Storage("indexed card case ID mismatch".into()));
        }
        if self
            .rules
            .vetoes_repo_read_for_rights(self.policy, fields.repo_id.as_deref(), rights)
        {
            return Ok(false);
        }
        if let Some(repo) = queried_repo_id {
            return Ok(!self
                .rules
                .vetoes_repo_read_for_rights(self.policy, Some(repo), rights));
        }
        let Some(case) = self.inner.get_case(&record.case_id)? else {
            return Ok(false);
        };
        if case.case_id != record.case_id {
            return Err(IndexError::Storage("indexed case ID mismatch".into()));
        }
        if case.classification.is_vault_only()
            || !rights.contains(&case.classification.data_rights())
        {
            return Ok(false);
        }
        Ok(!self
            .rules
            .vetoes_repo_read_for_rights(self.policy, case.repo_id.as_deref(), rights))
    }
}

impl SearchableCardSource for PolicyFilteredCardSource<'_> {
    fn list_searchable_cards(
        &self,
        allowed_rights: Option<&[DataRights]>,
        repo_id: Option<&str>,
    ) -> Result<Vec<SearchableCardRecord>, IndexError> {
        let rights = allowed_rights.unwrap_or(self.effective_rights);
        if self.policy_vetoes_all(rights) {
            return Ok(Vec::new());
        }
        let rows = self.inner.list_searchable_cards(Some(rights), repo_id)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            if self.allows(&row, rights, repo_id)? {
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
        self.get_searchable_card_for_repo(case_id, allowed_rights, None)
    }

    fn get_searchable_card_for_repo(
        &self,
        case_id: &CaseId,
        allowed_rights: Option<&[DataRights]>,
        repo_id: Option<&str>,
    ) -> Result<Option<SearchableCardRecord>, IndexError> {
        let rights = allowed_rights.unwrap_or(self.effective_rights);
        if self.policy_vetoes_all(rights) {
            return Ok(None);
        }
        let Some(row) = self
            .inner
            .get_searchable_card_for_repo(case_id, Some(rights), repo_id)?
        else {
            return Ok(None);
        };
        Ok(self.allows(&row, rights, repo_id)?.then_some(row))
    }

    fn list_searchable_cards_after(
        &self,
        after: Option<&CaseId>,
        limit: usize,
        allowed_rights: Option<&[DataRights]>,
        repo_id: Option<&str>,
    ) -> Result<Vec<SearchableCardRecord>, IndexError> {
        let target = limit.clamp(1, 5_000);
        let rights = allowed_rights.unwrap_or(self.effective_rights);
        if self.policy_vetoes_all(rights) {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(target.min(512));
        let mut cursor = after.cloned();
        while out.len() < target {
            let page = self.inner.list_searchable_cards_after(
                cursor.as_ref(),
                target,
                Some(rights),
                repo_id,
            )?;
            let exhausted = page.len() < target;
            for row in page {
                cursor = Some(row.case_id.clone());
                if self.allows(&row, rights, repo_id)? {
                    out.push(row);
                    if out.len() >= target {
                        break;
                    }
                }
            }
            if exhausted {
                break;
            }
        }
        Ok(out)
    }
}

pub(super) fn spawn_authorized_card_batches(
    index: Arc<ReadOnlySqliteIndex>,
    validated_policy: Option<Arc<(ArchivePolicy, CompiledPolicyRules)>>,
    effective_rights: Vec<DataRights>,
    filter: ImproveFilter,
    batch_size: usize,
) -> (mpsc::Receiver<CommandResult<Vec<CaseCard>>>, JoinHandle<()>) {
    let batch_cap = batch_size.clamp(1, IMPROVE_BATCH_SIZE);
    let (tx, rx) = mpsc::channel(2);
    let handle = tokio::task::spawn_blocking(move || {
        let filtered;
        let source: &(dyn SearchableCardSource + Sync) =
            if let Some((policy, rules)) = validated_policy.as_deref() {
                filtered = PolicyFilteredCardSource {
                    inner: index.as_ref(),
                    policy,
                    rules,
                    effective_rights: &effective_rights,
                };
                &filtered
            } else {
                index.as_ref()
            };
        let mut batch = Vec::with_capacity(batch_cap);
        let mut closed = false;
        let result = for_each_authorized_card(source, &filter, |card| {
            batch.push(card);
            if batch.len() >= batch_cap {
                let outgoing = std::mem::replace(&mut batch, Vec::with_capacity(batch_cap));
                if tx.blocking_send(Ok(outgoing)).is_err() {
                    closed = true;
                    return Ok(ControlFlow::Break(()));
                }
            }
            Ok(ControlFlow::Continue(()))
        });
        if !closed {
            match result {
                Ok(()) => {
                    if !batch.is_empty() {
                        let _ = tx.blocking_send(Ok(batch));
                    }
                }
                Err(err) => {
                    let _ = tx.blocking_send(Err(improve_error(err)));
                }
            }
        }
    });
    (rx, handle)
}

pub(super) enum CaseEventsLoad {
    /// Excluded by rights, classification, policy veto, filter mismatch, or missing case record.
    Excluded,
    /// Authorized case whose verified sanitized event stream is unavailable.
    Skipped,
    /// Authorized case with its verified revision card and decrypted, digest-verified event stream.
    Loaded(Box<CaseCard>, Vec<EventSpan>),
}

enum ResolvedBinding {
    Excluded,
    Skipped,
    Ready(EvidenceRevision, Classification),
}

struct EventLoadRules {
    validated_policy: Option<Arc<(ArchivePolicy, CompiledPolicyRules)>>,
    effective_rights: Arc<[DataRights]>,
    repo_filter: Option<Arc<str>>,
    include_subagents: bool,
}

impl EventLoadRules {
    fn classification_allowed(&self, class: Classification) -> bool {
        !class.is_vault_only() && self.effective_rights.contains(&class.data_rights())
    }

    fn repo_allowed(&self, repo_id: Option<&str>) -> bool {
        if self
            .repo_filter
            .as_deref()
            .is_some_and(|expected| repo_id != Some(expected))
        {
            return false;
        }
        self.validated_policy
            .as_deref()
            .is_none_or(|(policy, rules)| {
                !rules.vetoes_repo_read_for_rights(policy, repo_id, &self.effective_rights)
            })
    }
}

pub(super) struct VerifiedEventContext<'a> {
    paths: &'a VaultPaths,
    index: &'a ReadOnlySqliteIndex,
    rules: Arc<EventLoadRules>,
    primary: Option<(Arc<Backend>, Arc<AgeSanitizedKeyRing>)>,
}

impl<'a> VerifiedEventContext<'a> {
    pub(super) fn new(
        paths: &'a VaultPaths,
        index: &'a ReadOnlySqliteIndex,
        validated_policy: Option<Arc<(ArchivePolicy, CompiledPolicyRules)>>,
        effective_rights: &[DataRights],
        filter: &ImproveFilter,
    ) -> Self {
        Self {
            paths,
            index,
            rules: Arc::new(EventLoadRules {
                validated_policy,
                effective_rights: Arc::from(effective_rights),
                repo_filter: filter.repo_id.as_deref().map(Arc::from),
                include_subagents: filter.include_subagents,
            }),
            primary: None,
        }
    }

    fn resolve_verified_binding(&self, card: &CaseCard) -> CommandResult<ResolvedBinding> {
        let Some(case) = self.index.get_case(&card.case_id).map_err(failure)? else {
            return Ok(ResolvedBinding::Excluded);
        };
        if case.case_id != card.case_id {
            return Err(failure("indexed case ID mismatch"));
        }
        if !self.rules.classification_allowed(case.classification) {
            return Ok(ResolvedBinding::Excluded);
        }
        if let Some((policy, rules)) = self.rules.validated_policy.as_deref()
            && policy_vetoes_case(
                policy,
                rules,
                card.repo_id.as_deref(),
                case.repo_id.as_deref(),
                &self.rules.effective_rights,
            )
        {
            return Ok(ResolvedBinding::Excluded);
        }

        let Some(verified_rev) = case.latest_verified_revision else {
            if let Some(latest_rev) = self
                .index
                .get_revision(&card.case_id, Some(case.latest_revision))
                .map_err(failure)?
            {
                let latest_class = case
                    .classification
                    .ratchet(latest_rev.classification)
                    .ratchet(latest_rev.original_classification);
                if !self.rules.classification_allowed(latest_class) {
                    return Ok(ResolvedBinding::Excluded);
                }
            }
            return Ok(ResolvedBinding::Skipped);
        };

        let rev_num = RevisionNumber::new(verified_rev).map_err(failure)?;
        if rev_num.get() > case.latest_revision.get() {
            return Err(failure("verified revision exceeds latest revision"));
        }
        let Some(rev) = self
            .index
            .get_revision(&card.case_id, Some(rev_num))
            .map_err(failure)?
        else {
            return Ok(ResolvedBinding::Excluded);
        };
        if rev.case_id != card.case_id || rev.revision != rev_num {
            return Err(failure("revision index binding mismatch"));
        }
        let mut rev_class = case
            .classification
            .ratchet(rev.classification)
            .ratchet(rev.original_classification);
        if rev_num != case.latest_revision
            && let Some(latest_rev) = self
                .index
                .get_revision(&card.case_id, Some(case.latest_revision))
                .map_err(failure)?
        {
            rev_class = rev_class
                .ratchet(latest_rev.classification)
                .ratchet(latest_rev.original_classification);
        }
        if !self.rules.classification_allowed(rev_class) {
            return Ok(ResolvedBinding::Excluded);
        }
        if !rev.state.is_verified()
            || rev
                .verified_at
                .as_deref()
                .is_none_or(|ts| ts.trim().is_empty())
        {
            return Ok(ResolvedBinding::Skipped);
        }

        let card_rel = SafeRelPath::parse("distilled/card.json").map_err(failure)?;
        let events_rel = SafeRelPath::parse("sanitized/events.jsonl").map_err(failure)?;
        let (Some(expected_card_b3), Some(expected_events_b3)) = (
            rev.sanitized_objects.get(&card_rel),
            rev.sanitized_objects.get(&events_rel),
        ) else {
            return Ok(ResolvedBinding::Skipped);
        };
        Ok(ResolvedBinding::Ready(
            EvidenceRevision {
                case_id: rev.case_id,
                revision: rev.revision,
                manifest_sha256: rev.manifest_sha256,
                card: expected_card_b3.clone(),
                events: expected_events_b3.clone(),
                repo_id: case.repo_id,
            },
            rev_class,
        ))
    }

    pub(super) async fn load_batch_events(
        &mut self,
        cards: &[CaseCard],
    ) -> CommandResult<Vec<CaseEventsLoad>> {
        let mut outcomes: Vec<Option<CaseEventsLoad>> = Vec::with_capacity(cards.len());
        outcomes.resize_with(cards.len(), || None);
        let mut ready = Vec::new();
        for (idx, card) in cards.iter().enumerate() {
            match self.resolve_verified_binding(card)? {
                ResolvedBinding::Excluded => outcomes[idx] = Some(CaseEventsLoad::Excluded),
                ResolvedBinding::Skipped => outcomes[idx] = Some(CaseEventsLoad::Skipped),
                ResolvedBinding::Ready(binding, rev_class) => ready.push((idx, binding, rev_class)),
            }
        }
        if !ready.is_empty() {
            if self.primary.is_none() {
                let (vault, keys) = open_primary(self.paths)?;
                self.primary = Some((Arc::new(vault), Arc::new(keys)));
            }
            let Some((vault, keys)) = self.primary.as_ref() else {
                return Err(failure("sanitized vault reader unavailable"));
            };
            let mut join_set = JoinSet::new();
            for (idx, binding, rev_class) in ready {
                while join_set.len() >= IMPROVE_CONCURRENCY {
                    let (done_idx, loaded) = join_next_events(&mut join_set).await?;
                    outcomes[done_idx] = Some(loaded);
                }
                let vault = Arc::clone(vault);
                let keys = Arc::clone(keys);
                let rules = Arc::clone(&self.rules);
                join_set.spawn(async move {
                    let loaded =
                        load_verified_case_events(&vault, &keys, &rules, &binding, rev_class)
                            .await?;
                    Ok((idx, loaded))
                });
            }
            while !join_set.is_empty() {
                let (done_idx, loaded) = join_next_events(&mut join_set).await?;
                outcomes[done_idx] = Some(loaded);
            }
        }
        outcomes
            .into_iter()
            .map(|slot| slot.ok_or_else(|| failure("missing case events load result")))
            .collect()
    }
}

async fn join_next_events(
    join_set: &mut JoinSet<CommandResult<(usize, CaseEventsLoad)>>,
) -> CommandResult<(usize, CaseEventsLoad)> {
    match join_set.join_next().await {
        Some(Ok(result)) => result,
        Some(Err(err)) => Err(failure(format!("event loader worker failed: {err}"))),
        None => Err(failure("event loader worker set unexpectedly empty")),
    }
}

async fn read_sanitized_plain(
    vault: &Backend,
    keys: &AgeSanitizedKeyRing,
    digest: &Blake3Digest,
) -> CommandResult<Option<bytes::Bytes>> {
    let ciphertext = match vault.get_sanitized_object(digest).await {
        Ok(bytes) => bytes,
        Err(VaultError::NotFound(_)) => return Ok(None),
        Err(err) => return Err(failure(err)),
    };
    let plain = open_sanitized_object(digest, &ciphertext, keys, DEFAULT_MAX_DECOMPRESSED_BYTES)
        .map_err(failure)?;
    Ok(Some(plain))
}

async fn load_verified_case_events(
    vault: &Backend,
    keys: &AgeSanitizedKeyRing,
    rules: &EventLoadRules,
    binding: &EvidenceRevision,
    rev_class: Classification,
) -> CommandResult<CaseEventsLoad> {
    // Bind and authorize the verified revision's own manifest and card before opening events.
    let manifest = verified_evidence_manifest(vault, keys, binding)
        .await
        .map_err(failure)?;
    let manifest_class = rev_class.ratchet(manifest.classification());
    if !rules.classification_allowed(manifest_class)
        || !rules.repo_allowed(manifest.project().repo_id.as_deref())
    {
        return Ok(CaseEventsLoad::Excluded);
    }

    let Some(card_plain) = read_sanitized_plain(vault, keys, &binding.card).await? else {
        return Ok(CaseEventsLoad::Skipped);
    };
    let rev_card: CaseCard = serde_json::from_slice(&card_plain)
        .map_err(|err| failure(format!("corrupt sanitized card JSON: {err}")))?;
    if rev_card.case_id != binding.case_id {
        return Err(failure("sanitized card case ID mismatch"));
    }
    if (!rules.include_subagents && rev_card.parent_session_id.is_some())
        || !rules.repo_allowed(rev_card.repo_id.as_deref())
    {
        return Ok(CaseEventsLoad::Excluded);
    }

    let Some(events_plain) = read_sanitized_plain(vault, keys, &binding.events).await? else {
        return Ok(CaseEventsLoad::Skipped);
    };
    let text = std::str::from_utf8(&events_plain)
        .map_err(|err| failure(format!("sanitized events are not valid UTF-8: {err}")))?;
    let mut events = Vec::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let span: EventSpan = serde_json::from_str(line)
            .map_err(|err| failure(format!("corrupt sanitized event JSON: {err}")))?;
        if span.case_id != binding.case_id {
            return Err(failure("sanitized event case ID mismatch"));
        }
        events.push(span);
    }
    Ok(CaseEventsLoad::Loaded(Box::new(rev_card), events))
}
