use std::collections::BTreeSet;
use std::ops::ControlFlow;

use docket_index::{SearchableCardRecord, SearchableCardSource};
use docket_spec::{CaseCard, CaseId, DataRights};

use crate::{ImproveError, ImproveFilter};

const CARD_PAGE_SIZE: usize = 500;

pub(crate) struct Cards<'a> {
    source: &'a dyn SearchableCardSource,
    rights: Option<&'a [DataRights]>,
    repo: Option<&'a str>,
    include_subagents: bool,
}

impl ImproveFilter {
    pub(crate) fn cards<'a>(
        &'a self,
        source: &'a dyn SearchableCardSource,
    ) -> Result<Cards<'a>, ImproveError> {
        self.validate()?;
        Ok(Cards {
            source,
            rights: self.allowed_rights.as_deref(),
            repo: self.repo_id.as_deref(),
            include_subagents: self.include_subagents,
        })
    }
}

fn missing_evidence() -> ImproveError {
    ImproveError::InsufficientEvidence("searchable case required".into())
}

impl Cards<'_> {
    pub(crate) fn one(&self, id: &CaseId) -> Result<CaseCard, ImproveError> {
        let record = self
            .source
            .get_searchable_card_for_repo(id, self.rights, self.repo)
            .map_err(|_| ImproveError::EvalFailed("cannot read searchable card".into()))?
            .filter(|record| &record.case_id == id)
            .ok_or_else(missing_evidence)?;
        let card = self.decode(&record)?;
        if !self.include_subagents && card.parent_session_id.is_some() {
            return Err(missing_evidence());
        }
        Ok(card)
    }

    fn decode(&self, record: &SearchableCardRecord) -> Result<CaseCard, ImproveError> {
        let card: CaseCard = serde_json::from_str(&record.card_json)
            .map_err(|_| ImproveError::EvalFailed("invalid indexed card JSON".into()))?;
        if card.case_id != record.case_id {
            return Err(ImproveError::EvalFailed(
                "indexed card case ID mismatch".into(),
            ));
        }
        if self.repo.is_some() && self.repo != card.repo_id.as_deref() {
            return Err(ImproveError::EvalFailed(
                "indexed card repository mismatch".into(),
            ));
        }
        Ok(card)
    }

    pub(crate) fn for_each(
        &self,
        mut visit: impl FnMut(CaseCard) -> Result<ControlFlow<()>, ImproveError>,
    ) -> Result<(), ImproveError> {
        let mut cursor: Option<CaseId> = None;
        loop {
            let page = self
                .source
                .list_searchable_cards_after(
                    cursor.as_ref(),
                    CARD_PAGE_SIZE,
                    self.rights,
                    self.repo,
                )
                .map_err(|_| ImproveError::EvalFailed("cannot list searchable cards".into()))?;
            let last = page.len() < CARD_PAGE_SIZE;
            for record in page {
                if let Some(prev) = &cursor
                    && record.case_id <= *prev
                {
                    return Err(ImproveError::EvalFailed(
                        "indexed card pagination order violation".into(),
                    ));
                }
                let next_cursor = record.case_id.clone();
                let card = self.decode(&record)?;
                cursor = Some(next_cursor);
                if !self.include_subagents && card.parent_session_id.is_some() {
                    continue;
                }
                if visit(card)?.is_break() {
                    return Ok(());
                }
            }
            if last {
                break;
            }
        }
        Ok(())
    }

    pub(crate) fn all(&self) -> Result<Vec<CaseCard>, ImproveError> {
        let mut cards = Vec::new();
        self.for_each(|card| {
            cards.push(card);
            Ok(ControlFlow::Continue(()))
        })?;
        Ok(cards)
    }

    pub(crate) fn evidence(&self, case_ids: &[CaseId]) -> Result<Vec<CaseCard>, ImproveError> {
        let ids = case_ids.iter().collect::<BTreeSet<_>>();
        let mut cards = Vec::with_capacity(ids.len());
        for id in ids {
            cards.push(self.one(id)?);
        }
        Ok(cards)
    }
}

/// Streams authorized searchable cards matching `filter` in deterministic `case_id ASC` order
/// using keyset pagination so callers can scan large archives with bounded card memory.
pub fn for_each_authorized_card(
    source: &dyn SearchableCardSource,
    filter: &ImproveFilter,
    visit: impl FnMut(CaseCard) -> Result<ControlFlow<()>, ImproveError>,
) -> Result<(), ImproveError> {
    filter.cards(source)?.for_each(visit)
}

/// Lists all authorized searchable cards matching `filter`, sorted deterministically by `case_id`.
pub fn authorized_cards(
    source: &dyn SearchableCardSource,
    filter: &ImproveFilter,
) -> Result<Vec<CaseCard>, ImproveError> {
    let mut cards = filter.cards(source)?.all()?;
    cards.sort_unstable_by(|a, b| a.case_id.cmp(&b.case_id));
    Ok(cards)
}
