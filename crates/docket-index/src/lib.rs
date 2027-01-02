pub mod cache;
pub mod directory;
mod publication;
pub mod schema;
pub mod sqlite;

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use docket_spec::{
    Actor, ArtifactState, Blake3Digest, CaseCard, CaseId, CaseManifest, Classification, DataRights,
    EventSpan, EventType, HexDigest64, LinkConfidence, RevisionNumber, SafeRelPath, SnapshotId,
    SpecError, TransitionGuards,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use cache::{DEFAULT_CACHE_MAX_BYTES, SecureCache};
pub use publication::PublicationLock;
pub use sqlite::{
    ArchiveClassificationStats, EvidenceRevision, IndexChangeToken, IndexStats,
    IndexedArtifactRecord, IndexedRevisionSummary, LatestArtifactWatermark, MigrationState,
    ReadOnlySqliteIndex, RebuiltCasePolicy, RebuiltRevisionInput, RebuiltVerification, SqliteIndex,
    build_sanitized_excerpt,
};

/// Maximum number of sanitized events indexed per case in `events_fts`.
pub const MAX_INDEXED_EVENTS_PER_CASE: usize = 500;
/// Maximum Unicode scalar values indexed from a single sanitized event body.
pub const MAX_INDEXED_EVENT_CHARS: usize = 4_096;
/// Maximum Unicode scalar values indexed from a single event `tool_name`.
pub const MAX_INDEXED_TOOL_NAME_CHARS: usize = 256;
/// Maximum cumulative UTF-8 bytes indexed per case in `events_fts`.
pub const MAX_INDEXED_EVENT_BYTES_PER_CASE: usize = 256 * 1024;
/// Maximum UTF-8 byte length accepted for an FTS5 search query string.
pub const MAX_FTS_QUERY_BYTES: usize = 4_096;
/// Maximum unique search terms accepted in an FTS5 query.
pub const MAX_FTS_QUERY_TERMS: usize = 64;
/// Maximum pagination offset for event-level FTS5 queries.
pub const MAX_EVENT_SEARCH_OFFSET: u32 = 10_000;

#[derive(Debug, Error)]
pub enum IndexError {
    #[error("index opened in read-only mode")]
    ReadOnly,

    #[error("case or revision not found: {0}")]
    NotFound(String),

    #[error("immutable revision violation: {0}")]
    ImmutableRevision(String),

    #[error("storage error: {0}")]
    Storage(String),

    #[error(transparent)]
    Spec(#[from] SpecError),
}

impl From<std::io::Error> for IndexError {
    fn from(error: std::io::Error) -> Self {
        Self::Storage(error.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct SearchQuery {
    pub query: String,
    pub repo_id: Option<String>,
    pub outcome: Option<String>,
    pub error_tag: Option<String>,
    pub date_from: Option<String>,
    pub date_to: Option<String>,
    pub limit: u32,
    #[serde(default)]
    pub offset: u32,
}

impl Default for SearchQuery {
    fn default() -> Self {
        Self {
            query: String::new(),
            repo_id: None,
            outcome: None,
            error_tag: None,
            date_from: None,
            date_to: None,
            limit: 20,
            offset: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    pub case_id: CaseId,
    pub revision: RevisionNumber,
    pub title: String,
    pub repo_id: Option<String>,
    pub outcome: String,
    pub link_confidence: LinkConfidence,
    pub error_tags: Vec<String>,
    pub snippet: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct EventSearchQuery {
    pub query: String,
    pub case_id: Option<CaseId>,
    pub repo_id: Option<String>,
    pub actor: Option<Actor>,
    pub event_type: Option<EventType>,
    pub tool_name: Option<String>,
    pub limit: u32,
    #[serde(default)]
    pub offset: u32,
}

impl Default for EventSearchQuery {
    fn default() -> Self {
        Self {
            query: String::new(),
            case_id: None,
            repo_id: None,
            actor: None,
            event_type: None,
            tool_name: None,
            limit: 20,
            offset: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventSearchHit {
    pub case_id: CaseId,
    pub revision: RevisionNumber,
    pub seq: NonZeroU64,
    pub actor: Actor,
    pub event_type: EventType,
    pub tool_name: Option<String>,
    pub snippet: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedEventInput {
    pub seq: NonZeroU64,
    pub actor: Actor,
    pub event_type: EventType,
    pub tool_name: Option<String>,
    pub content: String,
}

impl From<&EventSpan> for IndexedEventInput {
    fn from(span: &EventSpan) -> Self {
        Self {
            seq: span.seq,
            actor: span.actor,
            event_type: span.event_type,
            tool_name: span.tool_name.clone(),
            content: span.content.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedCaseSummary {
    pub case_id: CaseId,
    pub latest_revision: RevisionNumber,
    pub latest_verified_revision: Option<u32>,
    pub state: ArtifactState,
    pub allow_export: bool,
    pub benchmark_candidate: bool,
    pub parent_session_id: Option<String>,
    pub classification: Classification,
    pub link_confidence: LinkConfidence,
    pub repo_id: Option<String>,
    pub outcome: String,
    pub title: String,
    pub updated_at: String,
}

pub type CaseSummary = IndexedCaseSummary;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedRevisionRecord {
    pub case_id: CaseId,
    pub revision: RevisionNumber,
    /// Current policy for access to this revision, including later restrictions.
    pub classification: Classification,
    /// Staged manifest policy, or the last recorded classification for a legacy row.
    pub original_classification: Classification,
    pub state: ArtifactState,
    pub allow_export: bool,
    pub link_confidence: LinkConfidence,
    pub snapshot_id: Option<SnapshotId>,
    pub manifest_sha256: HexDigest64,
    pub verified_at: Option<String>,
    pub sanitized_objects: BTreeMap<SafeRelPath, Blake3Digest>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistilledRevisionWrite {
    pub manifest: CaseManifest,
    pub manifest_sha256: HexDigest64,
    pub card: CaseCard,
    pub sanitized_excerpt: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchableCardRecord {
    pub case_id: CaseId,
    pub card_json: String,
}

/// Each lookup checks the case and all its revisions in the same snapshot as the card.
pub trait SearchableCardSource {
    fn list_searchable_cards(
        &self,
        allowed_rights: Option<&[DataRights]>,
        repo_id: Option<&str>,
    ) -> Result<Vec<SearchableCardRecord>, IndexError>;

    fn get_searchable_card(
        &self,
        case_id: &CaseId,
        allowed_rights: Option<&[DataRights]>,
    ) -> Result<Option<SearchableCardRecord>, IndexError>;

    /// O(1) single-case lookup with optional repository filter enforced against the index.
    ///
    /// Default implementation delegates to [`Self::get_searchable_card`] when `repo_id` is
    /// `None`, or filters [`Self::list_searchable_cards`] when `repo_id` is `Some`.
    fn get_searchable_card_for_repo(
        &self,
        case_id: &CaseId,
        allowed_rights: Option<&[DataRights]>,
        repo_id: Option<&str>,
    ) -> Result<Option<SearchableCardRecord>, IndexError> {
        if repo_id.is_none() {
            self.get_searchable_card(case_id, allowed_rights)
        } else {
            Ok(self
                .list_searchable_cards(allowed_rights, repo_id)?
                .into_iter()
                .find(|record| &record.case_id == case_id))
        }
    }

    /// Keyset-paginated scan of searchable cards ordered deterministically by `case_id ASC`.
    ///
    /// `limit` is clamped to `1..=5_000`.
    fn list_searchable_cards_after(
        &self,
        after: Option<&CaseId>,
        limit: usize,
        allowed_rights: Option<&[DataRights]>,
        repo_id: Option<&str>,
    ) -> Result<Vec<SearchableCardRecord>, IndexError> {
        let clamped = limit.clamp(1, 5_000);
        let mut cards = self.list_searchable_cards(allowed_rights, repo_id)?;
        cards.sort_unstable_by(|a, b| a.case_id.cmp(&b.case_id));
        Ok(cards
            .into_iter()
            .filter(|record| after.is_none_or(|cursor| record.case_id > *cursor))
            .take(clamped)
            .collect())
    }
}

pub trait IndexReader: Send + Sync {
    /// Mutable backends can keep writers out between final authorization and publication.
    fn lock_publication(&self) -> Result<Option<PublicationLock>, IndexError> {
        Ok(None)
    }

    fn search_fts(&self, query: &SearchQuery) -> Result<Vec<SearchHit>, IndexError>;

    fn search_events(&self, query: &EventSearchQuery) -> Result<Vec<EventSearchHit>, IndexError>;

    fn get_case(&self, case_id: &CaseId) -> Result<Option<IndexedCaseSummary>, IndexError>;

    fn get_revision(
        &self,
        case_id: &CaseId,
        revision: Option<RevisionNumber>,
    ) -> Result<Option<IndexedRevisionRecord>, IndexError>;
}

pub trait IndexWriter: IndexReader {
    fn record_distilled_revision(
        &self,
        write: &DistilledRevisionWrite,
    ) -> Result<Classification, IndexError>;

    fn ratchet_classification(
        &self,
        case_id: &CaseId,
        incoming: Classification,
    ) -> Result<Classification, IndexError>;

    fn transition_revision_state(
        &self,
        case_id: &CaseId,
        revision: RevisionNumber,
        target: ArtifactState,
        guards: TransitionGuards,
    ) -> Result<(), IndexError>;
}
