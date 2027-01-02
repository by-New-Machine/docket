pub mod blobs;
pub mod distiller;
pub mod evidence;
pub mod git_origin;
pub mod hash;
pub mod jsonl_stream;
pub mod linker;
pub mod packager;
pub mod plugin;
pub mod policy_rules;
mod repo_id;
pub mod spool;
pub mod sqlite_snapshot;
pub mod unique_keys;

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use docket_spec::{Actor, EventType, HexDigest64, SafeFilename, SafeRelPath, SpecError};
use thiserror::Error;

pub use blobs::{BLOB_THRESHOLD_BYTES, OffloadOutcome, PREVIEW_EDGE_CHARS, offload_event_content};
pub use distiller::{CardDistiller, DeterministicCardDistiller, DistillInput};
pub use evidence::CheckObserver;
pub use git_origin::{
    CwdOriginScan, canonicalize_deepest_ancestor, collect_repo_ids_for_cwd, infer_repo_id_from_cwd,
    inspect_cwd_origins,
};
pub use linker::{LinkedCase, find_heuristic_codex_match, link_sessions, make_case_id};
pub use packager::{StageOptions, StagedCase, stage_case, validate_exclude_patterns};
pub use plugin::{PluginAdapter, PluginSandboxConfig, discover_plugin_adapters};
pub use policy_rules::{CompiledPolicyRules, PolicySessionTarget};
pub use repo_id::{has_unsafe_repo_path, normalize_repo_id};
pub use spool::{SpoolArtifact, SpoolChunkMeta, SpoolReader, SpoolWriter};
pub use sqlite_snapshot::{
    DEFAULT_BACKUP_MAX_BYTES, SharedSqliteSnapshot, with_readonly_sqlite_snapshot,
};

/// Maximum size of a single staged / CAS plaintext object (128 MiB, RFC-0002).
pub const DEFAULT_MAX_DECOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;
/// Chunk size used when splitting raw artifacts larger than [`DEFAULT_MAX_DECOMPRESSED_BYTES`].
pub const RAW_ARTIFACT_CHUNK_BYTES: usize = 64 * 1024 * 1024;
/// Maximum total raw artifact size supported across chunked CAS parts (64 GiB).
pub const DEFAULT_MAX_RAW_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024 * 1024;
/// Maximum total decompressed byte stream parsed from a streaming JSONL rollout (64 GiB).
pub const DEFAULT_MAX_ROLLOUT_STREAM_BYTES: u64 = 64 * 1024 * 1024 * 1024;
/// Maximum cumulative extracted event memory (structs, metadata, content, reasoning, call spans) retained in memory per session (512 MiB).
pub const DEFAULT_MAX_EXTRACTED_EVENTS_BYTES: u64 = 512 * 1024 * 1024;

/// Bounded memory and size limits for reading and streaming rollout and JSONL session files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RolloutLimits {
    /// Files up to this raw size stay a single CAS object; larger files split into chunks.
    pub single_object_bytes: u64,
    /// Size of each chunk when splitting raw files larger than `single_object_bytes`.
    pub chunk_bytes: usize,
    /// Maximum total raw rollout file size accepted (compressed size for `.jsonl.zst`).
    pub max_raw_bytes: u64,
    /// Maximum total decompressed JSONL bytes streamed while extracting events.
    pub max_stream_bytes: u64,
    /// Maximum size of a single JSONL line before rejecting without allocating unbounded memory.
    pub max_line_bytes: usize,
    /// Maximum cumulative extracted event memory (structs, metadata, content, reasoning, call spans) retained per session.
    pub max_extracted_events_bytes: u64,
}

impl Default for RolloutLimits {
    fn default() -> Self {
        Self {
            single_object_bytes: DEFAULT_MAX_DECOMPRESSED_BYTES,
            chunk_bytes: RAW_ARTIFACT_CHUNK_BYTES,
            max_raw_bytes: DEFAULT_MAX_RAW_ARTIFACT_BYTES,
            max_stream_bytes: DEFAULT_MAX_ROLLOUT_STREAM_BYTES,
            max_line_bytes: usize::try_from(DEFAULT_MAX_DECOMPRESSED_BYTES).unwrap_or(usize::MAX),
            max_extracted_events_bytes: DEFAULT_MAX_EXTRACTED_EVENTS_BYTES,
        }
    }
}

/// Summary metadata for a Codex thread used when heuristically linking sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodexThreadSummary {
    pub id: String,
    pub rollout_path: String,
    pub cwd: String,
    pub title: String,
    pub git_origin_url: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub first_user_message: String,
}

#[derive(Debug, Error)]
pub enum AdapterError {
    #[error("session not found: {0}")]
    NotFound(String),

    #[error("read-only source failure: {0}")]
    SourceIo(String),

    #[error("malformed source record: {0}")]
    MalformedRecord(String),

    #[error("source record exceeds size limit: {0}")]
    OversizedRecord(String),

    #[error(
        "plugin sandbox unavailable: required operating system isolation could not be established"
    )]
    PluginSandboxUnavailable,

    #[error(
        "plugin executable or input refused: check the local file, permissions, size and protected paths"
    )]
    PluginInputRejected,

    #[error("external adapter protocol error: {0}")]
    PluginProtocol(String),

    #[error("invalid archive policy: {0}")]
    InvalidPolicy(String),

    #[error("collection refused by exclude_paths: {0}")]
    ExcludedPath(String),

    #[error(transparent)]
    Pseudonym(#[from] docket_redact::PseudonymError),

    #[error(transparent)]
    Spec(#[from] SpecError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredSession {
    pub source: String,
    pub native_id: String,
    pub title: String,
    pub cwd: Option<PathBuf>,
    pub repo_id: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawArtifactData {
    Single(Bytes),
    Chunked(Vec<Bytes>),
    Spool(SpoolArtifact),
}

impl RawArtifactData {
    /// Returns in-memory chunks for `Single` and `Chunked`. Returns an empty slice for `Spool`;
    /// use [`Self::chunk_count`], [`Self::for_each_chunk`], or [`SpoolArtifact::open_chunk`] for
    /// disk-spooled artifacts.
    #[must_use]
    pub fn chunks(&self) -> &[Bytes] {
        match self {
            Self::Single(bytes) => std::slice::from_ref(bytes),
            Self::Chunked(parts) => parts.as_slice(),
            Self::Spool(_) => &[],
        }
    }

    /// Number of staged parts (`1` for `Single`, part count for `Chunked` and `Spool`).
    #[must_use]
    pub fn chunk_count(&self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Chunked(parts) => parts.len(),
            Self::Spool(spool) => spool.len(),
        }
    }

    #[must_use]
    pub const fn as_single(&self) -> Option<&Bytes> {
        match self {
            Self::Single(bytes) => Some(bytes),
            Self::Chunked(_) | Self::Spool(_) => None,
        }
    }

    #[must_use]
    pub const fn as_spool(&self) -> Option<&SpoolArtifact> {
        match self {
            Self::Spool(spool) => Some(spool),
            Self::Single(_) | Self::Chunked(_) => None,
        }
    }

    #[must_use]
    pub const fn is_chunked(&self) -> bool {
        matches!(self, Self::Chunked(_) | Self::Spool(_))
    }

    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        match self {
            Self::Single(bytes) => u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            Self::Chunked(parts) => parts.iter().fold(0u64, |acc, part| {
                acc.saturating_add(u64::try_from(part.len()).unwrap_or(u64::MAX))
            }),
            Self::Spool(spool) => spool.total_bytes(),
        }
    }

    /// Streams each chunk in order without buffering the entire artifact in memory.
    pub fn for_each_chunk(
        &self,
        mut on_chunk: impl FnMut(usize, &[u8]) -> Result<(), AdapterError>,
    ) -> Result<(), AdapterError> {
        match self {
            Self::Single(bytes) => on_chunk(0, bytes),
            Self::Chunked(parts) => {
                for (idx, part) in parts.iter().enumerate() {
                    on_chunk(idx, part)?;
                }
                Ok(())
            }
            Self::Spool(spool) => spool.for_each_chunk(on_chunk),
        }
    }

    /// Reads all bytes into a contiguous `Vec<u8>`. Intended for small tests and checks.
    pub fn read_all_bytes(&self) -> Result<Vec<u8>, AdapterError> {
        match self {
            Self::Single(bytes) => Ok(bytes.to_vec()),
            Self::Chunked(parts) => {
                let cap = usize::try_from(self.total_bytes()).map_err(|_| {
                    AdapterError::OversizedRecord(
                        "chunked artifact exceeds addressable memory".to_owned(),
                    )
                })?;
                let mut out = Vec::with_capacity(cap);
                for part in parts {
                    out.extend_from_slice(part);
                }
                Ok(out)
            }
            Self::Spool(spool) => spool.read_all_bytes(),
        }
    }
}

impl From<Bytes> for RawArtifactData {
    fn from(bytes: Bytes) -> Self {
        Self::Single(bytes)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawArtifactPayload {
    pub artifact_id: String,
    pub source: String,
    pub storage_kind: String,
    pub source_path: PathBuf,
    pub raw_filename: SafeFilename,
    pub raw_data: RawArtifactData,
    pub raw_sha256: HexDigest64,
}

/// Opens a read-only local source file while rejecting symlinks, FIFOs, devices, and TOCTOU swaps.
pub fn open_regular_source_file(path: &Path) -> io::Result<(File, u64)> {
    let before = fs::symlink_metadata(path)?;
    if before.file_type().is_symlink() || !before.is_file() {
        return Err(io::Error::other(
            "refusing symlink or non-regular source file",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0020_0000);
    }
    let file = opts.open(path)?;
    let opened = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (before.dev(), before.ino()) != (opened.dev(), opened.ino()) {
            return Err(io::Error::other("source file changed while opening"));
        }
    }
    if opened.file_type().is_symlink() || !opened.is_file() {
        return Err(io::Error::other(
            "refusing symlink or non-regular source file",
        ));
    }
    Ok((file, before.len().max(opened.len())))
}

/// Returns true if a filename ends with the reserved chunk suffix `.part-<digits>` (ASCII case-insensitive).
#[must_use]
pub fn has_reserved_part_suffix(name: &str) -> bool {
    let Some((_, suffix)) = name.rsplit_once('.') else {
        return false;
    };
    let Some(rest) = suffix.strip_prefix("part-").or_else(|| {
        suffix
            .get(..5)
            .filter(|p| p.eq_ignore_ascii_case("part-"))
            .and_then(|_| suffix.get(5..))
    }) else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
}

/// Returns true if a zstd `io::Error` indicates the frame exceeded the configured memory window cap.
#[must_use]
pub fn is_zstd_window_too_large(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::FileTooLarge
        || err
            .to_string()
            .to_ascii_lowercase()
            .contains("too much memory")
}

fn validate_chunked_paths(
    raw_name: &str,
    sizes: impl Iterator<Item = u64>,
    count: usize,
) -> Result<Vec<SafeRelPath>, AdapterError> {
    if count == 0 {
        return Err(AdapterError::MalformedRecord(
            "chunked raw artifact must contain non-empty chunks".to_owned(),
        ));
    }
    if count > 9999 {
        return Err(AdapterError::OversizedRecord(
            "chunked raw artifact exceeded maximum 9999 chunk limit".to_owned(),
        ));
    }
    let invalid_name =
        |_| AdapterError::MalformedRecord("invalid raw artifact filename".to_owned());
    let mut total = 0u64;
    let mut paths = Vec::with_capacity(count);
    for (index, part_len) in sizes.enumerate() {
        if part_len == 0 {
            return Err(AdapterError::MalformedRecord(
                "chunked raw artifact must contain non-empty chunks".to_owned(),
            ));
        }
        if part_len > DEFAULT_MAX_DECOMPRESSED_BYTES {
            return Err(AdapterError::OversizedRecord(
                "raw artifact chunk exceeded the 128 MiB per-file staging limit".to_owned(),
            ));
        }
        total = total.checked_add(part_len).ok_or_else(|| {
            AdapterError::OversizedRecord(
                "raw artifact exceeded the 64 GiB total raw artifact limit".to_owned(),
            )
        })?;
        if total > DEFAULT_MAX_RAW_ARTIFACT_BYTES {
            return Err(AdapterError::OversizedRecord(
                "raw artifact exceeded the 64 GiB total raw artifact limit".to_owned(),
            ));
        }
        paths.push(
            SafeRelPath::parse(format!("raw/{raw_name}.part-{:04}", index + 1))
                .map_err(invalid_name)?,
        );
    }
    Ok(paths)
}

impl RawArtifactPayload {
    #[must_use]
    pub const fn raw_bytes(&self) -> Option<&Bytes> {
        self.raw_data.as_single()
    }

    #[must_use]
    pub fn chunks(&self) -> &[Bytes] {
        self.raw_data.chunks()
    }

    #[must_use]
    pub fn chunk_count(&self) -> usize {
        self.raw_data.chunk_count()
    }

    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.raw_data.total_bytes()
    }

    /// Validates per-object and total size bounds and returns the staged `raw/*` relative paths
    /// without loading spooled chunk bytes into memory.
    pub fn staged_paths(&self) -> Result<Vec<SafeRelPath>, AdapterError> {
        let raw_name = self.raw_filename.as_str();
        if has_reserved_part_suffix(raw_name) {
            return Err(AdapterError::MalformedRecord(
                "raw artifact filename cannot end with reserved .part-<digits> suffix".to_owned(),
            ));
        }
        match &self.raw_data {
            RawArtifactData::Single(bytes) => {
                if bytes.len() as u64 > DEFAULT_MAX_DECOMPRESSED_BYTES {
                    return Err(AdapterError::OversizedRecord(
                        "raw artifact exceeded the 128 MiB per-file staging limit".to_owned(),
                    ));
                }
                Ok(vec![
                    SafeRelPath::parse(format!("raw/{raw_name}")).map_err(|_| {
                        AdapterError::MalformedRecord("invalid raw artifact filename".to_owned())
                    })?,
                ])
            }
            RawArtifactData::Chunked(parts) => {
                let sizes = parts
                    .iter()
                    .map(|p| u64::try_from(p.len()).unwrap_or(u64::MAX));
                validate_chunked_paths(raw_name, sizes, parts.len())
            }
            RawArtifactData::Spool(spool) => {
                let chunks = spool.chunks_meta();
                let sizes = chunks.iter().map(|c| c.size_bytes);
                validate_chunked_paths(raw_name, sizes, chunks.len())
            }
        }
    }

    /// Validates per-object and total size bounds and expands the artifact into staged `raw/*` entries.
    pub fn staged_entries(&self) -> Result<Vec<(SafeRelPath, Bytes)>, AdapterError> {
        let paths = self.staged_paths()?;
        match &self.raw_data {
            RawArtifactData::Single(bytes) => Ok(paths.into_iter().zip([bytes.clone()]).collect()),
            RawArtifactData::Chunked(parts) => {
                Ok(paths.into_iter().zip(parts.iter().cloned()).collect())
            }
            RawArtifactData::Spool(spool) => {
                let mut entries = Vec::with_capacity(paths.len());
                for (idx, rel) in paths.into_iter().enumerate() {
                    entries.push((rel, spool.read_chunk(idx)?));
                }
                Ok(entries)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawAdapterEvent {
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub ts: String,
    pub source: String,
    pub actor: Actor,
    pub event_type: EventType,
    pub tool_name: Option<String>,
    pub exit_code: Option<i32>,
    pub check_basis: docket_spec::CheckBasis,
    pub tokens: Option<u64>,
    pub duration_ms: Option<u64>,
    pub raw_content: String,
    pub reasoning: Option<String>,
}

#[must_use]
pub fn outcome_from_events(events: &[RawAdapterEvent]) -> String {
    for event in events.iter().rev() {
        if event.event_type == EventType::Error || event.exit_code.is_some_and(|code| code != 0) {
            return "failed".to_owned();
        }
        if (event.event_type == EventType::ToolResult && event.exit_code == Some(0))
            || (event.actor == Actor::Assistant
                && event.event_type == EventType::Message
                && !event.raw_content.trim().is_empty())
        {
            break;
        }
    }
    "success".to_owned()
}

#[must_use]
pub fn numeric_exit_code(value: &serde_json::Value) -> Option<i32> {
    value.as_i64().and_then(|code| i32::try_from(code).ok())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceSession {
    pub source: String,
    pub native_id: String,
    pub title: String,
    pub cwd: Option<PathBuf>,
    pub repo_id: Option<String>,
    pub branch: Option<String>,
    pub base_commit: Option<String>,
    pub final_commit: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub models: Vec<String>,
    pub linked_native_ids: Vec<(String, String)>,
    pub parent_session_id: Option<String>,
    pub first_user_text: String,
    pub outcome: String,
    pub outcome_origin: docket_spec::OutcomeOrigin,
    pub raw_artifact: RawArtifactPayload,
    pub extra_raw_artifacts: Vec<RawArtifactPayload>,
    pub events: Vec<RawAdapterEvent>,
}

impl SourceSession {
    /// Iterates over the primary raw artifact followed by any companion raw artifacts.
    pub fn all_raw_artifacts(&self) -> impl Iterator<Item = &RawArtifactPayload> {
        std::iter::once(&self.raw_artifact).chain(self.extra_raw_artifacts.iter())
    }
}

pub trait SourceAdapter: Send + Sync {
    fn source_name(&self) -> &str;

    fn discover(&self) -> Result<Vec<DiscoveredSession>, AdapterError>;

    fn load_session(&self, native_id: &str) -> Result<SourceSession, AdapterError>;

    fn native_delete_command(&self, _native_id: &str) -> Option<String> {
        None
    }

    /// Optional batch handle holding shared read-only state (such as a single SQLite snapshot
    /// or directory path index) across a `discover()` + N `load_session()` sync pass.
    fn prepare_batch(&self) -> Result<Option<Box<dyn SourceAdapter>>, AdapterError> {
        Ok(None)
    }
}
