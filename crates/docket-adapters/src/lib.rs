pub mod acp;
pub mod agy;
pub mod blobs;
pub mod claude;
pub mod codex;
pub mod copilot;
pub mod distiller;
mod evidence;
pub mod gemini_cli;
pub mod git_origin;
pub mod grok;
pub mod hash;
pub mod hermes;
mod jsonl_stream;
pub mod linker;
pub mod opencode;
pub mod packager;
pub mod pi;
pub mod plugin;
pub mod policy_rules;
pub mod sqlite_snapshot;
pub mod t3;
mod unique_keys;
pub mod zed;

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use docket_spec::{Actor, EventType, HexDigest64, SafeFilename, SafeRelPath, SpecError};
use thiserror::Error;

pub use acp::AcpAdapter;
pub use agy::AgyAdapter;
pub use blobs::{BLOB_THRESHOLD_BYTES, OffloadOutcome, PREVIEW_EDGE_CHARS, offload_event_content};
pub use claude::ClaudeAdapter;
pub use codex::{
    CodexAdapter, CodexThreadSummary, RolloutLimits, has_unsafe_repo_path, normalize_repo_id,
};
pub use copilot::CopilotAdapter;
pub use distiller::{CardDistiller, DeterministicCardDistiller, DistillInput};
pub use evidence::CheckObserver;
pub use gemini_cli::GeminiCliAdapter;
pub use git_origin::{
    CwdOriginScan, canonicalize_deepest_ancestor, collect_repo_ids_for_cwd, infer_repo_id_from_cwd,
    inspect_cwd_origins,
};
pub use grok::GrokAdapter;
pub use hermes::HermesAdapter;
pub use linker::{LinkedCase, find_heuristic_codex_match, link_sessions, make_case_id};
pub use opencode::OpenCodeAdapter;
pub use packager::{StageOptions, StagedCase, stage_case, validate_exclude_patterns};
pub use pi::PiAdapter;
pub use plugin::{PluginAdapter, PluginSandboxConfig, discover_plugin_adapters};
pub use policy_rules::{CompiledPolicyRules, PolicySessionTarget};
pub use sqlite_snapshot::{DEFAULT_BACKUP_MAX_BYTES, with_readonly_sqlite_snapshot};
pub use t3::T3Adapter;
pub use zed::ZedAdapter;

/// Maximum size of a single staged / CAS plaintext object (128 MiB, RFC-0002).
pub const DEFAULT_MAX_DECOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;
/// Chunk size used when splitting raw artifacts larger than [`DEFAULT_MAX_DECOMPRESSED_BYTES`].
pub const RAW_ARTIFACT_CHUNK_BYTES: usize = 64 * 1024 * 1024;
/// Maximum total raw artifact size supported across chunked CAS parts (1 GiB).
pub const DEFAULT_MAX_RAW_ARTIFACT_BYTES: u64 = 1024 * 1024 * 1024;
/// Maximum total decompressed byte stream parsed from a streaming JSONL rollout (1 GiB).
pub const DEFAULT_MAX_ROLLOUT_STREAM_BYTES: u64 = 1024 * 1024 * 1024;
/// Maximum cumulative extracted event memory (structs, metadata, content, reasoning, call spans) retained in memory per session (512 MiB).
pub const DEFAULT_MAX_EXTRACTED_EVENTS_BYTES: u64 = 512 * 1024 * 1024;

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
}

impl RawArtifactData {
    #[must_use]
    pub fn chunks(&self) -> &[Bytes] {
        match self {
            Self::Single(bytes) => std::slice::from_ref(bytes),
            Self::Chunked(parts) => parts.as_slice(),
        }
    }

    #[must_use]
    pub const fn as_single(&self) -> Option<&Bytes> {
        match self {
            Self::Single(bytes) => Some(bytes),
            Self::Chunked(_) => None,
        }
    }

    #[must_use]
    pub const fn is_chunked(&self) -> bool {
        matches!(self, Self::Chunked(_))
    }

    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.chunks().iter().fold(0u64, |acc, part| {
            acc.saturating_add(u64::try_from(part.len()).unwrap_or(u64::MAX))
        })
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
pub(crate) fn open_regular_source_file(path: &Path) -> io::Result<(File, u64)> {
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
pub(crate) fn has_reserved_part_suffix(name: &str) -> bool {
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
pub(crate) fn is_zstd_window_too_large(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::FileTooLarge
        || err
            .to_string()
            .to_ascii_lowercase()
            .contains("too much memory")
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
    pub fn total_bytes(&self) -> u64 {
        self.raw_data.total_bytes()
    }

    /// Validates per-object and total size bounds and expands the artifact into staged `raw/*` entries.
    pub fn staged_entries(&self) -> Result<Vec<(SafeRelPath, Bytes)>, AdapterError> {
        let raw_name = self.raw_filename.as_str();
        if has_reserved_part_suffix(raw_name) {
            return Err(AdapterError::MalformedRecord(
                "raw artifact filename cannot end with reserved .part-<digits> suffix".to_owned(),
            ));
        }
        let invalid_name =
            |_| AdapterError::MalformedRecord("invalid raw artifact filename".to_owned());
        match &self.raw_data {
            RawArtifactData::Single(bytes) => {
                if bytes.len() as u64 > DEFAULT_MAX_DECOMPRESSED_BYTES {
                    return Err(AdapterError::OversizedRecord(
                        "raw artifact exceeded the 128 MiB per-file staging limit".to_owned(),
                    ));
                }
                let rel = SafeRelPath::parse(format!("raw/{raw_name}")).map_err(invalid_name)?;
                Ok(vec![(rel, bytes.clone())])
            }
            RawArtifactData::Chunked(parts) => {
                if parts.is_empty() || parts.iter().any(Bytes::is_empty) {
                    return Err(AdapterError::MalformedRecord(
                        "chunked raw artifact must contain non-empty chunks".to_owned(),
                    ));
                }
                if parts.len() > 9999 {
                    return Err(AdapterError::OversizedRecord(
                        "chunked raw artifact exceeded maximum 9999 chunk limit".to_owned(),
                    ));
                }
                let mut total = 0u64;
                let mut entries = Vec::with_capacity(parts.len());
                for (index, part) in parts.iter().enumerate() {
                    let part_len = u64::try_from(part.len()).map_err(|_| {
                        AdapterError::OversizedRecord(
                            "raw artifact chunk exceeded the 128 MiB per-file staging limit"
                                .to_owned(),
                        )
                    })?;
                    if part_len > DEFAULT_MAX_DECOMPRESSED_BYTES {
                        return Err(AdapterError::OversizedRecord(
                            "raw artifact chunk exceeded the 128 MiB per-file staging limit"
                                .to_owned(),
                        ));
                    }
                    total = total.checked_add(part_len).ok_or_else(|| {
                        AdapterError::OversizedRecord(
                            "raw artifact exceeded the 1 GiB total raw artifact limit".to_owned(),
                        )
                    })?;
                    if total > DEFAULT_MAX_RAW_ARTIFACT_BYTES {
                        return Err(AdapterError::OversizedRecord(
                            "raw artifact exceeded the 1 GiB total raw artifact limit".to_owned(),
                        ));
                    }
                    let rel = SafeRelPath::parse(format!("raw/{raw_name}.part-{:04}", index + 1))
                        .map_err(invalid_name)?;
                    entries.push((rel, part.clone()));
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

fn outcome_from_events(events: &[RawAdapterEvent]) -> String {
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

fn numeric_exit_code(value: &serde_json::Value) -> Option<i32> {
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
}
