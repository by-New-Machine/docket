mod events;
mod queries;

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use docket_spec::{Actor, SafeFilename};
use serde::Serialize;

use self::events::{build_events, derive_outcome};
use self::queries::{
    discover_sessions, load_session_rows, resolve_cwd, resolve_repo_id, resolve_title,
};
use docket_pipeline::hash::{safe_id_part, sha256_digest, truncate_chars};
use docket_pipeline::sqlite_snapshot::{
    DEFAULT_BACKUP_MAX_BYTES, SharedSqliteSnapshot, with_readonly_sqlite_snapshot,
};
use docket_pipeline::{
    AdapterError, DEFAULT_MAX_DECOMPRESSED_BYTES, DiscoveredSession, RawArtifactData,
    RawArtifactPayload, SourceAdapter, SourceSession,
};

const SOURCE: &str = "hermes";

#[derive(Debug, Clone)]
pub struct HermesAdapter {
    db_path: PathBuf,
    backup_max_bytes: u64,
    max_export_bytes: u64,
}

impl HermesAdapter {
    #[must_use]
    pub fn new(db_path: PathBuf) -> Self {
        Self {
            db_path,
            backup_max_bytes: DEFAULT_BACKUP_MAX_BYTES,
            max_export_bytes: DEFAULT_MAX_DECOMPRESSED_BYTES,
        }
    }

    #[must_use]
    pub const fn with_backup_max_bytes(mut self, max_bytes: u64) -> Self {
        self.backup_max_bytes = max_bytes;
        self
    }

    #[must_use]
    pub const fn with_max_export_bytes(mut self, max_bytes: u64) -> Self {
        self.max_export_bytes = max_bytes;
        self
    }

    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn effective_export_limit(&self) -> u64 {
        self.max_export_bytes.min(DEFAULT_MAX_DECOMPRESSED_BYTES)
    }

    fn ensure_regular_db_path(&self) -> Result<(), AdapterError> {
        let meta = std::fs::symlink_metadata(&self.db_path)
            .map_err(|e| AdapterError::SourceIo(format!("Hermes database unreadable: {e}")))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(AdapterError::SourceIo(
                "refusing symlink or non-regular Hermes database".to_owned(),
            ));
        }
        Ok(())
    }
}

// Fields are kept in deterministic alphabetical order for canonical streaming JSON export.
#[derive(Debug, Serialize)]
struct HermesSessionRow {
    cache_read_tokens: Option<u64>,
    cache_write_tokens: Option<u64>,
    cwd: Option<String>,
    display_name: Option<String>,
    end_reason: Option<String>,
    ended_at: String,
    git_repo_root: Option<String>,
    id: String,
    input_tokens: Option<u64>,
    last_activity_at: String,
    model: Option<String>,
    output_tokens: Option<u64>,
    parent_session_id: Option<String>,
    reasoning_tokens: Option<u64>,
    source: Option<String>,
    started_at: String,
    title: Option<String>,
}

// Fields are kept in deterministic alphabetical order for canonical streaming JSON export.
#[derive(Debug, Serialize)]
struct HermesMessageRow {
    active: Option<i64>,
    compressed_summary: Option<i64>,
    content: String,
    finish_reason: Option<String>,
    id: i64,
    reasoning: Option<String>,
    reasoning_content: Option<String>,
    role: String,
    session_id: String,
    timestamp: String,
    token_count: Option<u64>,
    tool_call_id: Option<String>,
    tool_calls: Option<String>,
    tool_name: Option<String>,
}

struct LoadedHermes {
    session: HermesSessionRow,
    messages: Vec<HermesMessageRow>,
}

#[derive(Serialize)]
struct HermesExport<'a> {
    messages: &'a [HermesMessageRow],
    schema: &'static str,
    session: &'a HermesSessionRow,
}

struct BoundedWriter {
    bytes: Vec<u8>,
    limit: u64,
}

impl BoundedWriter {
    const fn new(limit: u64) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
        }
    }

    fn finish(self) -> Bytes {
        Bytes::from(self.bytes)
    }
}

impl Write for BoundedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = u64::try_from(self.bytes.len())
            .unwrap_or(u64::MAX)
            .saturating_add(u64::try_from(buf.len()).unwrap_or(u64::MAX));
        if next > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "Hermes session export exceeds size limit",
            ));
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.filter(|s| !s.trim().is_empty())
}

fn build_raw_artifact(
    db_path: &Path,
    loaded: &LoadedHermes,
    max_export_bytes: u64,
) -> Result<RawArtifactPayload, AdapterError> {
    let export = HermesExport {
        messages: &loaded.messages,
        schema: "hermes_export_v0.1",
        session: &loaded.session,
    };
    let mut writer = BoundedWriter::new(max_export_bytes);
    serde_json::to_writer_pretty(&mut writer, &export).map_err(|e| {
        if e.io_error_kind() == Some(io::ErrorKind::FileTooLarge) {
            AdapterError::OversizedRecord(format!(
                "Hermes session export exceeds {max_export_bytes} byte limit"
            ))
        } else {
            AdapterError::MalformedRecord("cannot encode Hermes export".to_owned())
        }
    })?;
    writer.write_all(b"\n").map_err(|e| {
        if e.kind() == io::ErrorKind::FileTooLarge {
            AdapterError::OversizedRecord(format!(
                "Hermes session export exceeds {max_export_bytes} byte limit"
            ))
        } else {
            AdapterError::MalformedRecord("cannot encode Hermes export".to_owned())
        }
    })?;
    let raw_bytes = writer.finish();
    let raw_sha256 = sha256_digest(&raw_bytes)?;
    let raw_filename =
        SafeFilename::parse(format!("hermes_{}.json", safe_id_part(&loaded.session.id)))?;
    Ok(RawArtifactPayload {
        artifact_id: format!("{SOURCE}:{}", loaded.session.id),
        source: SOURCE.to_owned(),
        storage_kind: "sqlite_export".to_owned(),
        source_path: db_path.to_path_buf(),
        raw_filename,
        raw_data: RawArtifactData::Single(raw_bytes),
        raw_sha256,
    })
}

fn build_hermes_session(
    db_path: &Path,
    loaded: LoadedHermes,
    max_export_bytes: u64,
) -> Result<SourceSession, AdapterError> {
    let events = build_events(&loaded)?;
    let raw_artifact = build_raw_artifact(db_path, &loaded, max_export_bytes)?;

    let first_user_text = events
        .iter()
        .find(|e| e.actor == Actor::User && !e.raw_content.is_empty())
        .map_or_else(String::new, |e| e.raw_content.clone());
    let first_user_snippet =
        (!first_user_text.trim().is_empty()).then(|| truncate_chars(first_user_text.trim(), 160));
    let title = resolve_title(&loaded.session, first_user_snippet.as_deref());

    let created_at = non_empty(Some(&loaded.session.started_at))
        .or_else(|| events.iter().find_map(|e| non_empty(Some(e.ts.as_str()))))
        .unwrap_or_default()
        .to_owned();
    let updated_at = non_empty(Some(&loaded.session.last_activity_at))
        .or_else(|| non_empty(Some(&loaded.session.ended_at)))
        .or_else(|| {
            events
                .iter()
                .rev()
                .find_map(|e| non_empty(Some(e.ts.as_str())))
        })
        .or_else(|| non_empty(Some(&created_at)))
        .unwrap_or_default()
        .to_owned();

    let cwd = resolve_cwd(&loaded.session);
    let repo_id = resolve_repo_id(&loaded.session);
    let models = non_empty(loaded.session.model.as_deref())
        .map(str::to_owned)
        .into_iter()
        .collect();
    let parent_raw = non_empty(loaded.session.parent_session_id.as_deref());
    let parent_session_id = parent_raw.map(|id| format!("{SOURCE}:{id}"));
    let linked_native_ids = parent_raw
        .map(|id| (SOURCE.to_owned(), id.to_owned()))
        .into_iter()
        .collect();
    let (outcome, outcome_origin) = derive_outcome(loaded.session.end_reason.as_deref(), &events);

    Ok(SourceSession {
        source: SOURCE.to_owned(),
        native_id: loaded.session.id,
        title,
        cwd,
        repo_id,
        branch: None,
        base_commit: None,
        final_commit: None,
        created_at,
        updated_at,
        models,
        linked_native_ids,
        parent_session_id,
        first_user_text,
        outcome,
        outcome_origin,
        raw_artifact,
        extra_raw_artifacts: Vec::new(),
        events,
    })
}

struct HermesBatchAdapter {
    db_path: PathBuf,
    max_export_bytes: u64,
    snapshot: Arc<SharedSqliteSnapshot>,
}

impl SourceAdapter for HermesBatchAdapter {
    fn source_name(&self) -> &'static str {
        SOURCE
    }

    fn discover(&self) -> Result<Vec<DiscoveredSession>, AdapterError> {
        self.snapshot
            .with_conn(|conn| discover_sessions(conn, self.max_export_bytes))
    }

    fn load_session(&self, native_id: &str) -> Result<SourceSession, AdapterError> {
        let loaded = self
            .snapshot
            .with_conn(|conn| load_session_rows(conn, native_id, self.max_export_bytes))?;
        build_hermes_session(&self.db_path, loaded, self.max_export_bytes)
    }
}

impl SourceAdapter for HermesAdapter {
    fn source_name(&self) -> &'static str {
        SOURCE
    }

    fn discover(&self) -> Result<Vec<DiscoveredSession>, AdapterError> {
        self.ensure_regular_db_path()?;
        let max_export_bytes = self.effective_export_limit();
        with_readonly_sqlite_snapshot(&self.db_path, self.backup_max_bytes, |conn| {
            discover_sessions(conn, max_export_bytes)
        })
    }

    fn load_session(&self, native_id: &str) -> Result<SourceSession, AdapterError> {
        self.ensure_regular_db_path()?;
        let max_export_bytes = self.effective_export_limit();
        let loaded = with_readonly_sqlite_snapshot(&self.db_path, self.backup_max_bytes, |conn| {
            load_session_rows(conn, native_id, max_export_bytes)
        })?;
        build_hermes_session(&self.db_path, loaded, max_export_bytes)
    }

    fn prepare_batch(&self) -> Result<Option<Box<dyn SourceAdapter>>, AdapterError> {
        self.ensure_regular_db_path()?;
        let snapshot = SharedSqliteSnapshot::open(&self.db_path, self.backup_max_bytes)?;
        Ok(Some(Box::new(HermesBatchAdapter {
            db_path: self.db_path.clone(),
            max_export_bytes: self.effective_export_limit(),
            snapshot: Arc::new(snapshot),
        })))
    }
}
