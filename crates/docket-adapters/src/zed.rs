mod events;

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use docket_spec::{Actor, SafeFilename};
use rusqlite::{Connection, Row};
use serde::Serialize;
use serde::ser::{SerializeMap, SerializeSeq};
use serde_json::Value;

use docket_pipeline::hash::{safe_id_part, truncate_chars};
use docket_pipeline::spool::SpoolWriter;
use docket_pipeline::sqlite_snapshot::{
    DEFAULT_BACKUP_MAX_BYTES, SharedSqliteSnapshot, TableColumns, with_readonly_sqlite_snapshot,
};
use docket_pipeline::{
    AdapterError, DEFAULT_MAX_DECOMPRESSED_BYTES, DiscoveredSession, RawArtifactPayload,
    RolloutLimits, SourceAdapter, SourceSession, outcome_from_events,
};

#[derive(Debug, Clone)]
pub struct ZedAdapter {
    db_path: PathBuf,
    rollout_limits: RolloutLimits,
}

impl ZedAdapter {
    #[must_use]
    pub fn new(db_path: PathBuf) -> Self {
        Self {
            db_path,
            rollout_limits: RolloutLimits::default(),
        }
    }

    #[must_use]
    pub const fn with_rollout_limits(mut self, limits: RolloutLimits) -> Self {
        self.rollout_limits = limits;
        self
    }

    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }
}

struct SortedValue<'a>(&'a Value);

impl Serialize for SortedValue<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Value::Null => serializer.serialize_unit(),
            Value::Bool(b) => serializer.serialize_bool(*b),
            Value::Number(n) => n.serialize(serializer),
            Value::String(s) => serializer.serialize_str(s),
            Value::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(&SortedValue(item))?;
                }
                seq.end()
            }
            Value::Object(map) => {
                let mut entries: Vec<(&str, &Value)> =
                    map.iter().map(|(k, v)| (k.as_str(), v)).collect();
                entries.sort_by_key(|(k, _)| *k);
                let mut out = serializer.serialize_map(Some(entries.len()))?;
                for (k, v) in entries {
                    out.serialize_entry(k, &SortedValue(v))?;
                }
                out.end()
            }
        }
    }
}

#[derive(Serialize)]
struct ZedExport<'a> {
    metadata: &'a ThreadRow,
    schema: &'static str,
    thread: SortedValue<'a>,
}

fn export_thread_artifact(
    db_path: &Path,
    rollout_limits: RolloutLimits,
    row: &ThreadRow,
    thread: &Value,
) -> Result<RawArtifactPayload, AdapterError> {
    let export = ZedExport {
        metadata: row,
        schema: "zed_export_v0.1",
        thread: SortedValue(thread),
    };
    let mut writer = SpoolWriter::new(0, rollout_limits);
    serde_json::to_writer_pretty(&mut writer, &export).map_err(|e| {
        if e.io_error_kind() == Some(io::ErrorKind::FileTooLarge) {
            AdapterError::OversizedRecord(format!(
                "Zed: export exceeds {} byte limit",
                rollout_limits.max_raw_bytes
            ))
        } else {
            malformed("cannot encode thread export")
        }
    })?;
    writer.write_all(b"\n").map_err(|e| {
        if e.kind() == io::ErrorKind::FileTooLarge {
            AdapterError::OversizedRecord(format!(
                "Zed: export exceeds {} byte limit",
                rollout_limits.max_raw_bytes
            ))
        } else {
            malformed("cannot encode thread export")
        }
    })?;
    let (raw_data, raw_sha256) = writer.finish()?;
    let id = &row.id;
    Ok(RawArtifactPayload {
        artifact_id: format!("zed:{id}"),
        source: "zed".to_owned(),
        storage_kind: "sqlite_export".to_owned(),
        source_path: db_path.to_path_buf(),
        raw_filename: SafeFilename::parse(format!("zed_{}.json", safe_id_part(id)))?,
        raw_sha256,
        raw_data,
    })
}

fn malformed(reason: &str) -> AdapterError {
    AdapterError::MalformedRecord(format!("Zed: {reason}"))
}

fn nonempty(value: &str) -> Option<&str> {
    (!value.trim().is_empty()).then_some(value)
}

#[derive(Serialize)]
struct Metadata {
    id: String,
    summary: String,
    updated_at: String,
    folder_paths: Option<String>,
    folder_paths_order: Option<String>,
    created_at: Option<String>,
}

impl Metadata {
    fn projection(columns: &TableColumns) -> String {
        let optional = columns.projection(&["folder_paths", "folder_paths_order", "created_at"]);
        format!("id, summary, updated_at, {optional}")
    }

    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            summary: row.get(1)?,
            updated_at: row.get(2)?,
            folder_paths: row.get(3)?,
            folder_paths_order: row.get(4)?,
            created_at: row.get(5)?,
        })
    }

    fn title(&self, thread: Option<&Value>) -> String {
        let title = nonempty(&self.summary).or_else(|| {
            let thread = thread?;
            ["title", "summary"]
                .into_iter()
                .find_map(|field| thread.get(field)?.as_str().and_then(nonempty))
        });
        truncate_chars(title.unwrap_or(&self.id), 200)
    }

    fn cwd(&self) -> Option<PathBuf> {
        let paths = self.folder_paths.as_deref()?.split('\n').map(Path::new);
        if let Some(order) = &self.folder_paths_order
            && paths.clone().is_sorted()
            && let Some(path) = first_in_display_order(paths.clone(), order)
        {
            return Some(path.to_owned());
        }
        paths
            .filter(|path| !path.as_os_str().is_empty())
            .min()
            .map(Path::to_owned)
    }
}

fn first_in_display_order<'a>(
    paths: impl Iterator<Item = &'a Path>,
    order: &str,
) -> Option<&'a Path> {
    let mut positions = order.split(',');
    let mut first = None;
    for path in paths {
        let index = positions.next()?.parse::<usize>().ok()?;
        if !path.as_os_str().is_empty() && first.is_none_or(|(best, _)| index < best) {
            first = Some((index, path));
        }
    }
    if positions.next().is_some() {
        return None;
    }
    first.map(|(_, path)| path)
}

// Fields kept in strict alphabetical order for canonical streaming JSON export.
#[derive(Serialize)]
struct ThreadRow {
    created_at: Option<String>,
    data_type: String,
    folder_paths: Option<String>,
    folder_paths_order: Option<String>,
    id: String,
    parent_id: Option<String>,
    summary: String,
    updated_at: String,
}

impl ThreadRow {
    fn from_parts(metadata: Metadata, parent_id: Option<String>, data_type: String) -> Self {
        Self {
            created_at: metadata.created_at,
            data_type,
            folder_paths: metadata.folder_paths,
            folder_paths_order: metadata.folder_paths_order,
            id: metadata.id,
            parent_id,
            summary: metadata.summary,
            updated_at: metadata.updated_at,
        }
    }

    fn title(&self, thread: Option<&Value>) -> String {
        let title = nonempty(&self.summary).or_else(|| {
            let thread = thread?;
            ["title", "summary"]
                .into_iter()
                .find_map(|field| thread.get(field)?.as_str().and_then(nonempty))
        });
        truncate_chars(title.unwrap_or(&self.id), 200)
    }

    fn cwd(&self) -> Option<PathBuf> {
        let paths = self.folder_paths.as_deref()?.split('\n').map(Path::new);
        if let Some(order) = &self.folder_paths_order
            && paths.clone().is_sorted()
            && let Some(path) = first_in_display_order(paths.clone(), order)
        {
            return Some(path.to_owned());
        }
        paths
            .filter(|path| !path.as_os_str().is_empty())
            .min()
            .map(Path::to_owned)
    }
}

fn columns(conn: &Connection) -> Result<TableColumns, AdapterError> {
    let columns = TableColumns::inspect(conn, "threads")?;
    for column in ["id", "summary", "updated_at", "data_type", "data"] {
        if !columns.has(column) {
            return Err(AdapterError::SourceIo(format!(
                "missing Zed threads.{column}"
            )));
        }
    }
    Ok(columns)
}

const MAX_ZSTD_BLOB_BYTES: u64 = DEFAULT_MAX_DECOMPRESSED_BYTES + 1024 * 1024;

fn query_thread(conn: &Connection, id: &str) -> Result<(ThreadRow, Value), AdapterError> {
    let columns = columns(conn)?;
    let fields = Metadata::projection(&columns);
    let parent = columns.optional("parent_id");
    let mut statement = conn.prepare(&format!(
        "SELECT {fields}, {parent}, data_type,
                CASE WHEN (data_type = 'zstd' AND octet_length(data) > {MAX_ZSTD_BLOB_BYTES})
                       OR (data_type = 'json' AND octet_length(data) > {DEFAULT_MAX_DECOMPRESSED_BYTES})
                     THEN 1 ELSE 0 END,
                CASE WHEN (data_type = 'zstd' AND octet_length(data) <= {MAX_ZSTD_BLOB_BYTES})
                       OR (data_type = 'json' AND octet_length(data) <= {DEFAULT_MAX_DECOMPRESSED_BYTES})
                     THEN data END
         FROM threads WHERE id = ?1"
    ))?;
    let mut rows = statement.query([id])?;
    let row = rows
        .next()?
        .ok_or_else(|| AdapterError::NotFound(id.to_owned()))?;
    let thread = ThreadRow::from_parts(Metadata::read(row)?, row.get(6)?, row.get(7)?);
    let oversized: bool = row.get(8)?;
    let bytes = row
        .get_ref(9)?
        .as_bytes_or_null()
        .map_err(|_| malformed("invalid thread blob"))?;
    let data = decode(&thread.data_type, bytes, oversized)?;
    Ok((thread, data))
}

fn too_large() -> AdapterError {
    AdapterError::OversizedRecord("Zed: thread exceeds the 128 MiB limit".to_owned())
}

fn decompress(data: &[u8]) -> Result<Vec<u8>, AdapterError> {
    let decode_err = |e: std::io::Error| {
        if docket_pipeline::is_zstd_window_too_large(&e) {
            too_large()
        } else {
            malformed("invalid zstd stream")
        }
    };
    let mut decoder = zstd::stream::read::Decoder::new(data).map_err(decode_err)?;
    decoder
        .window_log_max(DEFAULT_MAX_DECOMPRESSED_BYTES.ilog2())
        .map_err(decode_err)?;
    let mut buffer = Vec::new();
    decoder
        .take(DEFAULT_MAX_DECOMPRESSED_BYTES + 1)
        .read_to_end(&mut buffer)
        .map_err(decode_err)?;
    if buffer.len() as u64 > DEFAULT_MAX_DECOMPRESSED_BYTES {
        return Err(too_large());
    }
    Ok(buffer)
}

fn decode(kind: &str, data: Option<&[u8]>, oversized: bool) -> Result<Value, AdapterError> {
    if oversized {
        return Err(too_large());
    }
    let buffer;
    let bytes = match kind {
        "json" => {
            let data = data.ok_or_else(|| malformed("missing thread blob"))?;
            if data.len() as u64 > DEFAULT_MAX_DECOMPRESSED_BYTES {
                return Err(too_large());
            }
            data
        }
        "zstd" => {
            let data = data.ok_or_else(|| malformed("missing thread blob"))?;
            if data.len() as u64 > MAX_ZSTD_BLOB_BYTES {
                return Err(too_large());
            }
            buffer = decompress(data)?;
            &buffer
        }
        _ => return Err(malformed("unsupported data_type")),
    };
    serde_json::from_slice(bytes).map_err(|e| {
        malformed(&format!(
            "invalid thread JSON at line {}, column {}",
            e.line(),
            e.column()
        ))
    })
}

fn model_name(thread: &Value) -> Option<String> {
    let model = thread.get("model")?;
    let name = nonempty(model.get("model")?.as_str()?)?;
    Some(
        match model
            .get("provider")
            .and_then(Value::as_str)
            .and_then(nonempty)
        {
            Some(provider) => format!("{provider}/{name}"),
            None => name.to_owned(),
        },
    )
}

fn discover_from_conn(conn: &Connection) -> Result<Vec<DiscoveredSession>, AdapterError> {
    let fields = Metadata::projection(&columns(conn)?);
    let mut statement = conn.prepare(&format!(
        "SELECT {fields} FROM threads ORDER BY updated_at DESC, id ASC"
    ))?;
    let rows = statement.query_map([], |row| {
        let metadata = Metadata::read(row)?;
        Ok(DiscoveredSession {
            source: "zed".to_owned(),
            title: metadata.title(None),
            cwd: metadata.cwd(),
            repo_id: None,
            native_id: metadata.id,
            updated_at: metadata.updated_at,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

fn build_zed_session(
    db_path: &Path,
    rollout_limits: RolloutLimits,
    row: ThreadRow,
    thread: &Value,
) -> Result<SourceSession, AdapterError> {
    let events = events::parse(thread, &row.updated_at)?;
    let first_user_text = events
        .iter()
        .find(|event| event.actor == Actor::User && !event.raw_content.is_empty())
        .map_or_else(String::new, |event| event.raw_content.clone());
    let parent = row.parent_id.as_deref().and_then(nonempty).or_else(|| {
        thread
            .pointer("/subagent_context/parent_thread_id")?
            .as_str()
            .and_then(nonempty)
    });
    let cwd = row.cwd();
    let repo_id = cwd
        .as_deref()
        .and_then(docket_pipeline::infer_repo_id_from_cwd);
    let parent_session_id = parent.map(|id| format!("zed:{id}"));
    let raw_artifact = export_thread_artifact(db_path, rollout_limits, &row, thread)?;
    Ok(SourceSession {
        source: "zed".to_owned(),
        native_id: row.id.clone(),
        title: row.title(Some(thread)),
        cwd,
        repo_id,
        branch: None,
        base_commit: None,
        final_commit: None,
        created_at: row
            .created_at
            .as_deref()
            .and_then(nonempty)
            .unwrap_or(&row.updated_at)
            .to_owned(),
        updated_at: row.updated_at,
        models: model_name(thread).into_iter().collect(),
        linked_native_ids: parent
            .map(|id| ("zed".to_owned(), id.to_owned()))
            .into_iter()
            .collect(),
        parent_session_id,
        first_user_text,
        outcome_origin: docket_spec::OutcomeOrigin::AdapterInferred,
        outcome: outcome_from_events(&events),
        raw_artifact,
        extra_raw_artifacts: Vec::new(),
        events,
    })
}

struct ZedBatchAdapter {
    db_path: PathBuf,
    rollout_limits: RolloutLimits,
    snapshot: Arc<SharedSqliteSnapshot>,
}

impl SourceAdapter for ZedBatchAdapter {
    fn source_name(&self) -> &'static str {
        "zed"
    }

    fn discover(&self) -> Result<Vec<DiscoveredSession>, AdapterError> {
        self.snapshot.with_conn(discover_from_conn)
    }

    fn load_session(&self, native_id: &str) -> Result<SourceSession, AdapterError> {
        let (row, thread) = self
            .snapshot
            .with_conn(|conn| query_thread(conn, native_id))?;
        build_zed_session(&self.db_path, self.rollout_limits, row, &thread)
    }
}

impl SourceAdapter for ZedAdapter {
    fn source_name(&self) -> &'static str {
        "zed"
    }

    fn discover(&self) -> Result<Vec<DiscoveredSession>, AdapterError> {
        with_readonly_sqlite_snapshot(&self.db_path, DEFAULT_BACKUP_MAX_BYTES, discover_from_conn)
    }

    fn load_session(&self, native_id: &str) -> Result<SourceSession, AdapterError> {
        let (row, thread) =
            with_readonly_sqlite_snapshot(&self.db_path, DEFAULT_BACKUP_MAX_BYTES, |conn| {
                query_thread(conn, native_id)
            })?;
        build_zed_session(&self.db_path, self.rollout_limits, row, &thread)
    }

    fn prepare_batch(&self) -> Result<Option<Box<dyn SourceAdapter>>, AdapterError> {
        let snapshot = SharedSqliteSnapshot::open(&self.db_path, DEFAULT_BACKUP_MAX_BYTES)?;
        Ok(Some(Box::new(ZedBatchAdapter {
            db_path: self.db_path.clone(),
            rollout_limits: self.rollout_limits,
            snapshot: Arc::new(snapshot),
        })))
    }
}
