mod rollout;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use docket_pipeline::hash::{epoch_secs_to_iso, sha256_hex_string, truncate_chars};
use docket_pipeline::sqlite_snapshot::{
    DEFAULT_BACKUP_MAX_BYTES, SharedSqliteSnapshot, TableColumns, with_readonly_sqlite_snapshot,
};
use docket_pipeline::{
    AdapterError, CodexThreadSummary, DiscoveredSession, RawArtifactPayload, RolloutLimits,
    SourceAdapter, SourceSession, has_reserved_part_suffix, infer_repo_id_from_cwd,
    normalize_repo_id, outcome_from_events,
};
use docket_spec::{Actor, SafeFilename};
use rusqlite::OptionalExtension;

#[derive(Debug, Clone)]
pub struct CodexAdapter {
    codex_dir: PathBuf,
    backup_max_bytes: u64,
    rollout_limits: RolloutLimits,
}

impl CodexAdapter {
    #[must_use]
    pub fn new(codex_dir: PathBuf) -> Self {
        Self {
            codex_dir,
            backup_max_bytes: DEFAULT_BACKUP_MAX_BYTES,
            rollout_limits: RolloutLimits::default(),
        }
    }

    #[must_use]
    pub const fn with_rollout_limits(mut self, limits: RolloutLimits) -> Self {
        self.rollout_limits = limits;
        self
    }

    #[must_use]
    pub fn codex_dir(&self) -> &Path {
        &self.codex_dir
    }

    fn state_database(&self) -> Result<PathBuf, AdapterError> {
        let source_error =
            |e| AdapterError::SourceIo(format!("probe Codex state database failed: {e}"));
        let mut latest = None;
        for entry in fs::read_dir(&self.codex_dir).map_err(source_error)? {
            let entry = entry.map_err(source_error)?;
            let name = entry.file_name();
            let Some(number) = name
                .to_str()
                .and_then(|name| name.strip_prefix("state_"))
                .and_then(|name| name.strip_suffix(".sqlite"))
                .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse::<u64>().ok())
            else {
                continue;
            };
            if entry.file_type().map_err(source_error)?.is_file() {
                latest = latest.max(Some((number, entry.path())));
            }
        }
        if let Some((_, path)) = latest {
            return Ok(path);
        }
        let fallback = self.codex_dir.join("state_5.sqlite");
        if fallback.symlink_metadata().is_ok_and(|m| !m.is_file()) {
            return Err(AdapterError::SourceIo(
                "Codex state database is not a regular file".to_owned(),
            ));
        }
        Ok(fallback)
    }

    pub fn list_summaries(&self) -> Result<Vec<CodexThreadSummary>, AdapterError> {
        let state_db = self.state_database()?;
        with_readonly_sqlite_snapshot(&state_db, self.backup_max_bytes, |conn| {
            let columns = TableColumns::inspect(conn, "threads")?;
            let fields = columns.projection(&[
                "cwd",
                "title",
                "git_origin_url",
                "created_at",
                "updated_at",
                "first_user_message",
            ]);
            let mut stmt = conn.prepare(&format!(
                "SELECT id, rollout_path, {fields} FROM threads ORDER BY id ASC"
            ))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(CodexThreadSummary {
                        id: r.get(0)?,
                        rollout_path: r.get(1)?,
                        cwd: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                        title: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                        git_origin_url: r.get(4)?,
                        created_at: r.get::<_, Option<i64>>(5)?.unwrap_or(0),
                        updated_at: r.get::<_, Option<i64>>(6)?.unwrap_or(0),
                        first_user_message: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }
}

struct CodexThreadRow {
    id: String,
    rollout_path: String,
    cwd: String,
    title: String,
    git_branch: Option<String>,
    git_sha: Option<String>,
    git_origin_url: Option<String>,
    model: Option<String>,
    created_at: Option<i64>,
    updated_at: Option<i64>,
    first_user_message: Option<String>,
}

fn resolve_rollout_path(rollout_path: &str, codex_dir: &Path) -> Result<PathBuf, AdapterError> {
    let raw_rollout = Path::new(rollout_path);
    let allowed_local = docket_spec::is_allowed_local_disk_path(raw_rollout);
    let has_rel_prefix = !raw_rollout.is_absolute()
        && raw_rollout
            .components()
            .any(|c| matches!(c, std::path::Component::Prefix(_)));
    let bad_verbatim = rollout_path
        .strip_prefix(r"\\?\")
        .is_some_and(|rest| rest.contains('/') || rest.split('\\').any(|s| s == "." || s == ".."));
    if rollout_path.is_empty()
        || has_rel_prefix
        || (raw_rollout.is_absolute() && !allowed_local)
        || (!allowed_local && (rollout_path.starts_with(r"\\") || rollout_path.starts_with("//")))
        || bad_verbatim
    {
        return Err(AdapterError::SourceIo(
            "refusing non-local Codex rollout path".to_owned(),
        ));
    }
    let raw_canonical_codex = fs::canonicalize(codex_dir)
        .map_err(|e| AdapterError::SourceIo(format!("canonicalize codex_dir failed: {e}")))?;
    let canonical_codex = docket_spec::strip_verbatim_disk(raw_canonical_codex.clone());
    if !docket_spec::is_allowed_local_disk_path(&canonical_codex) {
        return Err(AdapterError::SourceIo(
            "refusing non-local codex_dir path".to_owned(),
        ));
    }
    let foreign_root_only = docket_spec::has_relative_prefix_or_root(raw_rollout);
    let (orig, name) = if foreign_root_only {
        let leaf = rollout_path
            .rsplit(['/', '\\'])
            .next()
            .filter(|s| !s.is_empty() && *s != "." && *s != "..")
            .ok_or_else(|| AdapterError::MalformedRecord("empty rollout filename".to_owned()))?;
        (None, std::ffi::OsString::from(leaf))
    } else {
        let path = if raw_rollout.is_absolute() {
            docket_spec::strip_verbatim_disk(raw_rollout.to_path_buf())
        } else {
            docket_spec::join_rel_components(&canonical_codex, rollout_path)
        };
        let leaf = path
            .file_name()
            .ok_or_else(|| AdapterError::MalformedRecord("empty rollout filename".to_owned()))?
            .to_os_string();
        (Some(path), leaf)
    };
    let mut name_zst = name.clone();
    name_zst.push(".zst");
    let archived = canonical_codex.join("archived_sessions");

    let mut candidates = Vec::with_capacity(4);
    if let Some(orig) = orig {
        let mut orig_zst = orig.as_os_str().to_os_string();
        orig_zst.push(".zst");
        candidates.push(orig);
        candidates.push(PathBuf::from(orig_zst));
    }
    candidates.push(archived.join(&name));
    candidates.push(archived.join(name_zst));
    for cand in candidates {
        if !docket_spec::is_allowed_local_disk_path(&cand) {
            continue;
        }
        if cand.is_file() {
            let raw_resolved = fs::canonicalize(&cand)
                .map_err(|e| AdapterError::SourceIo(format!("canonicalize rollout failed: {e}")))?;
            if raw_resolved.starts_with(&raw_canonical_codex) {
                return Ok(docket_spec::strip_verbatim_disk(raw_resolved));
            }
        }
    }
    Err(AdapterError::NotFound(format!(
        "Codex rollout file not found inside codex_dir for {rollout_path}"
    )))
}

const MAX_CODEX_BASENAME_BYTES: usize = 220;

fn codex_raw_filename(base_name: &str) -> Result<SafeFilename, AdapterError> {
    if base_name.is_empty()
        || base_name.chars().any(char::is_control)
        || has_reserved_part_suffix(base_name)
    {
        return Err(AdapterError::MalformedRecord(
            "invalid rollout filename".to_owned(),
        ));
    }
    let normalized = if base_name.len() <= MAX_CODEX_BASENAME_BYTES {
        base_name.to_owned()
    } else {
        let lower = base_name.to_ascii_lowercase();
        let ext = if lower.ends_with(".jsonl.zst") {
            ".jsonl.zst"
        } else if Path::new(base_name)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("jsonl"))
        {
            ".jsonl"
        } else {
            ""
        };
        let digest = sha256_hex_string(base_name.as_bytes());
        let suffix = format!("_{}{ext}", &digest[..8]);
        let max_prefix = MAX_CODEX_BASENAME_BYTES.saturating_sub(suffix.len());
        let mut end = max_prefix.min(base_name.len());
        while end > 0 && !base_name.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}{suffix}", &base_name[..end])
    };
    SafeFilename::parse(format!("codex_{normalized}"))
        .map_err(|_| AdapterError::MalformedRecord("invalid rollout filename".to_owned()))
}

fn query_summaries_from_conn(
    conn: &rusqlite::Connection,
) -> Result<Vec<CodexThreadSummary>, AdapterError> {
    let columns = TableColumns::inspect(conn, "threads")?;
    let fields = columns.projection(&[
        "cwd",
        "title",
        "git_origin_url",
        "created_at",
        "updated_at",
        "first_user_message",
    ]);
    let mut stmt = conn.prepare(&format!(
        "SELECT id, rollout_path, {fields} FROM threads ORDER BY id ASC"
    ))?;
    let rows = stmt
        .query_map([], |r| {
            Ok(CodexThreadSummary {
                id: r.get(0)?,
                rollout_path: r.get(1)?,
                cwd: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                title: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                git_origin_url: r.get(4)?,
                created_at: r.get::<_, Option<i64>>(5)?.unwrap_or(0),
                updated_at: r.get::<_, Option<i64>>(6)?.unwrap_or(0),
                first_user_message: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn query_thread_row_from_conn(
    conn: &rusqlite::Connection,
    native_id: &str,
) -> Result<CodexThreadRow, AdapterError> {
    let columns = TableColumns::inspect(conn, "threads")?;
    let fields = columns.projection(&[
        "cwd",
        "title",
        "git_branch",
        "git_sha",
        "git_origin_url",
        "model",
        "created_at",
        "updated_at",
        "first_user_message",
    ]);
    conn.query_row(
        &format!("SELECT id, rollout_path, {fields} FROM threads WHERE id = ?1"),
        [native_id],
        |r| {
            Ok(CodexThreadRow {
                id: r.get(0)?,
                rollout_path: r.get(1)?,
                cwd: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                title: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                git_branch: r.get(4)?,
                git_sha: r.get(5)?,
                git_origin_url: r.get(6)?,
                model: r.get(7)?,
                created_at: r.get(8)?,
                updated_at: r.get(9)?,
                first_user_message: r.get(10)?,
            })
        },
    )
    .optional()?
    .ok_or_else(|| AdapterError::NotFound(format!("Codex thread not found: {native_id}")))
}

fn summaries_to_discovered(summaries: Vec<CodexThreadSummary>) -> Vec<DiscoveredSession> {
    summaries
        .into_iter()
        .map(|s| DiscoveredSession {
            source: "codex".to_owned(),
            native_id: s.id,
            title: s.title,
            cwd: (!s.cwd.is_empty()).then(|| PathBuf::from(s.cwd)),
            repo_id: normalize_repo_id(s.git_origin_url.as_deref()),
            updated_at: epoch_secs_to_iso(Some(s.updated_at)),
        })
        .collect()
}

fn build_codex_session(
    codex_dir: &Path,
    rollout_limits: RolloutLimits,
    row: CodexThreadRow,
) -> Result<SourceSession, AdapterError> {
    let rp = resolve_rollout_path(&row.rollout_path, codex_dir)?;
    let rollout::Rollout {
        raw_data,
        raw_sha256,
        events,
        cwd,
    } = rollout::load(&rp, rollout_limits)?;

    let models = row
        .model
        .filter(|m| !m.is_empty())
        .into_iter()
        .collect::<Vec<_>>();
    let first_user_text = row
        .first_user_message
        .filter(|s| !s.is_empty())
        .or_else(|| {
            events
                .iter()
                .find(|e| e.actor == Actor::User && !e.raw_content.is_empty())
                .map(|e| e.raw_content.clone())
        })
        .unwrap_or_default();

    let base_name = rp
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| AdapterError::MalformedRecord("non-utf8 rollout filename".to_owned()))?;
    let raw_filename = codex_raw_filename(base_name)?;

    let resolved_cwd = (!row.cwd.is_empty())
        .then(|| PathBuf::from(row.cwd))
        .or(cwd);
    let repo_id = normalize_repo_id(row.git_origin_url.as_deref())
        .or_else(|| resolved_cwd.as_deref().and_then(infer_repo_id_from_cwd));

    Ok(SourceSession {
        source: "codex".to_owned(),
        native_id: row.id.clone(),
        title: truncate_chars(&row.title, 200),
        cwd: resolved_cwd,
        repo_id,
        branch: row.git_branch.filter(|b| !b.is_empty()),
        base_commit: row.git_sha.filter(|s| !s.is_empty()),
        final_commit: None,
        created_at: epoch_secs_to_iso(row.created_at),
        updated_at: epoch_secs_to_iso(row.updated_at),
        models,
        linked_native_ids: vec![("codex".to_owned(), row.id.clone())],
        parent_session_id: None,
        first_user_text,
        outcome_origin: docket_spec::OutcomeOrigin::AdapterInferred,
        outcome: outcome_from_events(&events),
        raw_artifact: RawArtifactPayload {
            artifact_id: format!("codex:{}", row.id),
            source: "codex".to_owned(),
            storage_kind: "file".to_owned(),
            source_path: rp,
            raw_filename,
            raw_data,
            raw_sha256,
        },
        extra_raw_artifacts: Vec::new(),
        events,
    })
}

struct CodexBatchAdapter {
    codex_dir: PathBuf,
    rollout_limits: RolloutLimits,
    snapshot: Arc<SharedSqliteSnapshot>,
}

impl SourceAdapter for CodexBatchAdapter {
    fn source_name(&self) -> &'static str {
        "codex"
    }

    fn discover(&self) -> Result<Vec<DiscoveredSession>, AdapterError> {
        let summaries = self.snapshot.with_conn(query_summaries_from_conn)?;
        Ok(summaries_to_discovered(summaries))
    }

    fn load_session(&self, native_id: &str) -> Result<SourceSession, AdapterError> {
        let row = self
            .snapshot
            .with_conn(|conn| query_thread_row_from_conn(conn, native_id))?;
        build_codex_session(&self.codex_dir, self.rollout_limits, row)
    }
}

impl SourceAdapter for CodexAdapter {
    fn source_name(&self) -> &'static str {
        "codex"
    }

    fn discover(&self) -> Result<Vec<DiscoveredSession>, AdapterError> {
        Ok(summaries_to_discovered(self.list_summaries()?))
    }

    fn load_session(&self, native_id: &str) -> Result<SourceSession, AdapterError> {
        let state_db = self.state_database()?;
        let row = with_readonly_sqlite_snapshot(&state_db, self.backup_max_bytes, |conn| {
            query_thread_row_from_conn(conn, native_id)
        })?;
        build_codex_session(&self.codex_dir, self.rollout_limits, row)
    }

    fn prepare_batch(&self) -> Result<Option<Box<dyn SourceAdapter>>, AdapterError> {
        let state_db = self.state_database()?;
        let snapshot = SharedSqliteSnapshot::open(&state_db, self.backup_max_bytes)?;
        Ok(Some(Box::new(CodexBatchAdapter {
            codex_dir: self.codex_dir.clone(),
            rollout_limits: self.rollout_limits,
            snapshot: Arc::new(snapshot),
        })))
    }
}
