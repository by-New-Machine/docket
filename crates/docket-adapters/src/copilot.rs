mod events;
mod workspace;

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use docket_spec::{OutcomeOrigin, SafeFilename};

use self::events::{SessionMetaFromEvents, load_events_file, scan_events_meta};
use self::workspace::WorkspaceMeta;
use crate::hash::{safe_id_part, truncate_chars};
use crate::jsonl_stream::{compare_timestamps, newer_timestamp, valid_native_id};
use crate::{
    AdapterError, DiscoveredSession, RawArtifactPayload, RolloutLimits, SourceAdapter,
    SourceSession, has_unsafe_repo_path, normalize_repo_id, outcome_from_events,
};

const SOURCE: &str = "copilot";

#[derive(Debug, Clone)]
pub struct CopilotAdapter {
    root_dir: PathBuf,
    limits: RolloutLimits,
}

impl CopilotAdapter {
    #[must_use]
    pub fn new(root_dir: PathBuf) -> Self {
        Self {
            root_dir,
            limits: RolloutLimits::default(),
        }
    }

    #[must_use]
    pub const fn with_limits(mut self, limits: RolloutLimits) -> Self {
        self.limits = limits;
        self
    }

    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }
}

struct SessionFiles {
    events_path: PathBuf,
    workspace_path: Option<PathBuf>,
    modern: bool,
}

fn check_root_dir(root: &Path) -> Result<bool, AdapterError> {
    match fs::symlink_metadata(root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(AdapterError::SourceIo(
                    "Copilot session directory must be a regular non-symlink directory".to_owned(),
                ));
            }
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(AdapterError::SourceIo(format!(
            "stat Copilot session directory failed: {e}"
        ))),
    }
}

fn normalize_copilot_repo(repository: Option<&str>, host_type: Option<&str>) -> Option<String> {
    let raw = repository?.trim();
    if raw.is_empty() || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    if let Some(normalized) = normalize_repo_id(Some(raw)) {
        return Some(normalized);
    }
    let clean = raw
        .trim_matches('/')
        .strip_suffix(".git")
        .unwrap_or_else(|| raw.trim_matches('/'));
    if clean.is_empty() || has_unsafe_repo_path(clean) || raw.starts_with('/') {
        return None;
    }
    let has_host = clean
        .split_once('/')
        .is_some_and(|(first, _)| first.contains('.'));
    if has_host {
        return Some(clean.to_owned());
    }
    let host = match host_type.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("github") => Some("github.com"),
        Some("gitlab") => Some("gitlab.com"),
        Some("bitbucket") => Some("bitbucket.org"),
        _ => None,
    };
    Some(match host {
        Some(h) => format!("{h}/{clean}"),
        None => clean.to_owned(),
    })
}

fn resolve_metadata(
    native_id: &str,
    ws: Option<&WorkspaceMeta>,
    ev: &SessionMetaFromEvents,
) -> (
    String,
    Option<PathBuf>,
    Option<String>,
    Option<String>,
    String,
    String,
) {
    let cwd = ws
        .and_then(|w| w.cwd.as_deref().or(w.git_root.as_deref()))
        .or(ev.cwd.as_deref())
        .or(ev.git_root.as_deref())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let branch = ws
        .and_then(|w| w.branch.as_deref())
        .or(ev.branch.as_deref())
        .map(str::to_owned);
    let repo_id = normalize_copilot_repo(
        ws.and_then(|w| w.repository.as_deref())
            .or(ev.repository.as_deref()),
        ws.and_then(|w| w.host_type.as_deref())
            .or(ev.host_type.as_deref()),
    )
    .or_else(|| cwd.as_deref().and_then(crate::infer_repo_id_from_cwd));
    let created_at = ev
        .created_at
        .as_deref()
        .or_else(|| ws.and_then(|w| w.created_at.as_deref()))
        .unwrap_or_default()
        .to_owned();
    let updated_at = newer_timestamp(
        ev.last_ts.as_deref(),
        ws.and_then(|w| w.updated_at.as_deref().or(w.created_at.as_deref())),
    );
    let title = ws
        .and_then(|w| w.name.as_deref())
        .filter(|s| !s.trim().is_empty())
        .map(|s| truncate_chars(s.trim(), 160))
        .or_else(|| {
            ev.first_user_text
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| truncate_chars(s, 160))
        })
        .unwrap_or_else(|| native_id.to_owned());
    (title, cwd, repo_id, branch, created_at, updated_at)
}

fn collect_session_files(root: &Path) -> Result<BTreeMap<String, SessionFiles>, AdapterError> {
    let mut found: BTreeMap<String, SessionFiles> = BTreeMap::new();
    let entries = fs::read_dir(root)
        .map_err(|e| AdapterError::SourceIo(format!("read Copilot session dir failed: {e}")))?;
    for entry in entries {
        let entry = entry.map_err(|e| {
            AdapterError::SourceIo(format!("read Copilot session entry failed: {e}"))
        })?;
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let Some(id) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !valid_native_id(&id) {
                continue;
            }
            let events_path = path.join("events.jsonl");
            let Ok(ev_meta) = fs::symlink_metadata(&events_path) else {
                continue;
            };
            if ev_meta.file_type().is_symlink() || !ev_meta.is_file() {
                continue;
            }
            let ws_path = path.join("workspace.yaml");
            found.insert(
                id,
                SessionFiles {
                    events_path,
                    workspace_path: Some(ws_path),
                    modern: true,
                },
            );
        } else if meta.is_file()
            && path.extension().and_then(|e| e.to_str()) == Some("jsonl")
            && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            && valid_native_id(stem)
        {
            found
                .entry(stem.to_owned())
                .or_insert_with(|| SessionFiles {
                    events_path: path,
                    workspace_path: None,
                    modern: false,
                });
        }
    }
    Ok(found)
}

fn locate_session_files(root: &Path, native_id: &str) -> Result<SessionFiles, AdapterError> {
    if !valid_native_id(native_id) {
        return Err(AdapterError::NotFound(format!(
            "Copilot session not found: {native_id}"
        )));
    }
    if !check_root_dir(root)? {
        return Err(AdapterError::NotFound(format!(
            "Copilot session not found: {native_id}"
        )));
    }

    let modern_dir = root.join(native_id);
    match fs::symlink_metadata(&modern_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(AdapterError::SourceIo(
                    "refusing symlink Copilot session directory".to_owned(),
                ));
            }
            if meta.is_dir() {
                let events_path = modern_dir.join("events.jsonl");
                if fs::symlink_metadata(&events_path).is_ok() {
                    return Ok(SessionFiles {
                        events_path,
                        workspace_path: Some(modern_dir.join("workspace.yaml")),
                        modern: true,
                    });
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(AdapterError::SourceIo(format!(
                "stat Copilot session failed: {e}"
            )));
        }
    }

    let legacy_path = root.join(format!("{native_id}.jsonl"));
    match fs::symlink_metadata(&legacy_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(AdapterError::SourceIo(
                    "refusing symlink or non-regular Copilot session file".to_owned(),
                ));
            }
            Ok(SessionFiles {
                events_path: legacy_path,
                workspace_path: None,
                modern: false,
            })
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Err(AdapterError::NotFound(format!(
            "Copilot session not found: {native_id}"
        ))),
        Err(e) => Err(AdapterError::SourceIo(format!(
            "stat Copilot session failed: {e}"
        ))),
    }
}

impl SourceAdapter for CopilotAdapter {
    fn source_name(&self) -> &'static str {
        SOURCE
    }

    fn discover(&self) -> Result<Vec<DiscoveredSession>, AdapterError> {
        if !check_root_dir(&self.root_dir)? {
            return Ok(Vec::new());
        }
        let entries = collect_session_files(&self.root_dir)?;
        let mut sessions = Vec::with_capacity(entries.len());
        for (native_id, files) in entries {
            let ws = match files.workspace_path.as_deref() {
                Some(path) => match workspace::load_optional(path) {
                    Ok(ws) => ws,
                    Err(_) if files.modern => None,
                    Err(e) => return Err(e),
                },
                None => None,
            };
            let ev_meta = match scan_events_meta(&files.events_path, self.limits) {
                Ok(meta) => meta,
                Err(AdapterError::OversizedRecord(_)) => SessionMetaFromEvents::default(),
                Err(e) => return Err(e),
            };
            let (title, cwd, repo_id, _, _, updated_at) =
                resolve_metadata(&native_id, ws.as_ref(), &ev_meta);
            sessions.push(DiscoveredSession {
                source: SOURCE.to_owned(),
                native_id,
                title,
                cwd,
                repo_id,
                updated_at,
            });
        }
        sessions.sort_by(|a, b| {
            compare_timestamps(&b.updated_at, &a.updated_at)
                .then_with(|| a.native_id.cmp(&b.native_id))
        });
        Ok(sessions)
    }

    fn load_session(&self, native_id: &str) -> Result<SourceSession, AdapterError> {
        let files = locate_session_files(&self.root_dir, native_id)?;
        let ws = match files.workspace_path.as_deref() {
            Some(path) => workspace::load_optional(path)?,
            None => None,
        };
        let parsed = load_events_file(&files.events_path, self.limits)?;
        let (title, cwd, repo_id, branch, created_at, updated_at) =
            resolve_metadata(native_id, ws.as_ref(), &parsed.meta);
        let first_user_text = parsed.meta.first_user_text.unwrap_or_default();
        let raw_filename =
            SafeFilename::parse(format!("copilot_{}.jsonl", safe_id_part(native_id)))?;
        let outcome = outcome_from_events(&parsed.events);

        Ok(SourceSession {
            source: SOURCE.to_owned(),
            native_id: native_id.to_owned(),
            title,
            cwd,
            repo_id,
            branch,
            base_commit: parsed.meta.base_commit,
            final_commit: parsed.meta.head_commit,
            created_at,
            updated_at,
            models: parsed.meta.models,
            linked_native_ids: Vec::new(),
            parent_session_id: None,
            first_user_text,
            outcome,
            outcome_origin: OutcomeOrigin::AdapterInferred,
            raw_artifact: RawArtifactPayload {
                artifact_id: format!("{SOURCE}:{native_id}"),
                source: SOURCE.to_owned(),
                storage_kind: "file".to_owned(),
                source_path: files.events_path,
                raw_filename,
                raw_data: parsed.raw_data,
                raw_sha256: parsed.raw_sha256,
            },
            events: parsed.events,
        })
    }
}
