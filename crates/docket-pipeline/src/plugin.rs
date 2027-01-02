mod sandbox;
#[cfg(all(test, unix))]
mod tests;

use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use bytes::Bytes;
use docket_spec::{Actor, EventType, SafeFilename, is_allowed_local_disk_path};
use serde::Deserialize;

pub use sandbox::PluginSandboxConfig;
use sandbox::Sandbox;

use crate::hash::{safe_id_part, sha256_digest};
use crate::{
    AdapterError, DiscoveredSession, RawAdapterEvent, RawArtifactPayload, SourceAdapter,
    SourceSession, normalize_repo_id,
};

const PLUGIN_PREFIX: &str = "docket-adapter-";
const MAX_PLUGIN_STDOUT_BYTES: u64 = 32 * 1024 * 1024;
const DEFAULT_PLUGIN_TIMEOUT: Duration = Duration::from_secs(30);
const PIPE_JOIN_GRACE: Duration = Duration::from_millis(200);

/// Terminates the child process group on Drop only if the child has not yet been reaped.
/// Once `try_wait()` reaps the child, the zombie no longer pins its PID/PGID on Unix.
struct PluginProcessGuard<'a> {
    child: &'a mut Child,
    reaped: bool,
}

impl<'a> PluginProcessGuard<'a> {
    fn new(child: &'a mut Child) -> Self {
        Self {
            child,
            reaped: false,
        }
    }

    fn disarm(&mut self) {
        self.reaped = true;
    }
}

impl Drop for PluginProcessGuard<'_> {
    fn drop(&mut self) {
        if !self.reaped {
            terminate_plugin(self.child);
        }
    }
}

struct PipeTask {
    handle: JoinHandle<()>,
    done: Receiver<()>,
}

impl PipeTask {
    fn join_bounded(self, timeout: Duration) {
        if self.done.recv_timeout(timeout).is_ok() {
            let _ = self.handle.join();
        }
    }
}

struct PipeHandles {
    stdout: Option<PipeTask>,
    stderr: Option<PipeTask>,
}

impl PipeHandles {
    fn join_bounded(&mut self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        if let Some(task) = self.stdout.take() {
            task.join_bounded(deadline.saturating_duration_since(Instant::now()));
        }
        if let Some(task) = self.stderr.take() {
            task.join_bounded(deadline.saturating_duration_since(Instant::now()));
        }
    }
}

fn is_valid_plugin_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 48
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

fn is_valid_plugin_native_id(native_id: &str) -> bool {
    !native_id.is_empty()
        && native_id.len() <= 256
        && !native_id.starts_with(['-', '/'])
        && native_id.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'+' | b'-')
        })
}

#[derive(Clone)]
pub struct PluginAdapter {
    name: String,
    binary: PathBuf,
    timeout: Duration,
    sandbox: Sandbox,
}

impl std::fmt::Debug for PluginAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginAdapter")
            .field("name", &self.name)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl PluginAdapter {
    pub fn new(name: impl Into<String>, binary: PathBuf) -> Result<Self, AdapterError> {
        let name = name.into();
        if !is_valid_plugin_name(&name) {
            return Err(AdapterError::PluginProtocol(
                "invalid plugin adapter name".into(),
            ));
        }
        Ok(Self {
            name,
            binary,
            timeout: DEFAULT_PLUGIN_TIMEOUT,
            sandbox: Sandbox::default(),
        })
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    #[must_use]
    pub fn with_sandbox(mut self, sandbox: PluginSandboxConfig) -> Self {
        self.sandbox = Sandbox::new(sandbox);
        self
    }

    fn run_plugin(&self, args: &[&str]) -> Result<Vec<u8>, AdapterError> {
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or_else(|| AdapterError::PluginProtocol("invalid plugin timeout".to_owned()))?;
        let command = self.sandbox.command(&self.binary, args)?;
        self.run_command(command, deadline)
    }

    fn run_command(
        &self,
        mut command: Command,
        deadline: Instant,
    ) -> Result<Vec<u8>, AdapterError> {
        if Instant::now() >= deadline {
            return Err(self.timeout_error());
        }
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| AdapterError::PluginSandboxUnavailable)?;

        let mut handles = PipeHandles {
            stdout: None,
            stderr: None,
        };
        let result = {
            let mut guard = PluginProcessGuard::new(&mut child);
            self.collect_output(&mut guard, deadline, &mut handles)
        };
        // Bounded join avoids deadlocking if an escaped setsid grandchild kept an inherited pipe open.
        handles.join_bounded(PIPE_JOIN_GRACE);
        let (status, stdout) = result?;
        if !status.success() {
            return Err(AdapterError::PluginProtocol("plugin process failed".into()));
        }
        Ok(stdout)
    }

    fn timeout_error(&self) -> AdapterError {
        AdapterError::PluginProtocol(format!(
            "plugin {} timed out after {:?}",
            self.name, self.timeout
        ))
    }

    fn collect_output(
        &self,
        guard: &mut PluginProcessGuard<'_>,
        deadline: Instant,
        handles: &mut PipeHandles,
    ) -> Result<(ExitStatus, Vec<u8>), AdapterError> {
        let (stdout, stdout_task) = read_pipe(
            guard.child.stdout.take(),
            "stdout",
            MAX_PLUGIN_STDOUT_BYTES + 1,
            false,
        )?;
        handles.stdout = Some(stdout_task);
        let (stderr, stderr_task) = read_pipe(
            guard.child.stderr.take(),
            "stderr",
            0, // Drain stderr, never preserve plugin-controlled diagnostics.
            true,
        )?;
        handles.stderr = Some(stderr_task);
        let receive = |pipe: Receiver<io::Result<Vec<u8>>>| {
            pipe.recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .map_err(|error| match error {
                    RecvTimeoutError::Timeout => self.timeout_error(),
                    RecvTimeoutError::Disconnected => {
                        AdapterError::PluginProtocol("plugin pipe reader disconnected".to_owned())
                    }
                })?
                .map_err(|e| AdapterError::PluginProtocol(format!("read plugin pipe: {e}")))
        };
        let out = receive(stdout)?;
        if out.len() as u64 > MAX_PLUGIN_STDOUT_BYTES {
            return Err(AdapterError::PluginProtocol(
                "plugin stdout exceeded 32 MiB cap".to_owned(),
            ));
        }
        receive(stderr)?;
        loop {
            let status = guard
                .child
                .try_wait()
                .map_err(|e| AdapterError::PluginProtocol(format!("wait plugin failed: {e}")))?;
            if let Some(status) = status {
                guard.disarm();
                return Ok((status, out));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(self.timeout_error());
            }
            std::thread::sleep(remaining.min(Duration::from_millis(10)));
        }
    }
}

type PipeReader = (Receiver<io::Result<Vec<u8>>>, PipeTask);

fn read_pipe(
    pipe: Option<impl Read + Send + 'static>,
    name: &'static str,
    capture_limit: u64,
    drain_to_eof: bool,
) -> Result<PipeReader, AdapterError> {
    let mut pipe =
        pipe.ok_or_else(|| AdapterError::PluginProtocol(format!("plugin {name} unavailable")))?;
    let (sender, receiver) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let handle = std::thread::Builder::new()
        .spawn(move || {
            let mut buf = Vec::new();
            let result = (&mut pipe)
                .take(capture_limit)
                .read_to_end(&mut buf)
                .and_then(|read| {
                    if read as u64 == capture_limit && drain_to_eof {
                        io::copy(&mut pipe, &mut io::sink())?;
                    }
                    Ok(buf)
                });
            let _ = sender.send(result);
            let _ = done_tx.send(());
        })
        .map_err(|e| AdapterError::PluginProtocol(format!("spawn {name} reader failed: {e}")))?;
    Ok((
        receiver,
        PipeTask {
            handle,
            done: done_rx,
        },
    ))
}

fn terminate_plugin(child: &mut Child) {
    #[cfg(unix)]
    if child.id() > 1 {
        let group = format!("-{}", child.id());
        let signal = |name: &str| {
            Command::new("/bin/kill")
                .env_clear()
                .args([name, "--", &group])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
        };
        // Do not reap the leader during grace. Its PID still pins this group.
        if signal("-TERM").is_ok_and(|status| status.success()) {
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = signal("-KILL");
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(windows)]
fn windows_plugin_candidate(fname: &str) -> Option<(u8, String)> {
    let lower = fname.to_ascii_lowercase();
    let rest = lower.strip_prefix(PLUGIN_PREFIX)?;
    let (priority, stem) = if let Some(s) = rest.strip_suffix(".exe") {
        (0_u8, s)
    } else if let Some(s) = rest.strip_suffix(".cmd") {
        (1_u8, s)
    } else {
        let s = rest.strip_suffix(".bat")?;
        (2_u8, s)
    };
    is_valid_plugin_name(stem).then(|| (priority, stem.to_owned()))
}

#[must_use]
pub fn discover_plugin_adapters() -> Vec<PluginAdapter> {
    let Some(path_var) = env::var_os("PATH") else {
        return Vec::new();
    };
    let mut seen = Vec::new();
    let mut adapters = Vec::new();
    for dir in env::split_paths(&path_var) {
        if !is_allowed_local_disk_path(&dir) {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut dir_candidates: Vec<(u8, String, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            #[cfg(windows)]
            let parsed = windows_plugin_candidate(fname);
            #[cfg(not(windows))]
            let parsed = fname
                .strip_prefix(PLUGIN_PREFIX)
                .filter(|name| is_valid_plugin_name(name))
                .map(|name| (0_u8, name.to_owned()));
            let Some((priority, name)) = parsed else {
                continue;
            };
            if !is_executable_file(&path) {
                continue;
            }
            dir_candidates.push((priority, name, path));
        }
        dir_candidates.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        for (_, name, path) in dir_candidates {
            if seen.iter().any(|s| s == &name) {
                continue;
            }
            if let Ok(adapter) = PluginAdapter::new(name.clone(), path) {
                seen.push(name);
                adapters.push(adapter);
            }
        }
    }
    adapters.sort_by(|a, b| a.name.cmp(&b.name));
    adapters
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        // A mode bit for a different principal must not authorize creating an
        // executable private copy. Ask the OS to check this caller, including ACLs.
        Command::new("/bin/test")
            .arg("-x")
            .arg(path)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }
    #[cfg(windows)]
    {
        path.extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| {
                ext.eq_ignore_ascii_case("exe")
                    || ext.eq_ignore_ascii_case("cmd")
                    || ext.eq_ignore_ascii_case("bat")
            })
    }
    #[cfg(not(any(unix, windows)))]
    {
        true
    }
}

#[derive(Debug, Deserialize)]
struct PluginDiscoverItem {
    native_id: String,
    title: String,
    #[serde(default)]
    cwd: Option<PathBuf>,
    #[serde(default)]
    repo_id: Option<String>,
    #[serde(default)]
    updated_at: String,
}

#[derive(Debug, Deserialize)]
struct PluginEventItem {
    span_id: String,
    #[serde(default)]
    parent_span_id: Option<String>,
    ts: String,
    actor: Actor,
    #[serde(rename = "type")]
    event_type: EventType,
    #[serde(default)]
    tool_name: Option<String>,
    #[serde(default)]
    exit_code: Option<i32>,
    #[serde(default)]
    tokens: Option<u64>,
    #[serde(default)]
    duration_ms: Option<u64>,
    content: String,
    #[serde(default)]
    reasoning: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PluginSessionPayload {
    native_id: String,
    title: String,
    #[serde(default)]
    cwd: Option<PathBuf>,
    #[serde(default)]
    repo_id: Option<String>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    base_commit: Option<String>,
    #[serde(default)]
    final_commit: Option<String>,
    #[serde(default)]
    created_at: String,
    #[serde(default)]
    updated_at: String,
    #[serde(default)]
    models: Vec<String>,
    #[serde(default)]
    outcome: Option<String>,
    #[serde(default)]
    parent_session_id: Option<String>,
    #[serde(default)]
    source_path: Option<PathBuf>,
    events: Vec<PluginEventItem>,
}

impl SourceAdapter for PluginAdapter {
    fn source_name(&self) -> &str {
        &self.name
    }

    fn discover(&self) -> Result<Vec<DiscoveredSession>, AdapterError> {
        let out = self.run_plugin(&["discover"])?;
        let text = String::from_utf8(out)
            .map_err(|_| AdapterError::PluginProtocol("non-utf8 stdout".into()))?;
        let mut sessions = Vec::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let item: PluginDiscoverItem = serde_json::from_str(line)
                .map_err(|_| AdapterError::PluginProtocol("bad discover line".into()))?;
            if !is_valid_plugin_native_id(&item.native_id) {
                return Err(AdapterError::PluginProtocol(
                    "invalid plugin native_id in discover output".to_owned(),
                ));
            }
            sessions.push(DiscoveredSession {
                source: self.name.clone(),
                native_id: item.native_id,
                title: item.title,
                cwd: item.cwd,
                repo_id: normalize_repo_id(item.repo_id.as_deref()),
                updated_at: item.updated_at,
            });
        }
        Ok(sessions)
    }

    fn load_session(&self, native_id: &str) -> Result<SourceSession, AdapterError> {
        if !is_valid_plugin_native_id(native_id) {
            return Err(AdapterError::PluginProtocol(
                "invalid plugin native_id".into(),
            ));
        }
        let out = self.run_plugin(&["load", native_id])?;
        let raw_bytes = Bytes::from(out);
        let payload: PluginSessionPayload = serde_json::from_slice(&raw_bytes)
            .map_err(|_| AdapterError::PluginProtocol("bad load json".into()))?;
        if payload.native_id != native_id {
            return Err(AdapterError::PluginProtocol(
                "plugin returned mismatched native_id".into(),
            ));
        }

        let events: Vec<RawAdapterEvent> = payload
            .events
            .into_iter()
            .map(|e| RawAdapterEvent {
                check_basis: docket_spec::CheckBasis::PluginExitCode,
                span_id: e.span_id,
                parent_span_id: e.parent_span_id,
                ts: e.ts,
                source: self.name.clone(),
                actor: e.actor,
                event_type: e.event_type,
                tool_name: e.tool_name,
                exit_code: e.exit_code,
                tokens: e.tokens,
                duration_ms: e.duration_ms,
                raw_content: e.content,
                reasoning: e.reasoning,
            })
            .collect();
        let first_user_text = events
            .iter()
            .find(|e| e.actor == Actor::User && !e.raw_content.is_empty())
            .map_or_else(String::new, |e| e.raw_content.clone());
        let raw_sha256 = sha256_digest(&raw_bytes)?;
        let raw_filename = SafeFilename::parse(format!(
            "{}_{}.json",
            self.name,
            safe_id_part(&payload.native_id)
        ))?;

        let repo_id = normalize_repo_id(payload.repo_id.as_deref()).or_else(|| {
            payload
                .cwd
                .as_deref()
                .and_then(crate::infer_repo_id_from_cwd)
        });
        let parent_session_id = payload
            .parent_session_id
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        Ok(SourceSession {
            source: self.name.clone(),
            native_id: payload.native_id.clone(),
            title: payload.title,
            cwd: payload.cwd,
            repo_id,
            branch: payload.branch,
            base_commit: payload.base_commit,
            final_commit: payload.final_commit,
            created_at: payload.created_at,
            updated_at: payload.updated_at,
            models: payload.models,
            linked_native_ids: Vec::new(),
            parent_session_id,
            first_user_text,
            outcome_origin: if payload.outcome.is_some() {
                docket_spec::OutcomeOrigin::PluginReported
            } else {
                docket_spec::OutcomeOrigin::PluginDefault
            },
            outcome: payload.outcome.unwrap_or_else(|| "success".to_owned()),
            raw_artifact: RawArtifactPayload {
                artifact_id: format!("{}:{}", self.name, payload.native_id),
                source: self.name.clone(),
                storage_kind: "plugin_export".to_owned(),
                source_path: payload.source_path.unwrap_or_else(|| self.binary.clone()),
                raw_filename,
                raw_data: crate::RawArtifactData::Single(raw_bytes),
                raw_sha256,
            },
            extra_raw_artifacts: Vec::new(),
            events,
        })
    }
}
