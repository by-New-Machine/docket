mod initialization;

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::backend::VaultOptions;
use docket_index::directory::{MissingDirectory, checked_directory};
use docket_pipeline::{CompiledPolicyRules, PluginSandboxConfig};
use docket_spec::{ArchivePolicy, is_allowed_local_disk_path, strip_verbatim_disk};
pub use initialization::ensure_vault_initialized;
pub(crate) use initialization::{ensure_private_dir, initialize};

/// Local archive paths and the active primary storage selection.
#[derive(Debug, Clone)]
pub struct VaultPaths {
    pub(crate) options: VaultOptions,
    pub(crate) explicit_vault_dir: bool,
    pub root: PathBuf,
    pub index_db: PathBuf,
    pub staging_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub vault_dir: PathBuf,
    pub keys_dir: PathBuf,
    pub sanitized_key: PathBuf,
    pub raw_key: PathBuf,
    pub policy_file: PathBuf,
}

pub(crate) fn read_regular_text(
    path: &Path,
    label: &str,
    private: bool,
) -> Result<Option<String>, String> {
    let limit = if private { 64 * 1024 } else { 1024 * 1024 };
    read_regular_bytes(path, label, private, limit)?
        .map(|data| {
            String::from_utf8(data).map_err(|_| format!("read {label} failed: invalid UTF-8"))
        })
        .transpose()
}

pub(crate) fn read_regular_bytes(
    path: &Path,
    label: &str,
    private: bool,
    limit: u64,
) -> Result<Option<Vec<u8>>, String> {
    open_regular_file(path, label, private)?
        .map(|file| read_bounded(&file, label, limit))
        .transpose()
}

pub(crate) fn open_regular_file(
    path: &Path,
    label: &str,
    private: bool,
) -> Result<Option<fs::File>, String> {
    if private && let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        checked_directory(parent, MissingDirectory::Allow)
            .map_err(|e| format!("invalid {label} parent: {e}"))?;
    }
    let metadata = match path.symlink_metadata() {
        Ok(meta) if meta.is_file() => meta,
        Ok(_) => return Err(format!("{label} must be a regular non-symlink file")),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("stat {label} failed: {e}")),
    };
    let mut open_opts = fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        open_opts.custom_flags(0x0020_0000);
    }
    let file = open_opts
        .open(path)
        .map_err(|e| format!("open {label} failed: {e}"))?;
    let actual = file
        .metadata()
        .map_err(|e| format!("stat opened {label} failed: {e}"))?;
    if actual.file_type().is_symlink()
        || !actual.is_file()
        || metadata.file_type() != actual.file_type()
    {
        return Err(format!("{label} changed while opening"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (metadata.dev(), metadata.ino()) != (actual.dev(), actual.ino()) {
            return Err(format!("{label} changed while opening"));
        }
        if private && (actual.nlink() != 1 || actual.mode() & 0o077 != 0) {
            return Err(format!(
                "{label} must be a private, single-link file (0600)"
            ));
        }
    }
    Ok(Some(file))
}

pub(crate) fn read_bounded(file: &fs::File, label: &str, limit: u64) -> Result<Vec<u8>, String> {
    if file
        .metadata()
        .map_err(|e| format!("stat {label} failed: {e}"))?
        .len()
        > limit
    {
        return Err(format!("{label} exceeds {limit} bytes"));
    }
    let mut data = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|e| format!("read {label} failed: {e}"))?;
    if data.len() as u64 > limit {
        return Err(format!("{label} exceeds {limit} bytes"));
    }
    Ok(data)
}

pub(crate) fn toml_diagnostic(label: &str, raw: &str, error: &toml::de::Error) -> String {
    let location = error
        .span()
        .and_then(|span| raw.get(..span.start))
        .map_or_default(|prefix| {
            let line = prefix.lines().count().max(1) + usize::from(prefix.ends_with('\n'));
            let column = prefix
                .rsplit('\n')
                .next()
                .map_or(1, |s| s.chars().count() + 1);
            format!(" at line {line}, column {column}")
        });
    // TOML's Display includes the source line and serde can quote input values in message().
    let message = error.message();
    let reason = if message.starts_with("invalid type") {
        message
            .rsplit_once(", expected ")
            .map_or("invalid field type".to_owned(), |(_, expected)| {
                format!("invalid field type, expected {expected}")
            })
    } else if message.starts_with("unknown field") {
        "unknown field".into()
    } else if message.starts_with("unknown variant") {
        "unrecognized value for this field".into()
    } else if message.starts_with("duplicate") {
        "duplicate key or table".into()
    } else if message.contains("unsupported schema_version") {
        "unsupported schema_version, expected 0.1 or 0.2".into()
    } else if message.contains("vault_only")
        || message.contains("entries must be non-empty")
        || message.contains("policy rule")
        || message.contains("path_rules")
        || message.contains("allow_repos")
        || message.contains("allow_paths")
        || message.contains("unmatched_data_rights")
        || message.starts_with("missing field")
    {
        message.to_owned()
    } else {
        message
            .split(['\n', '\r', '\x60', '\'', '"'])
            .next()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("TOML parse error")
            .trim()
            .to_owned()
    };
    format!("invalid {label}{location}: {reason}. Check TOML syntax and fields")
}

fn read_regular_policy_file(path: &Path, label: &str) -> Result<Option<ArchivePolicy>, String> {
    let Some(raw) = read_regular_text(path, label, false)? else {
        return Ok(None);
    };
    toml::from_str::<ArchivePolicy>(&raw)
        .map(Some)
        .map_err(|error| toml_diagnostic(label, &raw, &error))
}

impl VaultPaths {
    /// Resolve explicit paths before environment overrides and platform defaults.
    #[must_use]
    pub fn resolve(override_home: Option<&Path>, override_vault_dir: Option<&Path>) -> Self {
        let non_empty_env = |name: &str| {
            env::var_os(name)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        // ADR-0002: preserve access to legacy TraceVault archives via env and home fallbacks.
        let root = override_home
            .map(Path::to_path_buf)
            .or_else(|| non_empty_env("DOCKET_HOME"))
            .or_else(|| non_empty_env("TRACEVAULT_HOME"))
            .or_else(|| non_empty_env("CASE_VAULT_HOME"))
            .unwrap_or_else(|| {
                let share = default_home_dir().join(".local").join("share");
                let primary = share.join("docket");
                if primary.symlink_metadata().is_ok() {
                    return primary;
                }
                let legacy = share.join("tracevault");
                if legacy.symlink_metadata().is_ok() {
                    return legacy;
                }
                primary
            });

        let explicit_vault = override_vault_dir
            .map(Path::to_path_buf)
            .or_else(|| non_empty_env("DOCKET_VAULT_DIR"));
        let explicit_vault_dir = explicit_vault.is_some();
        let vault_dir = explicit_vault.unwrap_or_else(|| root.join("vault"));
        let keys_dir = root.join("keys");

        Self {
            options: VaultOptions::default(),
            explicit_vault_dir,
            index_db: root.join("index.sqlite"),
            staging_dir: root.join("staging"),
            cache_dir: root.join("cache"),
            sanitized_key: keys_dir.join("sanitized.agekey"),
            raw_key: keys_dir.join("raw.agekey"),
            policy_file: root.join("policy.toml"),
            root,
            vault_dir,
            keys_dir,
        }
    }

    pub(crate) fn checked_root(&self) -> Result<PathBuf, String> {
        let root = checked_directory(&self.root, MissingDirectory::Allow)
            .map_err(|e| format!("invalid vault home: {e}"))?;
        if root.parent().is_none() {
            return Err("vault home must be a dedicated directory".into());
        }
        Ok(root)
    }

    #[must_use]
    pub(crate) fn plugin_sandbox(&self) -> PluginSandboxConfig {
        PluginSandboxConfig::default().with_deny_read_paths([
            self.root.clone(),
            self.vault_dir.clone(),
            self.keys_dir.clone(),
            self.raw_key.clone(),
            self.sanitized_key.clone(),
            self.staging_dir.clone(),
            self.cache_dir.clone(),
            self.index_db.clone(),
        ])
    }

    /// Read and validate an optional user policy, without echoing its contents.
    pub fn load_policy(&self) -> Result<Option<ArchivePolicy>, String> {
        self.checked_root()?;
        read_regular_policy_file(&self.policy_file, "policy.toml")
    }

    /// Read and fully validate user policy including all `repo_rules`, `path_rules`,
    /// redaction regexes, and `exclude_paths` globs.
    pub(crate) fn load_validated_policy(
        &self,
    ) -> Result<Option<(ArchivePolicy, CompiledPolicyRules)>, String> {
        let Some(policy) = self.load_policy()? else {
            return Ok(None);
        };
        let rules = CompiledPolicyRules::compile(&policy).map_err(|e| e.to_string())?;
        Ok(Some((policy, rules)))
    }

    /// Acquire a persistent non-blocking exclusive lock at `<vault_home>/sync.lock`.
    pub(crate) fn acquire_sync_lock(&self) -> Result<fs::File, (u8, String)> {
        let root = self.checked_root().map_err(|e| (2, e))?;
        ensure_private_dir(&root).map_err(|e| (1, e))?;
        let path = root.join("sync.lock");
        let mut options = fs::File::options();
        options.read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(0x0020_0000);
        }
        let file = match options.create_new(true).open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                let meta = path
                    .symlink_metadata()
                    .map_err(|err| (1, format!("stat sync.lock failed: {err}")))?;
                if !meta.is_file() {
                    return Err((1, "sync.lock must be a regular non-symlink file".into()));
                }
                options
                    .create_new(false)
                    .open(&path)
                    .map_err(|err| (1, format!("open sync.lock failed: {err}")))?
            }
            Err(e) => return Err((1, format!("create sync.lock failed: {e}"))),
        };
        verify_private_lock_file(&path, &file)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => {
                return Err((
                    1,
                    "another docket sync is already running (lock held: sync.lock)".into(),
                ));
            }
            Err(fs::TryLockError::Error(e)) => {
                return Err((1, format!("lock sync.lock failed: {e}")));
            }
        }
        verify_private_lock_file(&path, &file)?;
        Ok(file)
    }
}

fn verify_private_lock_file(path: &Path, file: &fs::File) -> Result<(), (u8, String)> {
    let current = path
        .symlink_metadata()
        .map_err(|e| (1, format!("stat sync.lock failed: {e}")))?;
    let opened = file
        .metadata()
        .map_err(|e| (1, format!("stat opened sync.lock failed: {e}")))?;
    if !current.is_file() || opened.file_type().is_symlink() || !opened.is_file() {
        return Err((1, "sync.lock must be a regular non-symlink file".into()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if (opened.dev(), opened.ino()) != (current.dev(), current.ino())
            || opened.nlink() != 1
            || opened.permissions().mode() & 0o077 != 0
        {
            return Err((
                1,
                "sync.lock must be a private, single-link file (0600)".into(),
            ));
        }
    }
    Ok(())
}

pub(crate) fn merge_repo_policies(
    policies: &[ArchivePolicy],
) -> Result<Option<ArchivePolicy>, String> {
    if policies.is_empty() {
        return Ok(None);
    }
    let rights = policies
        .iter()
        .filter_map(ArchivePolicy::explicit_data_rights)
        .max();
    let sensitivity = policies
        .iter()
        .filter_map(ArchivePolicy::explicit_sensitivity)
        .max();
    let allow = policies
        .iter()
        .filter_map(ArchivePolicy::explicit_allow_export)
        .min();
    let extra: BTreeSet<_> = policies
        .iter()
        .flat_map(ArchivePolicy::redact_extra_patterns)
        .collect();
    let exclude: BTreeSet<_> = policies
        .iter()
        .flat_map(ArchivePolicy::exclude_paths)
        .collect();
    let mut merged = json!({
        "schema_version": docket_spec::POLICY_SCHEMA_VERSION,
        "data_rights": rights,
        "default_sensitivity": sensitivity,
        "pseudonymize": policies.iter().any(ArchivePolicy::pseudonymize),
        "redact_extra_patterns": extra,
        "exclude_paths": exclude,
    });
    let restricted = rights == Some(docket_spec::DataRights::ClientNda)
        || sensitivity == Some(docket_spec::Sensitivity::Secret);
    if let Some(grant) = allow.filter(|grant| !*grant || !restricted) {
        merged["allow_export"] = json!(grant);
    }
    serde_json::from_value(merged)
        .map(Some)
        .map_err(|e| e.to_string())
}

fn find_repo_policy_from(start: &Path) -> Result<Option<ArchivePolicy>, String> {
    let mut cur = start;
    for _ in 0..16 {
        let candidate = cur.join(".archive-policy.toml");
        if let Some(policy) = read_regular_policy_file(&candidate, ".archive-policy.toml")? {
            if !policy.repo_rules().is_empty()
                || !policy.path_rules().is_empty()
                || policy.explicit_unmatched_data_rights().is_some()
                || !policy.allow_repos().is_empty()
                || !policy.allow_paths().is_empty()
            {
                return Err(
                    "invalid .archive-policy.toml: repo_rules, path_rules, unmatched_data_rights, allow_repos, and allow_paths are only supported in vault policy.toml"
                        .to_owned(),
                );
            }
            return Ok(Some(policy));
        }
        if cur.join(".git").symlink_metadata().is_ok() {
            break;
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
    }
    Ok(None)
}

/// Find the nearest archive policy up to the repository boundary (checking both lexical and canonical paths).
pub fn load_repo_policy(cwd: Option<&Path>) -> Result<Option<ArchivePolicy>, String> {
    let Some(start) = cwd.filter(|p| is_allowed_local_disk_path(p)) else {
        return Ok(None);
    };
    let start_norm = strip_verbatim_disk(start.to_path_buf());
    let mut found = Vec::new();
    if let Some(policy) = find_repo_policy_from(&start_norm)? {
        found.push(policy);
    }
    if let Some(canonical) = docket_pipeline::canonicalize_deepest_ancestor(start)
        && canonical != start_norm
        && let Some(policy) = find_repo_policy_from(&canonical)?
    {
        found.push(policy);
    }
    merge_repo_policies(&found)
}

/// Home directory used for default session and archive locations.
#[must_use]
pub fn default_home_dir() -> PathBuf {
    if let Some(home) = env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| is_allowed_local_disk_path(p))
    {
        return home;
    }
    #[cfg(windows)]
    if let Some(profile) = env::var_os("USERPROFILE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| is_allowed_local_disk_path(p))
    {
        return profile;
    }
    PathBuf::from(".")
}

/// Default T3 Code state database.
#[must_use]
pub fn default_t3_db() -> PathBuf {
    default_home_dir()
        .join(".t3")
        .join("userdata")
        .join("statev2.sqlite")
}

/// Default Codex state and rollout directory.
#[must_use]
pub fn default_codex_dir() -> PathBuf {
    default_home_dir().join(".codex")
}

/// Default Claude Code project logs.
#[must_use]
pub fn default_claude_dir() -> PathBuf {
    default_home_dir().join(".claude").join("projects")
}

/// Default `OpenCode` session database.
#[must_use]
pub fn default_opencode_db() -> PathBuf {
    default_home_dir()
        .join(".local")
        .join("share")
        .join("opencode")
        .join("opencode.db")
}

/// Default Gemini CLI project directory containing chat recordings.
#[must_use]
pub fn default_gemini_dir() -> PathBuf {
    default_home_dir().join(".gemini").join("tmp")
}

/// Default universal ACP session log directory (`~/.local/share/acp/sessions`).
#[must_use]
pub fn default_acp_dir() -> PathBuf {
    default_home_dir()
        .join(".local")
        .join("share")
        .join("acp")
        .join("sessions")
}

/// Default Grok Build session directory (`~/.grok/sessions`).
#[must_use]
pub fn default_grok_dir() -> PathBuf {
    default_home_dir().join(".grok").join("sessions")
}

/// Default Zed agent thread database for the current platform.
#[must_use]
pub fn default_zed_db() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        default_home_dir()
            .join("Library")
            .join("Application Support")
            .join("Zed")
            .join("threads")
            .join("threads.db")
    }
    #[cfg(target_os = "windows")]
    {
        env::var_os("LOCALAPPDATA")
            .filter(|dir| !dir.is_empty())
            .map(PathBuf::from)
            .filter(|dir| is_allowed_local_disk_path(dir))
            .unwrap_or_else(|| default_home_dir().join("AppData").join("Local"))
            .join("Zed")
            .join("threads")
            .join("threads.db")
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        env::var_os("XDG_DATA_HOME")
            .filter(|dir| !dir.is_empty())
            .map(PathBuf::from)
            .filter(|dir| is_allowed_local_disk_path(dir))
            .unwrap_or_else(|| default_home_dir().join(".local").join("share"))
            .join("zed")
            .join("threads")
            .join("threads.db")
    }
}

/// Default Pi coding agent sessions directory.
#[must_use]
pub fn default_pi_dir() -> PathBuf {
    let non_empty_path = |var: &str| {
        env::var_os(var)
            .filter(|dir| !dir.is_empty())
            .map(PathBuf::from)
            .filter(|dir| is_allowed_local_disk_path(dir))
    };
    if let Some(session_dir) = non_empty_path("PI_CODING_AGENT_SESSION_DIR") {
        return session_dir;
    }
    if let Some(agent_dir) = non_empty_path("PI_CODING_AGENT_DIR") {
        return agent_dir.join("sessions");
    }
    default_home_dir()
        .join(".pi")
        .join("agent")
        .join("sessions")
}

/// Default Hermes agent SQLite state database.
#[must_use]
pub fn default_hermes_db() -> PathBuf {
    if let Some(home) = env::var_os("HERMES_HOME")
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from)
        .filter(|dir| is_allowed_local_disk_path(dir))
    {
        return home.join("state.db");
    }
    #[cfg(target_os = "windows")]
    {
        env::var_os("LOCALAPPDATA")
            .filter(|dir| !dir.is_empty())
            .map(PathBuf::from)
            .filter(|dir| is_allowed_local_disk_path(dir))
            .unwrap_or_else(|| default_home_dir().join("AppData").join("Local"))
            .join("hermes")
            .join("state.db")
    }
    #[cfg(not(target_os = "windows"))]
    {
        default_home_dir().join(".hermes").join("state.db")
    }
}

fn explicit_env_dir(var: &str) -> Option<Result<PathBuf, String>> {
    let raw = env::var_os(var).filter(|dir| !dir.is_empty())?;
    let path = PathBuf::from(raw);
    if !is_allowed_local_disk_path(&path) || docket_spec::has_parent_dir_segment(&path) {
        return Some(Err(format!(
            "{var} must be an absolute local-disk directory path without '..'"
        )));
    }
    Some(Ok(path))
}

/// Explicit GitHub Copilot CLI session state directory from `DOCKET_COPILOT_DIR`, if set.
pub(crate) fn env_copilot_dir() -> Option<Result<PathBuf, String>> {
    explicit_env_dir("DOCKET_COPILOT_DIR")
}

/// Explicit Antigravity root directory from `DOCKET_AGY_DIR`, if set.
pub(crate) fn env_agy_dir() -> Option<Result<PathBuf, String>> {
    explicit_env_dir("DOCKET_AGY_DIR")
}

/// Explicit universal ACP session directory from `DOCKET_ACP_DIR`, if set.
pub(crate) fn env_acp_dir() -> Option<Result<PathBuf, String>> {
    explicit_env_dir("DOCKET_ACP_DIR")
}

/// Explicit Grok Build session directory from `DOCKET_GROK_DIR`, if set.
pub(crate) fn env_grok_dir() -> Option<Result<PathBuf, String>> {
    explicit_env_dir("DOCKET_GROK_DIR")
}

/// Default GitHub Copilot CLI session state directory (`~/.copilot/session-state`).
#[must_use]
pub fn default_copilot_dir() -> PathBuf {
    default_home_dir().join(".copilot").join("session-state")
}

fn is_agy_root_dir(dir: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    let has_brain = fs::symlink_metadata(dir.join("brain"))
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir());
    let has_db = fs::symlink_metadata(dir.join("conversation_summaries.db"))
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file());
    has_brain || has_db
}

/// Default Antigravity session roots (standalone `~/.gemini/antigravity`
/// plus T3-managed `~/.t3/userdata/providers/antigravity/*/antigravity-acp`).
#[must_use]
pub fn default_agy_dirs() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let home = default_home_dir();
    let standalone = home.join(".gemini").join("antigravity");
    if is_agy_root_dir(&standalone) {
        roots.push(standalone);
    }
    let t3_providers = home
        .join(".t3")
        .join("userdata")
        .join("providers")
        .join("antigravity");
    if fs::symlink_metadata(&t3_providers).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
        && let Ok(entries) = fs::read_dir(&t3_providers)
    {
        let mut t3_roots = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if fs::symlink_metadata(&path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
            {
                let acp = path.join("antigravity-acp");
                if is_agy_root_dir(&acp) {
                    t3_roots.push(acp);
                }
            }
        }
        t3_roots.sort();
        roots.extend(t3_roots);
    }
    roots
}
