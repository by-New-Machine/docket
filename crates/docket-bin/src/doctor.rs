use std::cmp::Reverse;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use docket_index::directory::{MissingDirectory, checked_directory};
use docket_index::{ArchiveClassificationStats, SqliteIndex};
use docket_vault::{AgeSanitizedKeyRing, SanitizedVaultReader};
use docket_vault_raw::AgeRawKeyRing;
use serde::Serialize;

use crate::backend::Backend;
use crate::commands::{SourcePaths, count_orphaned_staging_dirs};
use crate::paths::VaultPaths;

/// Outcome of a single health check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Fail,
    Skip,
}

/// One named health check without credential material.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub name: &'static str,
    pub ok: bool,
    pub status: CheckStatus,
    pub detail: String,
}

impl DoctorCheck {
    fn new(name: &'static str, status: CheckStatus, detail: impl Into<String>) -> Self {
        Self {
            name,
            ok: matches!(status, CheckStatus::Pass),
            status,
            detail: detail.into(),
        }
    }
}

/// Health of the local archive, key binding and detected adapters.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub healthy: bool,
    pub checks: Vec<DoctorCheck>,
}

fn check_dir_private(name: &'static str, path: &Path) -> DoctorCheck {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return DoctorCheck::new(
            name,
            CheckStatus::Fail,
            format!("missing: {}", path.display()),
        );
    };
    if !meta.is_dir() || checked_directory(path, MissingDirectory::Reject).is_err() {
        return DoctorCheck::new(
            name,
            CheckStatus::Fail,
            format!("not a non-symlink directory: {}", path.display()),
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return DoctorCheck::new(
                name,
                CheckStatus::Fail,
                format!("mode {mode:04o} too broad (expected 0700)"),
            );
        }
        DoctorCheck::new(name, CheckStatus::Pass, format!("mode {mode:04o} ok"))
    }
    #[cfg(not(unix))]
    {
        DoctorCheck::new(name, CheckStatus::Pass, "present")
    }
}

fn check_private_file_stat(name: &'static str, path: &Path, ok_suffix: &str) -> DoctorCheck {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return DoctorCheck::new(
            name,
            CheckStatus::Fail,
            format!("missing: {}", path.display()),
        );
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return DoctorCheck::new(
            name,
            CheckStatus::Fail,
            "must be a regular non-symlink file",
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return DoctorCheck::new(
                name,
                CheckStatus::Fail,
                format!("mode {mode:04o} too broad (expected 0600)"),
            );
        }
        DoctorCheck::new(
            name,
            CheckStatus::Pass,
            format!("mode {mode:04o} {ok_suffix}"),
        )
    }
    #[cfg(not(unix))]
    {
        DoctorCheck::new(name, CheckStatus::Pass, format!("present ({ok_suffix})"))
    }
}

fn check_local_sources(inputs: &SourcePaths) -> DoctorCheck {
    let mut sources = Vec::new();
    let mut ok = true;
    let plugin_sandbox = docket_pipeline::PluginSandboxConfig::default();
    let ordered_sources = [
        crate::commands::Source::T3,
        crate::commands::Source::Codex,
        crate::commands::Source::Claude,
        crate::commands::Source::OpenCode,
        crate::commands::Source::GeminiCli,
        crate::commands::Source::Zed,
        crate::commands::Source::Pi,
        crate::commands::Source::Hermes,
        crate::commands::Source::Copilot,
        crate::commands::Source::Agy,
        crate::commands::Source::Acp,
        crate::commands::Source::Grok,
        crate::commands::Source::Plugin,
    ];
    for kind in ordered_sources {
        let adapters = match inputs.adapters(Some(kind), &plugin_sandbox) {
            Ok(list) => list,
            Err(error) => {
                ok = false;
                let label = match kind {
                    crate::commands::Source::Copilot => "copilot",
                    crate::commands::Source::Agy => "agy",
                    crate::commands::Source::Acp => "acp",
                    crate::commands::Source::Grok => "grok",
                    _ => "source",
                };
                sources.push(format!("{label} discovery failed: {error}"));
                continue;
            }
        };
        for adapter in adapters {
            let name = adapter.source_name();
            let explicit = match name {
                "t3" => inputs.t3_db.is_some(),
                "codex" => inputs.codex_dir.is_some(),
                "claude" => inputs.claude_dir.is_some(),
                "opencode" => inputs.opencode_db.is_some(),
                "gemini-cli" => inputs.gemini_dir.is_some(),
                "zed" => inputs.zed_db.is_some(),
                "pi" => inputs.pi_dir.is_some(),
                "hermes" => inputs.hermes_db.is_some(),
                "copilot" => inputs.copilot_explicit(),
                "agy" => inputs.agy_explicit(),
                "acp" => inputs.acp_explicit(),
                "grok" => inputs.grok_explicit(),
                _ => {
                    // Health checks list installed plugins without executing third-party code.
                    sources.push(format!("plugin:{name}"));
                    continue;
                }
            };
            if explicit {
                match adapter.discover() {
                    Ok(items) => sources.push(format!("{name} ({} sessions)", items.len())),
                    Err(error) => {
                        ok = false;
                        sources.push(format!(
                            "{name} discovery failed: {}",
                            crate::commands::adapter_error(error)
                        ));
                    }
                }
            } else {
                sources.push(name.to_owned());
            }
        }
    }
    let status = if ok {
        CheckStatus::Pass
    } else {
        CheckStatus::Fail
    };
    DoctorCheck::new(
        "local_sources_detected",
        status,
        if sources.is_empty() {
            "none detected".into()
        } else {
            sources.join(", ")
        },
    )
}

fn format_archive_classification(stats: &ArchiveClassificationStats) -> String {
    const MAX_SHOWN: usize = 5;
    if stats.total_cases == 0 {
        return "0 cases indexed".into();
    }
    let mut detail = format!(
        "vault_only={} (client_nda={}, secret={}), missing_repo_id={}",
        stats.vault_only_cases,
        stats.client_nda_cases,
        stats.secret_only_cases,
        stats.missing_repo_id_cases
    );
    if stats.missing_repo_id_cases > 0 {
        let mut by_source: Vec<(&str, u64)> = stats
            .missing_repo_by_source
            .iter()
            .map(|(source, count)| (source.as_str(), *count))
            .collect();
        by_source.sort_by(|a, b| (Reverse(a.1), a.0).cmp(&(Reverse(b.1), b.0)));
        let mut parts: Vec<String> = by_source
            .iter()
            .take(MAX_SHOWN)
            .map(|(source, count)| format!("{source}={count}"))
            .collect();
        if by_source.len() > MAX_SHOWN {
            let extra: u64 = by_source.iter().skip(MAX_SHOWN).map(|(_, c)| *c).sum();
            parts.push(format!("+{extra} more"));
        }
        let _ = write!(
            detail,
            " (vault_only={}; sources: {})",
            stats.vault_only_missing_repo_id,
            parts.join(", ")
        );
    }
    detail
}

fn check_sqlite_index(paths: &VaultPaths, index_stat_ok: bool) -> (DoctorCheck, DoctorCheck) {
    if !index_stat_ok {
        return (
            DoctorCheck::new(
                "sqlite_index",
                CheckStatus::Skip,
                "skipped: index_db_perms check failed",
            ),
            DoctorCheck::new(
                "archive_classification",
                CheckStatus::Skip,
                "skipped: index_db_perms check failed",
            ),
        );
    }
    match SqliteIndex::open_readonly(&paths.index_db) {
        Ok(idx) => match idx.integrity_check() {
            Ok(false) => (
                DoctorCheck::new(
                    "sqlite_index",
                    CheckStatus::Fail,
                    "PRAGMA integrity_check failed",
                ),
                DoctorCheck::new(
                    "archive_classification",
                    CheckStatus::Skip,
                    "skipped: sqlite_index check failed",
                ),
            ),
            Err(e) => (
                DoctorCheck::new("sqlite_index", CheckStatus::Fail, e.to_string()),
                DoctorCheck::new(
                    "archive_classification",
                    CheckStatus::Skip,
                    "skipped: sqlite_index check failed",
                ),
            ),
            Ok(true) => match idx.stats() {
                Err(e) => (
                    DoctorCheck::new("sqlite_index", CheckStatus::Fail, e.to_string()),
                    DoctorCheck::new(
                        "archive_classification",
                        CheckStatus::Skip,
                        "skipped: sqlite_index check failed",
                    ),
                ),
                Ok(stats) => {
                    let sqlite_check = DoctorCheck::new(
                        "sqlite_index",
                        CheckStatus::Pass,
                        format!(
                            "integrity_check=ok (cases={}, searchable={}, vault_only={}, verified_revs={})",
                            stats.total_cases,
                            stats.searchable_cases,
                            stats.vault_only_cases,
                            stats.verified_revisions
                        ),
                    );
                    let classification_check = match idx.classification_stats() {
                        Ok(classification) => DoctorCheck::new(
                            "archive_classification",
                            CheckStatus::Pass,
                            format_archive_classification(&classification),
                        ),
                        Err(e) => DoctorCheck::new(
                            "archive_classification",
                            CheckStatus::Fail,
                            e.to_string(),
                        ),
                    };
                    (sqlite_check, classification_check)
                }
            },
        },
        Err(e) => (
            DoctorCheck::new("sqlite_index", CheckStatus::Fail, e.to_string()),
            DoctorCheck::new(
                "archive_classification",
                CheckStatus::Skip,
                "skipped: sqlite_index check failed",
            ),
        ),
    }
}

fn check(name: &'static str, result: Result<String, String>) -> DoctorCheck {
    match result {
        Ok(detail) => DoctorCheck::new(name, CheckStatus::Pass, detail),
        Err(message) => DoctorCheck::new(name, CheckStatus::Fail, message),
    }
}

async fn check_binding(paths: &VaultPaths, ready: bool) -> DoctorCheck {
    if !ready {
        return DoctorCheck::new(
            "split_key_cas_vault",
            CheckStatus::Skip,
            "skipped because key or vault path checks failed",
        );
    }
    check("split_key_cas_vault", verify_binding(paths).await)
}

async fn verify_binding(paths: &VaultPaths) -> Result<String, String> {
    let sanitized = AgeSanitizedKeyRing::load_file(&paths.sanitized_key)
        .map_err(|_| "invalid keys/sanitized.agekey")?;
    let raw = AgeRawKeyRing::load_file(&paths.raw_key).map_err(|_| "invalid keys/raw.agekey")?;
    let vault = Backend::open(paths).map_err(|(_, msg)| msg)?;
    let meta = vault
        .get_vault_meta()
        .await
        .map_err(|_| "cannot read vault.meta.json")?;
    meta.validate()
        .map_err(|_| "invalid vault.meta.json format or split-key recipients")?;
    if meta.sanitized_recipient != sanitized.recipient_string() {
        return Err("keys/sanitized.agekey does not match vault.meta.json".into());
    }
    if meta.raw_recipient != raw.recipient_string() {
        return Err("keys/raw.agekey does not match vault.meta.json".into());
    }
    if meta.format_version != "0.2" || meta.hash_algorithm != "blake3" {
        return Err("unsupported vault format or hash algorithm".into());
    }
    Ok("both keys parse and match distinct public recipients in vault.meta.json".into())
}

fn check_policy(paths: &VaultPaths) -> Result<String, String> {
    if paths.load_validated_policy()?.is_none() {
        return Ok("no policy.toml, using defaults".into());
    }
    Ok("valid policy.toml".into())
}

fn check_staging_orphans(paths: &VaultPaths, ready: bool) -> DoctorCheck {
    if !ready {
        return DoctorCheck::new(
            "staging_orphans",
            CheckStatus::Skip,
            "skipped: staging_dir or sqlite_index check failed",
        );
    }
    let idx = match SqliteIndex::open_readonly(&paths.index_db) {
        Ok(idx) => idx,
        Err(e) => return DoctorCheck::new("staging_orphans", CheckStatus::Fail, e.to_string()),
    };
    match count_orphaned_staging_dirs(paths, &idx) {
        Ok(0) => DoctorCheck::new(
            "staging_orphans",
            CheckStatus::Pass,
            "0 orphaned staging directories",
        ),
        Ok(n) => DoctorCheck::new(
            "staging_orphans",
            CheckStatus::Fail,
            format!(
                "{n} orphaned plaintext staging director{} absent from index.sqlite",
                if n == 1 { "y" } else { "ies" }
            ),
        ),
        Err(e) => DoctorCheck::new("staging_orphans", CheckStatus::Fail, e),
    }
}

/// Check the archive and list available adapters without opening native sessions.
pub async fn run_doctor(paths: &VaultPaths) -> DoctorReport {
    run_with_sources(paths, &SourcePaths::default()).await
}

pub(crate) async fn run_with_sources(paths: &VaultPaths, inputs: &SourcePaths) -> DoctorReport {
    let home = check_dir_private("vault_home_dir", &paths.root);
    let keys = check_dir_private("keys_dir", &paths.keys_dir);
    let vault = match paths.options.is_local(paths) {
        Ok(true) => check_dir_private("vault_dir", &paths.vault_dir),
        Ok(false) => check("vault_backend", Ok("remote backend configured".into())),
        Err((_, error)) => check("vault_backend", Err(error)),
    };
    let sanitized = check_private_file_stat("sanitized_key_perms", &paths.sanitized_key, "ok");
    let raw = check_private_file_stat("raw_key_perms", &paths.raw_key, "ok");
    let ready = home.ok && keys.ok && vault.ok && sanitized.ok && raw.ok;
    let index = check_private_file_stat("index_db_perms", &paths.index_db, "ok");
    let (sqlite, archive_classification) = check_sqlite_index(paths, index.ok && home.ok);
    let staging_dir_check = check_dir_private("staging_dir", &paths.staging_dir);
    let staging_orphans = check_staging_orphans(paths, staging_dir_check.ok && sqlite.ok);
    let checks = vec![
        home,
        keys,
        staging_dir_check,
        staging_orphans,
        vault,
        check_dir_private("cache_dir", &paths.cache_dir),
        index,
        sanitized,
        raw,
        sqlite,
        archive_classification,
        check_binding(paths, ready).await,
        check("policy", check_policy(paths)),
        check_local_sources(inputs),
    ];
    let healthy = checks.iter().all(|c| c.ok);
    DoctorReport { healthy, checks }
}
