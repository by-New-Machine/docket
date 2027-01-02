use std::collections::{BTreeMap, btree_map::Entry};
use std::path::{Path, PathBuf};

use clap::{Args, ValueEnum};
use docket_adapters::{
    AcpAdapter, AgyAdapter, ClaudeAdapter, CodexAdapter, CopilotAdapter, GeminiCliAdapter,
    GrokAdapter, HermesAdapter, OpenCodeAdapter, PiAdapter, T3Adapter, ZedAdapter,
};
use docket_pipeline::{
    AdapterError, CompiledPolicyRules, DiscoveredSession, PluginAdapter, PluginSandboxConfig,
    PolicySessionTarget, SourceAdapter, discover_plugin_adapters,
};
use docket_redact::{RedactionEngine, Redactor};
use docket_spec::{ArchivePolicy, Classification};
use serde::Serialize;

use super::{CommandResult, failure, invalid_argument, json_output};
use crate::paths::{self, VaultPaths};

/// Select an adapter family for discovery and synchronization.
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum Source {
    /// T3 Code threads.
    T3,
    /// Codex threads and rollouts.
    Codex,
    /// Claude Code project logs.
    Claude,
    /// Sessions from the local opencode.db database.
    #[value(name = "opencode")]
    OpenCode,
    /// Gemini CLI chat recordings.
    #[value(name = "gemini-cli")]
    GeminiCli,
    /// Zed agent threads.
    Zed,
    /// Pi coding agent sessions.
    Pi,
    /// Hermes agent sessions.
    Hermes,
    /// GitHub Copilot CLI sessions.
    Copilot,
    /// Antigravity standalone and T3-managed sessions.
    Agy,
    /// Universal ACP JSON-RPC 2.0 session logs.
    Acp,
    /// Grok Build sessions.
    Grok,
    /// Executable docket-adapter-* plugins on PATH.
    Plugin,
}

/// Overrides for read-only native session sources.
#[derive(Debug, Default, Args)]
pub struct SourcePaths {
    /// Read T3 threads from this SQLite database.
    #[arg(long, value_name = "PATH")]
    pub t3_db: Option<PathBuf>,
    /// Read Codex state and rollouts from this directory.
    #[arg(long, value_name = "PATH")]
    pub codex_dir: Option<PathBuf>,
    /// Read Claude Code project logs from this directory.
    #[arg(long, value_name = "PATH")]
    pub claude_dir: Option<PathBuf>,
    /// Read sessions from this opencode.db SQLite database.
    #[arg(long, value_name = "PATH")]
    pub opencode_db: Option<PathBuf>,
    /// Read Gemini CLI chats from this directory (default: ~/.gemini/tmp).
    #[arg(long, value_name = "PATH")]
    pub gemini_dir: Option<PathBuf>,
    /// Read Zed agent threads from this SQLite database.
    #[arg(long, value_name = "PATH")]
    pub zed_db: Option<PathBuf>,
    /// Read Pi coding agent sessions from this directory.
    #[arg(long, value_name = "PATH")]
    pub pi_dir: Option<PathBuf>,
    /// Read Hermes agent sessions from this SQLite database.
    #[arg(long, value_name = "PATH")]
    pub hermes_db: Option<PathBuf>,
    #[arg(
        long,
        value_name = "PATH",
        help = "Read GitHub Copilot CLI sessions from this directory [env: DOCKET_COPILOT_DIR]"
    )]
    pub copilot_dir: Option<PathBuf>,
    #[arg(
        long,
        value_name = "PATH",
        help = "Read Antigravity sessions from this directory [env: DOCKET_AGY_DIR]"
    )]
    pub agy_dir: Option<PathBuf>,
    #[arg(
        long,
        value_name = "PATH",
        help = "Read ACP JSON-RPC session logs from this directory [env: DOCKET_ACP_DIR]"
    )]
    pub acp_dir: Option<PathBuf>,
    #[arg(
        long,
        value_name = "PATH",
        help = "Read Grok Build sessions from this directory [env: DOCKET_GROK_DIR]"
    )]
    pub grok_dir: Option<PathBuf>,
}

pub(super) fn reserved(name: &str) -> bool {
    matches!(
        name,
        "t3" | "codex"
            | "claude"
            | "opencode"
            | "gemini-cli"
            | "zed"
            | "pi"
            | "hermes"
            | "copilot"
            | "agy"
            | "acp"
            | "grok"
    )
}

pub(super) fn is_regular_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
}

pub(super) fn is_regular_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

pub(super) fn codex_state(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            entry
                .file_name()
                .to_str()
                .and_then(|n| n.strip_prefix("state_"))
                .and_then(|n| n.strip_suffix(".sqlite"))
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                && entry.file_type().is_ok_and(|kind| kind.is_file())
        })
    })
}

impl SourcePaths {
    pub(super) fn t3_db(&self) -> PathBuf {
        self.t3_db.clone().unwrap_or_else(paths::default_t3_db)
    }
    pub(super) fn codex_dir(&self) -> PathBuf {
        self.codex_dir
            .clone()
            .unwrap_or_else(paths::default_codex_dir)
    }
    pub(super) fn claude_dir(&self) -> PathBuf {
        self.claude_dir
            .clone()
            .unwrap_or_else(paths::default_claude_dir)
    }
    pub(super) fn opencode_db(&self) -> PathBuf {
        self.opencode_db
            .clone()
            .unwrap_or_else(paths::default_opencode_db)
    }
    pub(super) fn gemini_dir(&self) -> PathBuf {
        self.gemini_dir
            .clone()
            .unwrap_or_else(paths::default_gemini_dir)
    }
    pub(super) fn zed_db(&self) -> PathBuf {
        self.zed_db.clone().unwrap_or_else(paths::default_zed_db)
    }
    pub(super) fn pi_dir(&self) -> PathBuf {
        self.pi_dir.clone().unwrap_or_else(paths::default_pi_dir)
    }
    pub(super) fn hermes_db(&self) -> PathBuf {
        self.hermes_db
            .clone()
            .unwrap_or_else(paths::default_hermes_db)
    }
    pub(crate) fn copilot_explicit(&self) -> bool {
        self.copilot_dir.is_some() || paths::env_copilot_dir().is_some()
    }
    pub(crate) fn agy_explicit(&self) -> bool {
        self.agy_dir.is_some() || paths::env_agy_dir().is_some()
    }
    pub(crate) fn resolve_copilot_dir(&self) -> Result<(PathBuf, bool), String> {
        if let Some(dir) = &self.copilot_dir {
            return Ok((dir.clone(), true));
        }
        if let Some(env_dir) = paths::env_copilot_dir() {
            return env_dir.map(|dir| (dir, true));
        }
        Ok((paths::default_copilot_dir(), false))
    }
    pub(crate) fn resolve_agy_adapter(&self) -> Result<(Option<AgyAdapter>, bool), String> {
        if let Some(dir) = &self.agy_dir {
            return Ok((Some(AgyAdapter::new(dir.clone())), true));
        }
        if let Some(env_dir) = paths::env_agy_dir() {
            return env_dir.map(|dir| (Some(AgyAdapter::new(dir)), true));
        }
        let roots = paths::default_agy_dirs();
        let adapter = (!roots.is_empty()).then(|| AgyAdapter::from_roots(roots));
        Ok((adapter, false))
    }
    pub(crate) fn acp_explicit(&self) -> bool {
        self.acp_dir.is_some() || paths::env_acp_dir().is_some()
    }
    pub(crate) fn grok_explicit(&self) -> bool {
        self.grok_dir.is_some() || paths::env_grok_dir().is_some()
    }
    pub(crate) fn resolve_acp_dir(&self) -> Result<(PathBuf, bool), String> {
        if let Some(dir) = &self.acp_dir {
            return Ok((dir.clone(), true));
        }
        if let Some(env_dir) = paths::env_acp_dir() {
            return env_dir.map(|dir| (dir, true));
        }
        Ok((paths::default_acp_dir(), false))
    }
    pub(crate) fn resolve_grok_dir(&self) -> Result<(PathBuf, bool), String> {
        if let Some(dir) = &self.grok_dir {
            return Ok((dir.clone(), true));
        }
        if let Some(env_dir) = paths::env_grok_dir() {
            return env_dir.map(|dir| (dir, true));
        }
        Ok((paths::default_grok_dir(), false))
    }

    pub(crate) fn adapters(
        &self,
        source: Option<Source>,
        plugin_sandbox: &PluginSandboxConfig,
    ) -> Result<Vec<Box<dyn SourceAdapter>>, String> {
        let mut adapters: Vec<Box<dyn SourceAdapter>> = Vec::new();
        let wanted = |kind| source.is_none_or(|selected| selected == kind);
        if wanted(Source::T3) && (self.t3_db.is_some() || self.t3_db().is_file()) {
            adapters.push(Box::new(T3Adapter::new(self.t3_db())));
        }
        if wanted(Source::Codex) && (self.codex_dir.is_some() || codex_state(&self.codex_dir())) {
            adapters.push(Box::new(CodexAdapter::new(self.codex_dir())));
        }
        if wanted(Source::Claude)
            && (self.claude_dir.is_some() || is_regular_dir(&self.claude_dir()))
        {
            adapters.push(Box::new(ClaudeAdapter::new(self.claude_dir())));
        }
        if wanted(Source::OpenCode)
            && (self.opencode_db.is_some() || is_regular_file(&self.opencode_db()))
        {
            adapters.push(Box::new(OpenCodeAdapter::new(self.opencode_db())));
        }
        if wanted(Source::GeminiCli) && (self.gemini_dir.is_some() || self.gemini_dir().is_dir()) {
            adapters.push(Box::new(GeminiCliAdapter::new(self.gemini_dir())));
        }
        if wanted(Source::Zed) && (self.zed_db.is_some() || self.zed_db().is_file()) {
            adapters.push(Box::new(ZedAdapter::new(self.zed_db())));
        }
        if wanted(Source::Pi) && (self.pi_dir.is_some() || self.pi_dir().is_dir()) {
            adapters.push(Box::new(PiAdapter::new(self.pi_dir())));
        }
        if wanted(Source::Hermes) && (self.hermes_db.is_some() || self.hermes_db().is_file()) {
            adapters.push(Box::new(HermesAdapter::new(self.hermes_db())));
        }
        if wanted(Source::Copilot) {
            let (dir, explicit) = self.resolve_copilot_dir()?;
            if explicit || is_regular_dir(&dir) {
                adapters.push(Box::new(CopilotAdapter::new(dir)));
            }
        }
        if wanted(Source::Agy)
            && let (Some(adapter), _) = self.resolve_agy_adapter()?
        {
            adapters.push(Box::new(adapter));
        }
        if wanted(Source::Acp) {
            let (dir, explicit) = self.resolve_acp_dir()?;
            if explicit || is_regular_dir(&dir) {
                adapters.push(Box::new(AcpAdapter::new(dir)));
            }
        }
        if wanted(Source::Grok) {
            let (dir, explicit) = self.resolve_grok_dir()?;
            if explicit || is_regular_dir(&dir) {
                adapters.push(Box::new(GrokAdapter::new(dir)));
            }
        }
        if wanted(Source::Plugin) {
            for plugin in discover_plugin_adapters() {
                if !reserved(plugin.source_name()) {
                    adapters.push(Box::new(plugin.with_sandbox(plugin_sandbox.clone())));
                }
            }
        }
        Ok(adapters)
    }
}

/// Bind grants to one explicit plugin, never to the list of PATH candidates.
#[derive(Debug, Args)]
pub struct PluginArgs {
    /// Select one adapter executable instead of scanning PATH.
    #[arg(long = "plugin-bin", value_name = "PATH")]
    pub binary: Option<PathBuf>,
    /// Identify the selected plugin in this archive.
    #[arg(long = "plugin-name", value_name = "NAME")]
    pub name: Option<String>,
    /// Grant this plugin a read-only copy of one input file. Repeat for more files.
    #[arg(long = "plugin-input", value_name = "FILE")]
    pub input_files: Vec<PathBuf>,
}

impl PluginArgs {
    pub(super) fn selected(&self) -> bool {
        self.binary.is_some() || self.name.is_some() || !self.input_files.is_empty()
    }

    pub(super) fn adapter(
        &self,
        paths: &VaultPaths,
        extra: Vec<PathBuf>,
    ) -> CommandResult<PluginAdapter> {
        let (Some(bin), Some(name)) = (&self.binary, &self.name) else {
            return Err(invalid_argument(
                "explicit plugin selection requires --plugin-bin and --plugin-name",
            ));
        };
        if reserved(name) {
            return Err(invalid_argument(
                "plugin name is reserved for a built-in adapter",
            ));
        }
        let mut sandbox = paths.plugin_sandbox().with_deny_read_paths(extra);
        if !self.input_files.is_empty() {
            if bin
                .parent()
                .is_none_or(|parent| parent.as_os_str().is_empty())
            {
                return Err(invalid_argument(
                    "--plugin-input requires an explicit --plugin-bin path",
                ));
            }
            sandbox = sandbox
                .with_deny_read_paths(paths.options.plugin_exclusions(paths)?)
                .with_input_files(self.input_files.clone());
        }
        Ok(PluginAdapter::new(name, bin.clone())
            .map_err(|_| invalid_argument("invalid adapter plugin name"))?
            .with_sandbox(sandbox))
    }
}

/// Session selection shared by discover and sync.
#[derive(Debug, Args)]
pub struct DiscoverArgs {
    /// Scan one adapter family (default: all detected sources).
    #[arg(long, value_enum)]
    pub source: Option<Source>,
    #[command(flatten)]
    pub plugin: PluginArgs,
    #[command(flatten)]
    pub inputs: SourcePaths,
}

impl DiscoverArgs {
    pub(super) fn adapters(
        &self,
        paths: &VaultPaths,
        extra: Vec<PathBuf>,
    ) -> CommandResult<Vec<Box<dyn SourceAdapter>>> {
        if self.plugin.selected() {
            if self.source.is_some_and(|s| s != Source::Plugin) {
                return Err(invalid_argument(
                    "explicit plugin selection conflicts with --source",
                ));
            }
            return Ok(vec![Box::new(self.plugin.adapter(paths, extra)?)]);
        }
        let sandbox = paths.plugin_sandbox().with_deny_read_paths(extra);
        self.inputs
            .adapters(self.source, &sandbox)
            .map_err(invalid_argument)
    }
}

pub(crate) fn adapter_error(error: AdapterError) -> String {
    match error {
        // Plugin stderr and malformed payloads can contain the entire input.
        AdapterError::PluginProtocol(_) => "adapter plugin failed or returned invalid data".into(),
        AdapterError::MalformedRecord(_) => "malformed source record".into(),
        AdapterError::OversizedRecord(_) => "source record exceeds size limit".into(),
        AdapterError::NotFound(_) => "session not found".into(),
        other => other.to_string(),
    }
}

pub(super) fn discover(adapter: &dyn SourceAdapter) -> CommandResult<Vec<DiscoveredSession>> {
    adapter.discover().map_err(|error| {
        failure(format!(
            "{} discovery failed: {}",
            adapter.source_name(),
            adapter_error(error)
        ))
    })
}

#[derive(Serialize)]
struct Session {
    source: String,
    native_id: String,
    title: String,
    updated_at: String,
}

struct DiscoveryPolicy {
    redactor: RedactionEngine,
    restricted: bool,
}

impl DiscoveryPolicy {
    fn for_target(
        cwd: Option<&Path>,
        native_repo_id: Option<&str>,
        user: Option<&(ArchivePolicy, CompiledPolicyRules)>,
    ) -> CommandResult<Self> {
        let local = paths::load_repo_policy(cwd).map_err(invalid_argument)?;
        let effective_user = match user {
            Some((policy, rules)) => {
                let target = PolicySessionTarget::new(native_repo_id, cwd);
                Some(
                    rules
                        .resolve_for_sessions(policy, &[target])
                        .map_err(invalid_argument)?,
                )
            }
            None => None,
        };
        let classification = Classification::resolve_layers(
            None,
            None,
            local.as_ref(),
            effective_user.as_ref(),
            None,
        );
        Ok(Self {
            redactor: super::redactor(effective_user.as_ref(), local.as_ref())?,
            restricted: classification.is_vault_only(),
        })
    }

    fn session(&self, item: &DiscoveredSession) -> Session {
        let clean = |text: &str| crate::terminal_field(&self.redactor.redact(text).text);
        let title = self.redactor.redact(&item.title);
        Session {
            source: clean(&item.source),
            native_id: clean(&item.native_id),
            title: if self.restricted || title.escalated_secret {
                "[vault_only]".into()
            } else {
                crate::terminal_field(&title.text)
            },
            updated_at: clean(&item.updated_at),
        }
    }
}

pub(super) fn run(paths: &VaultPaths, args: &DiscoverArgs, as_json: bool) -> CommandResult {
    let policy = paths.load_validated_policy().map_err(invalid_argument)?;
    let mut cache = BTreeMap::new();
    let mut rows = Vec::new();
    for adapter in args.adapters(paths, Vec::new())? {
        for item in discover(adapter.as_ref())? {
            let cwd = item.cwd.clone().filter(|p| !p.as_os_str().is_empty());
            let native_repo = item.repo_id.clone().filter(|s| !s.is_empty());
            let key = (cwd, native_repo);
            let rules = match cache.entry(key) {
                Entry::Vacant(slot) => {
                    let (slot_cwd, slot_repo) = slot.key();
                    let rules = DiscoveryPolicy::for_target(
                        slot_cwd.as_deref(),
                        slot_repo.as_deref(),
                        policy.as_ref(),
                    )?;
                    slot.insert(rules)
                }
                Entry::Occupied(slot) => slot.into_mut(),
            };
            rows.push(rules.session(&item));
        }
    }
    rows.sort_by(|a, b| {
        b.updated_at
            .cmp(&a.updated_at)
            .then_with(|| (&a.source, &a.native_id).cmp(&(&b.source, &b.native_id)))
    });
    if as_json {
        json_output(&rows)
    } else if rows.is_empty() {
        Ok("No sessions found. Run docket doctor to check detected sources.".to_owned())
    } else {
        Ok(rows
            .iter()
            .map(|row| {
                format!(
                    "{}  {}  {}  {}",
                    row.source, row.native_id, row.updated_at, row.title
                )
            })
            .collect::<Vec<_>>()
            .join("\n"))
    }
}
