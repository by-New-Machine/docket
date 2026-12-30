use std::path::{Path, PathBuf};
use std::process::Command;

use crate::AdapterError;

const MAX_INPUTS: usize = 16;

#[cfg(any(target_os = "macos", target_os = "linux"))]
mod cleanup;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod snapshot;

/// Denied paths are additional exclusions. They never grant filesystem access.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PluginSandboxConfig {
    deny_read_paths: Vec<PathBuf>,
    inputs: Vec<PathBuf>,
}

impl std::fmt::Debug for PluginSandboxConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginSandboxConfig")
            .field("input_count", &self.inputs.len())
            .finish_non_exhaustive()
    }
}

impl PluginSandboxConfig {
    #[must_use]
    pub fn with_deny_read_paths(mut self, paths: impl IntoIterator<Item = PathBuf>) -> Self {
        self.deny_read_paths.extend(paths);
        self
    }

    /// Grant only these regular files to the selected executable.
    #[must_use]
    pub fn with_input_files(mut self, files: impl IntoIterator<Item = PathBuf>) -> Self {
        self.inputs.extend(files);
        self
    }
}

/// Clones of one adapter share the same frozen executable and input bytes.
#[derive(Clone, Default)]
pub(super) struct Sandbox {
    config: PluginSandboxConfig,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    prepared: std::sync::Arc<std::sync::OnceLock<std::io::Result<snapshot::Prepared>>>,
}

impl Sandbox {
    pub(super) fn new(config: PluginSandboxConfig) -> Self {
        Self {
            config,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            prepared: std::sync::Arc::default(),
        }
    }

    pub(super) fn command(&self, binary: &Path, args: &[&str]) -> Result<Command, AdapterError> {
        if self.config.inputs.len() > MAX_INPUTS {
            return Err(AdapterError::PluginInputRejected);
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            // Refuse UNC and device paths before any resolution, metadata lookup or spawn.
            let _ = (binary, args);
            Err(AdapterError::PluginSandboxUnavailable)
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        self.isolated_command(binary, args)
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn isolated_command(&self, binary: &Path, args: &[&str]) -> Result<Command, AdapterError> {
        use std::os::unix::process::CommandExt;

        let prepared = self
            .prepared
            .get_or_init(|| snapshot::prepare(binary, &self.config))
            .as_ref()
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::Unsupported => AdapterError::PluginSandboxUnavailable,
                _ => AdapterError::PluginInputRejected,
            })?;
        let stage = prepared.stage.path();
        #[cfg(target_os = "linux")]
        let (mut command, path) = (
            linux::command(stage, args, &prepared.denied)?,
            "/usr/bin:/bin",
        );
        #[cfg(target_os = "macos")]
        let (mut command, path) = (macos::command(stage, args, &prepared.denied)?, macos::PATH);
        command
            .process_group(0)
            .env_clear()
            .env("PATH", path)
            .env("LC_ALL", "C")
            .env("PYTHONNOUSERSITE", "1")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .env(
                "DOCKET_PLUGIN_INPUT_COUNT",
                self.config.inputs.len().to_string(),
            );
        for i in 0..self.config.inputs.len() {
            command.env(format!("DOCKET_PLUGIN_INPUT_{i}"), format!("./input-{i}"));
        }
        Ok(command)
    }
}
