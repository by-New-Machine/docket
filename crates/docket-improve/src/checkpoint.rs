use docket_index::directory::{MissingDirectory, checked_directory};
use docket_spec::{SafeFilename, looks_like_short_8_3_name};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use crate::{
    EditableSurface, EvalLoop, EvalScope, ImproveError, ScenarioInput, ScenarioRecord,
    output::write_atomic, protected::open_regular,
};

const LIMIT: u64 = 8 * 1024 * 1024;

#[derive(Serialize)]
pub(crate) struct SurfaceCheckpointBinding<'a> {
    pub(crate) surface: &'a EditableSurface,
    pub(crate) canonical_repo_root: &'a Path,
    pub(crate) base_oid: &'a str,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved<T> {
    digest: [u8; 32],
    records: T,
}

pub(crate) struct Checkpoint {
    dir: PathBuf,
    path: PathBuf,
    scope: [u8; 32],
}

fn invalid() -> ImproveError {
    ImproveError::EvalFailed("invalid or incompatible checkpoint".into())
}

#[derive(Default)]
struct HashWriter(Sha256);

impl Write for HashWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn digest(value: impl Serialize) -> Result<[u8; 32], ImproveError> {
    let mut hash = HashWriter::default();
    serde_json::to_writer(&mut hash, &value).map_err(|_| invalid())?;
    Ok(hash.0.finalize().into())
}

fn reject_inside_root(dir: &Path, name: &str, root: &Path) -> Result<(), ImproveError> {
    if dir.starts_with(root) || dir.join(name).starts_with(root) {
        return Err(ImproveError::EvalFailed(
            "store checkpoint outside candidate workspace".into(),
        ));
    }
    Ok(())
}

impl Checkpoint {
    pub(crate) fn new(
        path: &Path,
        runner: &EvalLoop<'_>,
        distinct: bool,
        eval_scope: Option<&EvalScope>,
        surface_binding: Option<&SurfaceCheckpointBinding<'_>>,
    ) -> Result<Self, ImproveError> {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(invalid)?;
        SafeFilename::parse(name).map_err(|_| invalid())?;
        if name.contains(':')
            || name.chars().any(char::is_control)
            || name.ends_with(['.', ' '])
            || looks_like_short_8_3_name(name)
        {
            return Err(invalid());
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let preview_dir = checked_directory(parent, MissingDirectory::Allow)?;
        if let Some(b) = runner.baseline {
            reject_inside_root(&preview_dir, name, &b.root)?;
        }
        if let Some(binding) = surface_binding {
            reject_inside_root(&preview_dir, name, binding.canonical_repo_root)?;
        }
        let dir = checked_directory(parent, MissingDirectory::CreatePrivate)?;
        if let Some(b) = runner.baseline {
            reject_inside_root(&dir, name, &b.root)?;
        }
        if let Some(binding) = surface_binding {
            reject_inside_root(&dir, name, binding.canonical_repo_root)?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if dir.metadata()?.permissions().mode() & 0o022 != 0 {
                return Err(ImproveError::EvalFailed(
                    "checkpoint directory must not be group- or world-writable".into(),
                ));
            }
        }
        let scope = if eval_scope.is_none() && surface_binding.is_none() {
            digest((
                "docket-improve-v1",
                runner.proposer.identity(),
                runner.rollout.identity(),
                runner.evaluator.identity(),
                distinct,
                &runner.filter.allowed_rights,
                &runner.filter.repo_id,
                runner.filter.include_subagents,
                runner.protected,
                runner.baseline,
            ))?
        } else {
            digest((
                "docket-improve-v2",
                runner.proposer.identity(),
                runner.rollout.identity(),
                runner.evaluator.identity(),
                distinct,
                &runner.filter.allowed_rights,
                &runner.filter.repo_id,
                runner.filter.include_subagents,
                runner.protected,
                runner.baseline,
                eval_scope,
                surface_binding,
            ))?
        };
        Ok(Self {
            path: dir.join(name),
            dir,
            scope,
        })
    }

    /// The digest detects corruption and accidental cross-run reuse. The operator
    /// must keep the private directory outside the candidate's write authority.
    pub(crate) fn load(
        &self,
        inputs: &[ScenarioInput],
    ) -> Result<Vec<ScenarioRecord>, ImproveError> {
        match fs::symlink_metadata(&self.path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            result => {
                result?;
            }
        }
        let file = open_regular(&self.path, LIMIT)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if file.metadata()?.permissions().mode() & 0o777 != 0o600 {
                return Err(invalid());
            }
        }
        let mut bytes = Vec::new();
        file.take(LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > LIMIT {
            return Err(invalid());
        }
        let saved: Saved<Vec<ScenarioRecord>> =
            serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        let prefix = inputs.get(..saved.records.len()).ok_or_else(invalid)?;
        if saved.digest != digest((self.scope, prefix, &saved.records))?
            || !saved
                .records
                .iter()
                .zip(prefix)
                .all(|(record, input)| record.valid_for(input))
        {
            return Err(invalid());
        }
        Ok(saved.records)
    }

    pub(crate) fn save(
        &self,
        inputs: &[ScenarioInput],
        records: &[ScenarioRecord],
    ) -> Result<(), ImproveError> {
        let prefix = inputs.get(..records.len()).ok_or_else(invalid)?;
        let saved = Saved {
            digest: digest((self.scope, prefix, records))?,
            records,
        };
        let bytes = serde_json::to_vec(&saved).map_err(|_| invalid())?;
        if bytes.len() as u64 > LIMIT
            || checked_directory(&self.dir, MissingDirectory::Reject)? != self.dir
        {
            return Err(invalid());
        }
        write_atomic(&self.dir, &self.path, &bytes)?;
        Ok(())
    }
}
