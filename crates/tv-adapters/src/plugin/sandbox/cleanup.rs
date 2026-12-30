use std::fs;
use std::io::{self, Read};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use tempfile::TempDir;

use crate::AdapterError;

const HELPER_TIMEOUT: Duration = Duration::from_secs(2);

// One helper owns the host files across all operations and gaps between calls.
// Only generated basenames are passed to rm, relative to the pinned cwd.
const CLEANUP: &str = r#"
    dir=$1
    shift
    [ "$dir" -ef . ] && [ -x /bin/rm ] && [ -x /bin/rmdir ] || exit 125
    printf R >&0 || exit 125
    IFS= read -r unused || :
    /bin/rm -f -- adapter "$@" || exit 125
    [ "$dir" -ef . ] && /bin/rmdir -- "$dir"
"#;

pub(super) struct Stage {
    path: PathBuf,
    owner: UnixStream,
    helper: Child,
}

impl Stage {
    pub fn start(dir: TempDir, inputs: usize) -> io::Result<Self> {
        Self::arm_with(dir, |path| {
            #[cfg(target_os = "linux")]
            let mut command = {
                let mut cmd = super::linux::launcher()?;
                cmd.args(["/usr/bin/sh", "-c", CLEANUP, "sh"]);
                cmd
            };
            #[cfg(target_os = "macos")]
            let mut command = {
                let mut cmd = super::macos::launcher();
                cmd.args(["/bin/sh", "-c", CLEANUP, "sh"]);
                cmd
            };
            command
                .arg(path)
                .args((0..inputs).map(|i| format!("input-{i}")));
            Ok(command)
        })
    }

    fn arm_with(
        dir: TempDir,
        build: impl FnOnce(&Path) -> io::Result<Command>,
    ) -> io::Result<Self> {
        // Relinquish recursive removal before any fallible operation. Even a
        // failed launcher check or handshake must never recursively delete a reused pathname.
        let path = dir.keep();
        let original = fs::symlink_metadata(&path)?;
        let (owner, helper) = build(&path)
            .and_then(|command| Self::handshake(&path, command))
            .inspect_err(|_| {
                if fs::symlink_metadata(&path)
                    .is_ok_and(|now| (now.dev(), now.ino()) == (original.dev(), original.ino()))
                {
                    let _ = fs::remove_dir(&path);
                }
            })?;
        Ok(Self {
            path,
            owner,
            helper,
        })
    }

    fn handshake(path: &Path, mut command: Command) -> io::Result<(UnixStream, Child)> {
        let (mut owner, peer) = UnixStream::pair()?;
        owner.set_read_timeout(Some(HELPER_TIMEOUT))?;
        let mut helper = command
            .current_dir(path)
            .process_group(0)
            .env_clear()
            .stdin(Stdio::from(OwnedFd::from(peer)))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        drop(command);
        let mut ready = [0];
        if owner.read_exact(&mut ready).is_err() || ready != *b"R" {
            let _ = helper.kill();
            let _ = helper.wait();
            return Err(io::ErrorKind::Unsupported.into());
        }
        Ok((owner, helper))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = self.owner.shutdown(Shutdown::Both);
        let _ = wait_bounded(&mut self.helper);
    }
}

pub(super) fn wait_bounded(child: &mut Child) -> Result<(), AdapterError> {
    let deadline = Instant::now() + HELPER_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() {
                    Ok(())
                } else {
                    Err(AdapterError::PluginSandboxUnavailable)
                };
            }
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(5)),
            Ok(None) | Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(AdapterError::PluginSandboxUnavailable);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_cleanup_setup_rejects_the_stage_before_copying() -> io::Result<()> {
        for script in ["exit 0", "printf X >&0"] {
            let dir = tempfile::tempdir()?;
            let path = dir.path().to_owned();
            let mut command = Command::new("/bin/sh");
            command.args(["-c", script]);
            assert!(Stage::arm_with(dir, |_| Ok(command)).is_err());
            assert!(!path.try_exists()?);
        }
        Ok(())
    }

    #[test]
    fn failed_launcher_check_preserves_a_replacement() -> io::Result<()> {
        let unmodified = tempfile::tempdir()?;
        let unmodified_path = unmodified.path().to_owned();
        assert!(Stage::arm_with(unmodified, |_| Err(io::ErrorKind::Unsupported.into())).is_err());
        assert!(!unmodified_path.try_exists()?);

        let parent = tempfile::tempdir()?;
        let dir = tempfile::tempdir_in(&parent)?;
        let path = dir.path().to_owned();
        let moved = parent.path().join("moved");
        assert!(
            Stage::arm_with(dir, |stage_path| {
                fs::rename(stage_path, &moved)?;
                fs::create_dir(stage_path)?;
                fs::write(stage_path.join("other"), b"preserved")?;
                Err(io::ErrorKind::Unsupported.into())
            })
            .is_err()
        );
        assert!(moved.is_dir());
        assert_eq!(fs::read(path.join("other"))?, b"preserved");
        Ok(())
    }

    #[test]
    fn failed_cleanup_setup_preserves_a_replacement() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let dir = tempfile::tempdir_in(&parent)?;
        let path = dir.path().to_owned();
        let moved = parent.path().join("moved");
        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                r#"set -e
            /bin/mv "$1" "$2"
            /bin/mkdir "$1"
            printf preserved > "$1/other"
            exit 125"#,
                "sh",
            ])
            .arg(&path)
            .arg(&moved);
        assert!(Stage::arm_with(dir, |_| Ok(command)).is_err());
        assert!(moved.is_dir());
        assert_eq!(std::fs::read(path.join("other"))?, b"preserved");
        Ok(())
    }

    #[test]
    fn cleanup_owns_only_the_original_directory() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let stage = Stage::start(tempfile::tempdir_in(&parent)?, 1)?;
        let original = parent.path().join("moved");
        std::fs::write(stage.path().join("input-0"), "synthetic")?;
        std::fs::rename(stage.path(), &original)?;
        let replacement = stage.path().to_owned();
        std::fs::create_dir(&replacement)?;
        drop(stage);
        assert!(!original.join("input-0").try_exists()?);
        assert!(replacement.is_dir());
        Ok(())
    }
}
