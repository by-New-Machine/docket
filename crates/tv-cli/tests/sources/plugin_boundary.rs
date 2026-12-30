use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{self, Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::{CliFixture, TestResult, TestValue};

#[cfg(target_os = "macos")]
fn data_volume_alias(path: &std::path::Path) -> TestValue<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    let path = path.canonicalize()?;
    let alias = Path::new("/System/Volumes/Data").join(path.strip_prefix("/")?);
    let same_file = |p: &Path| fs::metadata(p).map(|m| (m.dev(), m.ino()));
    assert_eq!(same_file(&path)?, same_file(&alias)?);
    Ok(alias)
}

#[cfg(target_os = "macos")]
#[test]
fn plugin_grants_refuse_volume_aliases_for_directories_and_token_files() -> TestResult {
    let cli = CliFixture::new()?;
    cli.run(&["init"], 0)?;
    let bin = cli.path("adapter");
    fs::write(&bin, "#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700))?;
    for name in ["home/data", "token"] {
        fs::write(cli.path(name), "synthetic")?;
        let alias = data_volume_alias(&cli.path(name))?;
        let message = cli.run(
            &[
                "--vault-url",
                "https://example.invalid",
                "--vault-token-file",
                "token",
                "discover",
                "--plugin-bin",
                "./adapter",
                "--plugin-name",
                "fixture",
                "--plugin-input",
                alias.to_str().ok_or("volume alias")?,
            ],
            1,
        )?;
        assert!(message.contains("plugin executable or input refused"));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn plugin_staging_must_not_add_execute_access_for_the_owner() -> TestResult {
    let cli = CliFixture::new()?;
    cli.run(&["init"], 0)?;
    let bin = cli.path("tracevault-adapter-fixture");
    fs::write(&bin, "#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o641))?;
    let error = Command::new(&bin)
        .output()
        .err()
        .ok_or("owner can execute 0641")?;
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    let doctor = cli.command().arg("doctor").output()?;
    assert!(doctor.status.success());
    assert!(!String::from_utf8(doctor.stdout)?.contains("plugin:fixture"));
    let error = cli.run(
        &[
            "discover",
            "--plugin-bin",
            "./tracevault-adapter-fixture",
            "--plugin-name",
            "fixture",
        ],
        1,
    )?;
    assert!(error.contains("plugin executable or input refused"));
    Ok(())
}

#[cfg(target_os = "linux")]
fn waiting_plugin(cli_pid: u32) -> TestValue<(u32, PathBuf)> {
    use std::os::fd::AsRawFd;

    // Follow this CLI's bubblewrap chain. Never search the shared temp directory.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let mut pending = vec![cli_pid];
        let mut stage = None;
        while let Some(parent) = pending.pop() {
            let children = Command::new("/usr/bin/pgrep")
                .args(["-P", &parent.to_string(), "-x", "bwrap|sleep"])
                .output()?;
            for id in String::from_utf8(children.stdout)?.lines() {
                let pid: u32 = id.parse()?;
                let proc = PathBuf::from(format!("/proc/{pid}"));
                let Ok(comm) = fs::read_to_string(proc.join("comm")) else {
                    continue;
                };
                if comm.trim() == "sleep" {
                    if let Some(path) = stage {
                        return Ok((pid, path));
                    }
                } else if comm.trim() == "bwrap" {
                    // The launcher is a direct child of the unreaped CLI. Pin its
                    // proc directory so PID reuse cannot redirect the cmdline read.
                    if parent == cli_pid {
                        let Ok(launcher) = fs::File::open(&proc) else {
                            continue;
                        };
                        let pinned =
                            PathBuf::from(format!("/proc/self/fd/{}", launcher.as_raw_fd()));
                        let Ok(status) = fs::read_to_string(pinned.join("status")) else {
                            continue;
                        };
                        let is_cli_child = status.lines().any(|line| {
                            line.strip_prefix("PPid:")
                                .is_some_and(|id| id.trim().parse::<u32>() == Ok(cli_pid))
                        });
                        if is_cli_child && let Ok(args) = fs::read_to_string(pinned.join("cmdline"))
                        {
                            stage = args
                                .split('\0')
                                .filter(|s| s.starts_with("/tmp/tv-plugin-"))
                                .map(PathBuf::from)
                                .find(|path| path.join("input-0").is_file())
                                .or(stage);
                        }
                    }
                    pending.push(pid);
                }
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    Err("isolated sleep did not start with the expected staged input".into())
}

#[cfg(target_os = "macos")]
fn waiting_plugin(cli_pid: u32) -> TestValue<(u32, PathBuf)> {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let pids = Command::new("/usr/bin/pgrep")
            .args(["-P", &cli_pid.to_string()])
            .output()?;
        for pid in String::from_utf8(pids.stdout)?.lines() {
            let process = Command::new("/bin/ps")
                .args(["-o", "comm=", "-p", pid])
                .output()?;
            if !String::from_utf8(process.stdout)?
                .trim()
                .ends_with("/sleep")
            {
                continue;
            }
            let cwd = Command::new("/usr/sbin/lsof")
                .args(["-anP", "-p", pid, "-d", "cwd", "-Fn"])
                .output()?;
            if let Some(dir) = String::from_utf8(cwd.stdout)?
                .lines()
                .find_map(|s| s.strip_prefix('n'))
            {
                let stage = PathBuf::from(dir);
                if stage.starts_with("/private/tmp") && stage.join("input-0").is_file() {
                    return Ok((pid.parse()?, stage));
                }
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    Err("isolated sleep did not start with the expected staged input".into())
}

struct ReapChild(Child);

impl Drop for ReapChild {
    fn drop(&mut self) {
        // Child retains ownership of its PID until it is reaped and caches its exit status.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn worker_is_active(observation: &Output, worker_pid: u32, control_pid: u32) -> TestValue<bool> {
    if !observation.status.success() || !observation.stderr.is_empty() {
        return Err(format!(
            "ps failed for worker PID {worker_pid}: {} ({:?})",
            observation.status,
            String::from_utf8_lossy(&observation.stderr).trim_end()
        )
        .into());
    }

    let mut control_seen = false;
    let mut worker_active = None;
    for row in std::str::from_utf8(&observation.stdout)?.lines() {
        let mut fields = row.split_ascii_whitespace();
        let (Some(pid), Some(state), None) = (fields.next(), fields.next(), fields.next()) else {
            return Err("unexpected ps output for PID and state".into());
        };
        let pid = pid.parse::<u32>()?;
        let active = !state.starts_with('Z');
        if pid == control_pid && active && !control_seen {
            control_seen = true;
        } else if pid == worker_pid && worker_active.is_none() {
            worker_active = Some(active);
        } else {
            return Err("unexpected PID or state in ps output".into());
        }
    }
    if !control_seen {
        return Err("ps did not report the live test process".into());
    }
    Ok(worker_active.unwrap_or(false))
}

#[test]
fn plugin_worker_observation_rejects_failed_queries() -> TestResult {
    let mut observation = Output {
        status: process::ExitStatus::from_raw(1 << 8),
        stdout: b"10 S\n".to_vec(),
        stderr: Vec::new(),
    };
    assert!(worker_is_active(&observation, 11, 10).is_err());

    observation.status = process::ExitStatus::from_raw(0);
    assert!(worker_is_active(&observation, 10, 12).is_err());
    assert!(!worker_is_active(&observation, 11, 10)?);
    observation.stdout.extend_from_slice(b"11 Z+\n");
    assert!(!worker_is_active(&observation, 11, 10)?);
    observation.stdout = b"10 S\n11 S\n".to_vec();
    assert!(worker_is_active(&observation, 11, 10)?);
    Ok(())
}

#[test]
fn plugin_does_not_outlive_an_interrupted_cli() -> TestResult {
    let cli = CliFixture::new()?;
    fs::write(cli.path("input"), "synthetic")?;
    let bin = cli.path("adapter");
    let request = [
        "discover",
        "--plugin-bin",
        "./adapter",
        "--plugin-name",
        "fixture",
        "--plugin-input",
        "input",
    ];
    fs::write(&bin, "#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700))?;
    let ready = cli.command().args(request).output()?;
    if super::isolation_unavailable(&ready, 1)? {
        return Ok(());
    }
    assert!(ready.status.success());
    fs::write(&bin, "#!/bin/sh\nexec /bin/sleep 8 1>&- 2>&-\n")?;
    for (signal, number) in [("-TERM", 15), ("-INT", 2), ("-HUP", 1), ("-KILL", 9)] {
        let mut parent = ReapChild(
            cli.command()
                .args(request)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );
        let (pid, stage) = waiting_plugin(parent.0.id())?;
        let sent = Command::new("/bin/kill")
            .args([signal, &parent.0.id().to_string()])
            .status()?;
        assert!(sent.success(), "could not send {signal} to the CLI: {sent}");
        let deadline = Instant::now() + Duration::from_secs(2);
        let control_pid = process::id();
        let selection = format!("{control_pid},{pid}");
        loop {
            let status = parent.0.try_wait()?;
            if let Some(status) = status {
                assert_eq!(status.signal(), Some(number), "after {signal}: {status}");
            }
            let observation = Command::new("/bin/ps")
                .args(["-o", "pid=", "-o", "stat=", "-p", &selection])
                .output()?;
            let active = worker_is_active(&observation, pid, control_pid)?;
            let staged = stage.try_exists()?;
            let now = Instant::now();
            assert!(
                now < deadline,
                "after {signal}: CLI status={status:?}, worker active={active}, snapshot present={staged}"
            );
            if status.is_some() && !active && !staged {
                break;
            }
            thread::sleep(Duration::from_millis(20).min(deadline - now));
        }
    }
    Ok(())
}
