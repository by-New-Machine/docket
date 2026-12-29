use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;

use super::{AdapterError, PluginAdapter};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

// Stress the pipe watchdog independently of OS policies which forbid fork.
// This private test helper is the only direct launch of these synthetic fixtures.
fn run_fixture(plugin: &PluginAdapter) -> Result<Vec<u8>, AdapterError> {
    let mut command = Command::new(&plugin.binary);
    command
        .process_group(0)
        .env_clear()
        .env("PATH", "/usr/bin:/bin");
    plugin.run_command(command, Instant::now() + plugin.timeout)
}

fn assert_descendant_stopped(pid: u32) -> TestResult {
    let deadline = Instant::now() + Duration::from_secs(1);
    let is_running = || -> TestResult<bool> {
        let control = std::process::id().to_string();
        let target = pid.to_string();
        let status = Command::new("/bin/ps")
            .args([
                "-p",
                &format!("{control},{target}"),
                "-o",
                "pid=",
                "-o",
                "stat=",
            ])
            .output()?;
        assert!(status.status.success() && status.stderr.is_empty());
        let output = std::str::from_utf8(&status.stdout)?;
        let mut active = Vec::new();
        for row in output.lines() {
            let mut columns = row.split_ascii_whitespace();
            let process = columns.next().ok_or("missing pid")?;
            if !columns
                .next()
                .ok_or("missing process state")?
                .starts_with('Z')
            {
                active.push(process);
            }
        }
        assert!(active.contains(&control.as_str()));
        Ok(active.contains(&target.as_str()))
    };
    while deadline > Instant::now() && is_running()? {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!is_running()?, "descendant survived the plugin deadline");
    Ok(())
}

#[test]
fn plugin_timeout_notifies_the_group_then_reaps_an_unresponsive_descendant() -> TestResult {
    let tmp = TempDir::new()?;
    // Make the child ignore TERM before triggering the timeout. The leader's
    // exit signal proves TERM was sent without scheduling a trap during grace.
    let mut child = Command::new("/bin/sh")
        .args([
            "-c",
            r#"(trap '' TERM; : > ready; exec /bin/sleep 8) &
                worker=$!
                printf '%s' "$worker" > pid
                : > written
                wait "$worker""#,
        ])
        .env_clear()
        .current_dir(tmp.path())
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut guard = super::PluginProcessGuard::new(&mut child);
    let deadline = Instant::now() + Duration::from_secs(3);
    while !tmp.path().join("ready").try_exists()? || !tmp.path().join("written").try_exists()? {
        assert!(Instant::now() < deadline, "fixture failed to start");
        std::thread::sleep(Duration::from_millis(10));
    }
    let pid = fs::read_to_string(tmp.path().join("pid"))?.parse()?;
    let plugin = PluginAdapter::new("probe", "/bin/sh".into())?;
    let mut handles = super::PipeHandles {
        stdout: None,
        stderr: None,
    };
    let started = Instant::now();
    let result = plugin.collect_output(&mut guard, started, &mut handles);
    drop(guard);
    handles.join_bounded(super::PIPE_JOIN_GRACE);
    assert!(
        matches!(result, Err(AdapterError::PluginProtocol(reason)) if reason.contains("timed out"))
    );
    assert_eq!(child.wait()?.signal(), Some(15));
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_descendant_stopped(pid)?;
    Ok(())
}

#[test]
fn plugin_deadline_covers_orphans_holding_either_pipe() -> TestResult {
    for redirection in ["", ">/dev/null", "2>/dev/null"] {
        let tmp = TempDir::new()?;
        let binary = tmp.path().join("tracevault-adapter-fork");
        let script = format!(
            "#!/bin/sh\n[ \"$1\" = probe ] && exit 0\nsleep 3 {redirection} &\nprintf '%s' \"$!\" > \"$0.pid\"\nexit 0\n"
        );
        fs::write(&binary, script)?;
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o700))?;
        assert!(Command::new(&binary).arg("probe").status()?.success());
        let plugin =
            PluginAdapter::new("fork", binary.clone())?.with_timeout(Duration::from_millis(500));
        let started = Instant::now();
        let result = run_fixture(&plugin);
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(
            matches!(result, Err(AdapterError::PluginProtocol(ref msg)) if msg.contains("timed out"))
        );
        let pid = fs::read_to_string(binary.with_extension("pid"))?.parse::<u32>()?;
        assert_descendant_stopped(pid)?;
    }
    Ok(())
}

#[test]
fn plugin_timeout_does_not_deadlock_when_setsid_grandchild_holds_pipe_open() -> TestResult {
    let tmp = TempDir::new()?;
    let binary = tmp.path().join("tracevault-adapter-escaped");
    // Spawn a child in a new session that keeps stdout open for 2s so PGID kill cannot reach it.
    let script = "#!/bin/sh\n\
         python3 -c 'import subprocess; subprocess.Popen([\"sleep\", \"2\"], start_new_session=True)'\n\
         sleep 2\n";
    fs::write(&binary, script)?;
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700))?;

    let plugin = PluginAdapter::new("escaped", binary)?.with_timeout(Duration::from_millis(150));
    let started = Instant::now();
    let err = run_fixture(&plugin)
        .err()
        .ok_or("expected plugin timeout")?;
    assert!(err.to_string().contains("timed out"), "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "run_plugin deadlocked waiting for escaped grandchild pipe reader: {:?}",
        started.elapsed()
    );
    Ok(())
}
