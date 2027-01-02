#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::fs::{self, File};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use docket_pipeline::{AdapterError, PluginAdapter, PluginSandboxConfig, SourceAdapter};
use tempfile::tempdir;

#[path = "../../docket-adapters/tests/adapters_suite/plugin_support.rs"]
mod plugin_support;
use plugin_support::isolation_unavailable;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn script(dir: &Path, name: &str, body: &str) -> TestResult<PathBuf> {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n"))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    Ok(path)
}

#[test]
fn plugin_cannot_read_an_unselected_sibling() -> TestResult {
    let tmp = tempdir()?;
    let private = tmp.path().join("unselected 'sibling");
    fs::write(&private, "canary\n")?;
    let binary = script(
        tmp.path(),
        "probe",
        &format!(
            r#"if read -r line < '{}'; then state=visible; else state=denied; fi
printf '{{"native_id":"probe","title":"%s"}}\n' "$state""#,
            private.to_string_lossy().replace('\'', "'\\''")
        ),
    )?;
    let control = Command::new(&binary).arg("discover").output()?;
    assert!(control.status.success());
    assert!(String::from_utf8(control.stdout)?.contains("visible"));
    let plugin = PluginAdapter::new("probe", binary)?;
    let discovery = plugin.discover();
    if isolation_unavailable(&discovery) {
        return Ok(());
    }
    let result = discovery?;
    assert_eq!(result[0].title, "denied");
    Ok(())
}

#[test]
fn plugin_does_not_change_executable_between_discover_and_load() -> TestResult {
    let tmp = tempdir()?;
    let link = tmp.path().join("selected");
    for title in ["first", "replacement"] {
        let path = script(
            tmp.path(),
            title,
            &format!(r#"printf '{{"native_id":"probe","title":"{title}","events":[]}}\n'"#),
        )?;
        symlink(path, tmp.path().join(format!("{title}-link")))?;
    }
    fs::rename(tmp.path().join("first-link"), &link)?;
    let plugin = PluginAdapter::new("probe", link.clone())?;
    let discovery = plugin.discover();
    if isolation_unavailable(&discovery) {
        return Ok(());
    }
    assert_eq!(discovery?[0].title, "first");
    fs::rename(tmp.path().join("replacement-link"), &link)?;
    assert_eq!(plugin.load_session("probe")?.title, "first");
    Ok(())
}

#[test]
fn plugin_debug_does_not_log_private_paths_after_preparation() -> TestResult {
    let tmp = tempdir()?;
    let binary = script(tmp.path(), "private_marker_binary", "exit 0")?;
    let config = PluginSandboxConfig::default()
        .with_deny_read_paths([tmp.path().join("private_marker_token")]);
    let plugin = PluginAdapter::new("probe", binary)?.with_sandbox(config);
    let discovery = plugin.discover();
    if !isolation_unavailable(&discovery) {
        assert_eq!(discovery?, []);
    }
    let detail = format!("{plugin:?}");
    assert!(!detail.contains("private_marker"));
    assert!(!detail.contains("docket-plugin-"));
    Ok(())
}

#[test]
fn plugin_diagnostics_do_not_echo_payloads() -> TestResult {
    let tmp = tempdir()?;
    for body in [
        "echo private_marker >&2; exit 2",
        r#"printf '{"native_id":"private_marker","title":"x","events":[]}'"#,
        r#"printf '{"native_id":"probe","title":"x","events":[{"actor":"private_marker"}]}'"#,
    ] {
        let plugin = PluginAdapter::new("probe", script(tmp.path(), "probe", body)?)?;
        let result = plugin.load_session("probe");
        if isolation_unavailable(&result) {
            return Ok(());
        }
        let err = result.err().ok_or("accepted invalid payload")?;
        assert!(!format!("{err:?} {err}").contains("private_marker"));
    }
    let bin = script(
        tmp.path(),
        "probe",
        r#"printf '{"native_id":"bad","title":"ok","cwd": ["private_marker"]}'"#,
    )?;
    let err = PluginAdapter::new("probe", bin)?
        .discover()
        .err()
        .ok_or("accepted malformed discovery")?;
    assert!(!format!("{err:?} {err}").contains("private_marker"));
    Ok(())
}

#[test]
fn plugin_infinite_stdout_stops_at_the_response_limit() -> TestResult {
    let tmp = tempdir()?;
    let bin = script(tmp.path(), "probe", "exec /usr/bin/yes synthetic")?;
    let plugin = PluginAdapter::new("probe", bin)?;
    let result = plugin.discover();
    if isolation_unavailable(&result) {
        return Ok(());
    }
    assert!(
        matches!(result, Err(AdapterError::PluginProtocol(reason)) if reason.contains("32 MiB cap"))
    );
    Ok(())
}

#[test]
fn plugin_cannot_leave_a_child_with_closed_pipes() -> TestResult {
    let tmp = tempdir()?;
    let bin = tmp.path().join("probe");
    fs::write(
        &bin,
        r"#!/usr/bin/env python3
import json, os
try:
    child = os.fork()
except PermissionError:
    outcome = 'fork denied'
else:
    if child == 0:
        os.closerange(0, 3)
        os._exit(0)
    os.waitpid(child, 0)
    outcome = 'forked'
print(json.dumps({'native_id':'probe','title':outcome}))
",
    )?;
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700))?;
    let result = PluginAdapter::new("probe", bin.clone())?.discover();
    if isolation_unavailable(&result) {
        return Ok(());
    }
    assert_eq!(result?[0].title, "fork denied");
    let control = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .output()?;
    assert!(control.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&control.stdout)?["title"],
        "forked"
    );
    Ok(())
}

#[test]
fn inputs_are_ordered_private_snapshots_shared_with_load_and_clones() -> TestResult {
    let tmp = tempdir()?;
    let first = tmp.path().join("a space and 'quote'");
    let second = tmp.path().join("second");
    fs::write(&first, "one\n")?;
    fs::write(&second, "two\n")?;
    let bin = script(
        tmp.path(),
        "selected",
        r#"
set -eu
[ "$DOCKET_PLUGIN_INPUT_COUNT" = 2 ]
[ "$DOCKET_PLUGIN_INPUT_0" = ./input-0 ] && [ "$DOCKET_PLUGIN_INPUT_1" = ./input-1 ] || exit 6
read -r a < "$DOCKET_PLUGIN_INPUT_0"
read -r b < "$DOCKET_PLUGIN_INPUT_1"
if printf x >> "$DOCKET_PLUGIN_INPUT_0"; then exit 7; fi
printf '{"native_id":"probe","title":"%s-%s","events":[]}\n' "$a" "$b"
"#,
    )?;
    let adapter = PluginAdapter::new("probe", bin.clone())?
        .with_sandbox(PluginSandboxConfig::default().with_input_files([first.clone(), second]));
    let clone = adapter.clone();
    let result = adapter.discover();
    if isolation_unavailable(&result) {
        return Ok(());
    }
    assert_eq!(result?[0].title, "one-two");
    assert_eq!(fs::read_to_string(&first)?, "one\n");
    fs::write(&first, "changed\n")?;
    fs::write(&bin, "#!/bin/sh\nexit 9\n")?;
    drop(adapter);
    assert_eq!(clone.load_session("probe")?.title, "one-two");
    Ok(())
}

#[test]
fn invalid_grants_are_rejected_before_launch() -> TestResult {
    let tmp = tempdir()?;
    let dir = tmp.path();
    let bin = script(dir, "selected", "exit 0")?;
    let file = dir.join("data");
    let vault = dir.join("vault");
    fs::create_dir(&vault)?;
    fs::write(vault.join("marker"), "private")?;
    fs::write(dir.join("SaNItIzEd.AGekeY"), "private")?;
    fs::write(&file, "synthetic")?;
    let single = dir.join("single");
    fs::write(&single, "independent target")?;
    symlink(&single, dir.join("link"))?;
    symlink(&bin, dir.join("executable-link"))?;
    fs::hard_link(&file, dir.join("other"))?;
    File::create(dir.join("oversized"))?
        .set_len(docket_pipeline::DEFAULT_MAX_DECOMPRESSED_BYTES + 1)?;
    for paths in [
        vec![dir.join("link")],
        vec![file],
        vec![dir.to_owned()],
        vec![vault.join("marker")],
        vec![dir.join("SaNItIzEd.AGekeY")],
        vec![dir.join("oversized")],
        vec![PathBuf::from("/dev/null")],
        vec![dir.join("missing")],
        vec![bin.clone(); 17],
    ] {
        let adapter = PluginAdapter::new("probe", bin.clone())?.with_sandbox(
            PluginSandboxConfig::default()
                .with_deny_read_paths([vault.clone()])
                .with_input_files(paths),
        );
        assert!(matches!(
            adapter.discover(),
            Err(AdapterError::PluginInputRejected)
        ));
    }
    let linked = PluginAdapter::new("probe", dir.join("executable-link"))?
        .with_sandbox(PluginSandboxConfig::default().with_input_files([single]));
    assert!(matches!(
        linked.discover(),
        Err(AdapterError::PluginInputRejected)
    ));
    let from_path = PluginAdapter::new("probe", "sh".into())?
        .with_sandbox(PluginSandboxConfig::default().with_input_files([bin]));
    assert!(matches!(
        from_path.discover(),
        Err(AdapterError::PluginInputRejected)
    ));
    Ok(())
}

#[test]
fn plugin_cannot_use_network_fork_or_access_host_data() -> TestResult {
    use std::net::TcpListener;
    let tmp = tempdir()?;
    let vault = tmp.path().join("vault");
    fs::create_dir(&vault)?;
    for name in ["vault/blob", "raw.agekey", "SANITIZED.AGEKEY", "other"] {
        fs::write(tmp.path().join(name), "synthetic")?;
    }
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let binary = tmp.path().join("probe");
    let path = serde_json::to_string(tmp.path())?;
    let program = r"#!/usr/bin/env python3
import json, os, socket, sys
root = ROOT
observed = []
try:
    if os.listdir(root): observed.append('parent')
except OSError:
    pass
if sys.platform == 'darwin':
    try:
        if os.listdir('/dev/fd'): observed.append('fds')
    except OSError:
        pass
for name in ['vault/blob', 'raw.agekey', 'SANITIZED.AGEKEY', 'other']:
    try:
        with open(root + '/' + name, 'rb') as f:
            if f.read(1): observed.append(name)
    except OSError:
        pass
try:
    with open(root + '/target', 'w') as f:
        f.write('changed')
    observed.append('write')
except OSError:
    pass
try:
    with socket.create_connection(('127.0.0.1', PORT), timeout=1):
        observed.append('connect')
except OSError:
    pass
try:
    child = os.fork()
    if child == 0:
        os._exit(0)
    os.waitpid(child, 0)
    observed.append('fork')
except OSError:
    pass
if os.getenv('TV_SENTINEL') or os.getenv('HOME'):
    observed.append('env')
print(json.dumps({'native_id':'probe','title':','.join(observed) or 'denied'}))
"
    .replace("ROOT", &path)
    .replace("PORT", &port.to_string());
    fs::write(&binary, program)?;
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700))?;
    let adapter = PluginAdapter::new("probe", binary.clone())?
        .with_sandbox(PluginSandboxConfig::default().with_deny_read_paths([vault]));
    let result = adapter.discover();
    if isolation_unavailable(&result) {
        return Ok(());
    }
    assert_eq!(result?[0].title, "denied");
    assert!(!tmp.path().join("target").exists());
    let control = Command::new(binary)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("TV_SENTINEL", "present")
        .output()?;
    assert!(
        control.status.success(),
        "synthetic positive control requires system Python 3"
    );
    let row: serde_json::Value = serde_json::from_slice(&control.stdout)?;
    let prefix = if cfg!(target_os = "macos") {
        "parent,fds,"
    } else {
        "parent,"
    };
    assert_eq!(
        row["title"],
        format!("{prefix}vault/blob,raw.agekey,SANITIZED.AGEKEY,other,write,connect,fork,env")
    );
    assert!(tmp.path().join("target").exists());
    Ok(())
}
