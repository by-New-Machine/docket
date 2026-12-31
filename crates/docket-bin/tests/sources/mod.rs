mod acp_grok;
mod copilot_agy;
mod gemini_zed;
mod pi_hermes;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod plugin_boundary;

use std::fs;

#[cfg(unix)]
use serde_json::Value;

use super::{CliFixture, TestResult, workspace_root};

#[test]
fn explicit_opencode_schema_errors_are_visible_in_discover_and_doctor() -> TestResult {
    let cli = CliFixture::new()?;
    cli.run(&["init"], 0)?;
    let wrong = workspace_root().join("fixtures/t3-codex-basic/inputs/t3/statev2.sqlite");
    let discover = cli.run(
        &[
            "discover",
            "--source",
            "opencode",
            "--opencode-db",
            &wrong.to_string_lossy(),
        ],
        1,
    )?;
    assert!(
        discover.contains("opencode") && discover.contains("session"),
        "{discover}"
    );
    let out = cli
        .command()
        .args(["doctor", "--json", "--opencode-db"])
        .arg(wrong)
        .output()?;
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8(out.stdout)?.contains("opencode discovery failed"));
    rusqlite::Connection::open(cli.path("bad.db"))?
        .execute_batch(r#"CREATE VIEW session AS SELECT * FROM "private-payload""#)?;
    let error = cli.run(
        &[
            "discover",
            "--source",
            "opencode",
            "--opencode-db",
            "bad.db",
        ],
        1,
    )?;
    assert!(!error.contains("private-payload"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn plugin_watermark_skips_load_reloads_changes_and_never_echoes_stderr() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let cli = CliFixture::new()?;
    let bin = cli.path("docket-adapter-fixture");
    let script = r#"#!/bin/sh
set -eu
[ "$DOCKET_PLUGIN_INPUT_COUNT" = 1 ]
[ "$DOCKET_PLUGIN_INPUT_0" = ./input-0 ]
read -r stamp load < "$DOCKET_PLUGIN_INPUT_0"
if [ "$1" = discover ]; then
    printf '{"native_id":"a1","title":"Fixture","updated_at":"%s"}\n' "$stamp"
else
    [ "$load" = permitted ] || exit 81
    printf '{"native_id":"a1","title":"Fixture","created_at":"2026-03-11T00:00:00Z","updated_at":"%s","events":[{"span_id":"e1","ts":"2026-03-11T00:00:00Z","actor":"user","type":"message","content":"Fix a typo"}]}\n' "$stamp"
fi
"#;
    fs::write(&bin, script)?;
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700))?;
    let other = cli.path("docket-adapter-unselected");
    fs::write(&other, "#!/bin/sh\nexit 82\n")?;
    fs::set_permissions(&other, fs::Permissions::from_mode(0o700))?;
    let extra: &[&str] = &[
        "--plugin-bin",
        "./docket-adapter-fixture",
        "--plugin-name",
        "fixture",
        "--plugin-input",
        "stamp",
    ];
    let run = |args: &[&str]| cli.command().args(args).output();
    fs::write(cli.path("stamp"), "2026-03-11T00:00:00Z permitted\n")?;
    let out = run(&[&["discover", "--source", "plugin", "--json"], extra].concat())?;
    if isolation_unavailable(&out, 1)? {
        assert!(!cli.path("home").exists());
        return Ok(());
    }
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sessions: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(sessions[0]["source"], "fixture");
    assert_eq!(sessions[0]["native_id"], "a1");
    assert!(!cli.path("home").exists());
    for (stamp, count) in [("2026-03-11", 1), ("2026-03-11", 0), ("2026-03-12", 1)] {
        let load = if count == 0 { "forbidden" } else { "permitted" };
        fs::write(cli.path("stamp"), format!("{stamp}T00:00:00Z {load}\n"))?;
        let out = run(&[
            &[
                "sync",
                "--source",
                "plugin",
                "--json",
                "--since",
                "2026-03-11",
            ],
            extra,
        ]
        .concat())?;
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let report: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(report["collected"], count);
        assert_eq!(report["skipped"], 1 - count);
    }
    fs::write(cli.path("stamp"), "2026-03-12T00:00:00Z forbidden\n")?;
    let out = run(&[&["sync", "--source", "plugin"], extra].concat())?;
    assert!(out.status.success());
    assert!(String::from_utf8(out.stderr)?.contains("fixture"));
    assert_eq!(cli.json(&["status"])?["total_revisions"], 2);
    fs::write(
        &bin,
        "#!/bin/sh\necho 'private-plugin-stderr' >&2\nexit 1\n",
    )?;
    let doctor = run(&["doctor"])?;
    assert!(doctor.status.success());
    assert!(String::from_utf8(doctor.stdout)?.contains("plugin:fixture"));
    let out = run(&[&["discover", "--source", "plugin", "--json"], extra].concat())?;
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8(out.stderr)?;
    assert!(err.contains("plugin") && !err.contains("private-plugin-stderr"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn plugin_collect_reads_only_its_grant_and_cannot_write() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let cli = CliFixture::new()?;
    cli.run(&["init"], 0)?;
    let raw_key = cli.path("home/keys/raw.agekey");
    let write_probe = cli.path("plugin-write-'probe");
    assert!(raw_key.is_file());
    fs::write(cli.path("chosen"), "selected\n")?;

    let bin = cli.path("docket-adapter-probe");
    let script = format!(
        "#!/bin/sh\n\
         read -r value < \"$DOCKET_PLUGIN_INPUT_0\" || exit 10\n\
         [ \"$value\" = selected ] || exit 13\n\
         if read -r line < '{}'; then exit 11; fi\n\
         if printf x > '{}'; then exit 12; fi\n\
         printf '{{\"native_id\":\"s1\",\"title\":\"Sandboxed OK\",\"created_at\":\"2026-12-29T00:00:00Z\",\"updated_at\":\"2026-12-29T00:00:00Z\",\"events\":[{{\"span_id\":\"e1\",\"ts\":\"2026-12-29T00:00:00Z\",\"actor\":\"user\",\"type\":\"message\",\"content\":\"clean\"}}]}}\\n'\n",
        raw_key.to_string_lossy().replace('\'', "'\\''"),
        write_probe.to_string_lossy().replace('\'', "'\\''"),
    );
    fs::write(&bin, script)?;
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700))?;

    let args = [
        "collect",
        "--plugin-bin",
        bin.to_str().ok_or("utf8 path")?,
        "--plugin-name",
        "probe",
        "--plugin-session",
        "s1",
        "--plugin-input",
        "chosen",
        "--json",
    ];
    let out = cli.command().args(args).output()?;
    if isolation_unavailable(&out, 2)? {
        return Ok(());
    }
    assert!(out.status.success());
    let collected: Value = serde_json::from_slice(&out.stdout)?;
    assert!(collected["case_id"].as_str().is_some());
    assert!(!write_probe.exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn plugin_sandbox_denies_both_docket_and_legacy_tracevault_archives() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let cli = CliFixture::new()?;
    let docket_secret = cli.path(".local/share/docket/keys/raw.agekey");
    let legacy_secret = cli.path(".local/share/tracevault/keys/raw.agekey");
    let env_legacy_secret = cli.path("legacy-env/keys/raw.agekey");
    for path in [&docket_secret, &legacy_secret, &env_legacy_secret] {
        let parent = path.parent().ok_or("missing parent")?;
        fs::create_dir_all(parent)?;
        fs::write(path, "synthetic-private-marker\n")?;
    }
    let bin = cli.path("docket-adapter-dual-probe");
    let escape = |p: &std::path::Path| p.to_string_lossy().replace('\'', "'\\''");
    let script = format!(
        "#!/bin/sh\n\
         leaked=''\n\
         for p in '{}' '{}' '{}'; do\n\
           if read -r _ < \"$p\" 2>/dev/null; then leaked=\"${{leaked}}$p,\"; fi\n\
         done\n\
         printf '{{\"native_id\":\"p1\",\"title\":\"%s\"}}\\n' \"${{leaked:-denied}}\"\n",
        escape(&docket_secret),
        escape(&legacy_secret),
        escape(&env_legacy_secret),
    );
    fs::write(&bin, script)?;
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700))?;

    // Positive control outside sandbox confirms the script can read all three files.
    let control = std::process::Command::new(&bin).output()?;
    assert!(control.status.success());
    let control_row: Value = serde_json::from_slice(&control.stdout)?;
    assert_ne!(control_row["title"], "denied");

    // Sandboxed plugin invoked via docket CLI must be denied all three paths.
    let out = cli
        .command()
        .env("TRACEVAULT_HOME", cli.path("legacy-env"))
        .args([
            "discover",
            "--source",
            "plugin",
            "--json",
            "--plugin-bin",
            bin.to_str().ok_or("utf8 path")?,
            "--plugin-name",
            "dual-probe",
        ])
        .output()?;
    if isolation_unavailable(&out, 1)? {
        return Ok(());
    }
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rows: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(rows[0]["title"], "denied");
    Ok(())
}

#[cfg(unix)]
#[test]
fn plugin_input_rejects_docket_and_legacy_regular_files_even_without_home() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let cli = CliFixture::new()?;
    let bin = cli.path("docket-adapter-input-probe");
    fs::write(&bin, "#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700))?;

    let docket_policy = cli.path(".local/share/docket/policy.toml");
    let legacy_policy = cli.path(".local/share/tracevault/policy.toml");
    let env_legacy_policy = cli.path("legacy-env/policy.toml");
    let xdg_legacy_policy = cli.path("xdg-data/tracevault/policy.toml");
    for path in [
        &docket_policy,
        &legacy_policy,
        &env_legacy_policy,
        &xdg_legacy_policy,
    ] {
        let parent = path.parent().ok_or("missing parent")?;
        fs::create_dir_all(parent)?;
        fs::write(path, "schema_version = \"0.2\"\n")?;
    }
    for protected in [
        &docket_policy,
        &legacy_policy,
        &env_legacy_policy,
        &xdg_legacy_policy,
    ] {
        let denied_input = cli
            .command()
            .env("TRACEVAULT_HOME", cli.path("legacy-env"))
            .env("XDG_DATA_HOME", cli.path("xdg-data"))
            .args([
                "discover",
                "--source",
                "plugin",
                "--json",
                "--plugin-bin",
                bin.to_str().ok_or("utf8 path")?,
                "--plugin-name",
                "input-probe",
                "--plugin-input",
                protected.to_str().ok_or("utf8 path")?,
            ])
            .output()?;
        assert!(
            !denied_input.status.success(),
            "expected refusal for protected --plugin-input {}",
            protected.display()
        );
    }

    // With HOME unset, CLI falls back to cwd; legacy archive in cwd must still be denied.
    let no_home_denied = cli
        .command()
        .current_dir(cli.0.path())
        .env_remove("HOME")
        .env_remove("DOCKET_HOME")
        .env_remove("TRACEVAULT_HOME")
        .env_remove("CASE_VAULT_HOME")
        .args([
            "discover",
            "--source",
            "plugin",
            "--json",
            "--plugin-bin",
            bin.to_str().ok_or("utf8 path")?,
            "--plugin-name",
            "input-probe",
            "--plugin-input",
            legacy_policy.to_str().ok_or("utf8 path")?,
        ])
        .output()?;
    assert!(
        !no_home_denied.status.success(),
        "expected refusal for cwd legacy --plugin-input when HOME is unset"
    );
    Ok(())
}

#[cfg(unix)]
fn isolation_unavailable(out: &std::process::Output, expected: i32) -> super::TestValue<bool> {
    if out.status.success()
        || cfg!(target_os = "macos")
        || std::env::var_os("DOCKET_TEST_REQUIRE_SANDBOX").is_some()
        || std::env::var_os("TRACEVAULT_TEST_REQUIRE_SANDBOX").is_some()
    {
        return Ok(false);
    }
    assert_eq!(out.status.code(), Some(expected));
    assert!(std::str::from_utf8(&out.stderr)?.contains("plugin sandbox unavailable"));
    assert_eq!(out.stdout.as_slice(), b"");
    Ok(true)
}

#[test]
fn invalid_sync_flags_do_not_initialize_the_home() -> TestResult {
    let cli = CliFixture::new()?;
    for args in [
        &["--purge-staging"][..],
        &["--since", "yesterday"],
        &["--since", "-2d"],
        &["--since", "2026-02-29"],
        &["--secondary-url", "https://invalid.test"],
        &["--secondary-token-env", "MISSING"],
    ] {
        cli.run(&[&["sync", "--source", "plugin"][..], args].concat(), 2)?;
        assert!(!cli.path("home").exists());
    }
    Ok(())
}

#[test]
fn discovery_redacts_repository_fields_and_masks_restricted_titles_before_display() -> TestResult {
    let cli = CliFixture::new()?;
    let dir = cli.path("claude/project");
    let repo = cli.path("repo");
    fs::create_dir_all(&dir)?;
    fs::create_dir(&repo)?;
    let policy = repo.join(".archive-policy.toml");
    let event = serde_json::json!({
        "type":"user","uuid":"u1","timestamp":"2026-03-11T00:00:00Z","cwd":repo,
        "message":{"role":"user","content":"Fix confidential-marker in tool"}
    });
    fs::write(dir.join("session.jsonl"), event.to_string())?;
    let args = ["discover", "--source", "claude", "--claude-dir", "claude"];
    fs::write(&policy, "redact_extra_patterns = ['confidential-marker']")?;
    let output = cli.run(&args, 0)?;
    assert!(!output.contains("confidential-marker") && output.contains("session"));
    fs::write(&policy, "data_rights = 'client_nda'")?;
    let rows = cli.json(&args)?;
    assert_eq!(rows[0]["title"], "[vault_only]");
    assert_eq!(rows[0]["native_id"], "session");
    assert!(!cli.path("home").exists());
    Ok(())
}

#[test]
fn plugin_inputs_require_a_single_explicit_target_before_initialization() -> TestResult {
    let cli = CliFixture::new()?;
    for args in [
        &[
            "discover",
            "--source",
            "plugin",
            "--plugin-input",
            "unbound",
        ][..],
        &["sync", "--plugin-input", "unbound"],
        &[
            "collect",
            "--plugin-input",
            "unbound",
            "--codex-thread",
            "a",
        ],
        &[
            "discover",
            "--plugin-bin",
            "from-path",
            "--plugin-name",
            "a",
            "--plugin-input",
            "unbound",
        ],
        &[
            "sync",
            "--plugin-bin",
            "./a",
            "--plugin-name",
            "a",
            "--source",
            "t3",
        ],
        &["discover", "--plugin-bin", "./a", "--plugin-name", "codex"],
        &["sync", "--allow-unsandboxed-plugin"],
    ] {
        cli.run(args, 2)?;
        assert!(!cli.path("home").exists());
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn explicit_plugin_grants_exclude_vault_credentials_and_replicas() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let cli = CliFixture::new()?;
    let bin = cli.path("adapter");
    fs::write(&bin, "#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700))?;
    cli.run(&["init"], 0)?;
    for folder in ["replica", "storage"] {
        fs::create_dir(cli.path(folder))?;
    }
    for file in [
        "home/marker",
        "replica/marker",
        "storage/marker",
        "credential",
        "RAW.AGEKEY",
    ] {
        fs::write(cli.path(file), "data-marker")?;
    }
    let grant = [
        "--plugin-bin",
        "./adapter",
        "--plugin-name",
        "fixture",
        "--plugin-input",
    ];
    for (flags, name) in [
        (&["discover"][..], "home/marker"),
        (&["discover"], "RAW.AGEKEY"),
        (&["--vault-dir", "storage", "discover"], "storage/marker"),
        (
            &[
                "--vault-url",
                "https://example.invalid",
                "--vault-token-file",
                "credential",
                "discover",
            ],
            "credential",
        ),
        (&["sync", "--secondary-dir", "replica"], "replica/marker"),
    ] {
        let err = cli.run(&[flags, &grant, &[name]].concat(), 1)?;
        assert!(err.contains("plugin executable or input refused"), "{err}");
        assert!(!err.contains("data-marker"));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn plugin_cannot_use_inherited_descriptors_or_parent_environment() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    let cli = CliFixture::new()?;
    let probe = cli.path("probe");
    fs::write(
        &probe,
        r"#!/usr/bin/env python3
import json, os, resource
hits = []
limit = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
high = 2000 if limit < 0 else min(2000, limit - 1)
for fd in (12, high):
    try:
        if os.read(fd, 16) == b'marker': hits.append('low' if fd == 12 else 'high')
    except OSError:
        pass
if os.getenv('TV_SENTINEL'): hits.append('env')
print(json.dumps({'native_id':'p','title':','.join(hits) or 'closed'}))
",
    )?;
    fs::set_permissions(&probe, fs::Permissions::from_mode(0o700))?;
    fs::write(cli.path("marker"), "marker")?;
    let discover = [
        "--json",
        "discover",
        "--plugin-bin",
        "./probe",
        "--plugin-name",
        "probe",
    ];
    let normal = cli.command().args(discover).output()?;
    if isolation_unavailable(&normal, 1)? {
        return Ok(());
    }
    assert!(normal.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&normal.stdout)?[0]["title"],
        "closed"
    );
    let run = |program: &str, args: &[&str]| {
        Command::new("python3")
            .current_dir(cli.path("."))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("TV_SENTINEL", "present")
            .args([
                "-c",
                r"import sys, os, resource
limit = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
high = 2000 if limit < 0 else min(2000, limit - 1)
assert high > 12
for fd in (12, high):
    with open('marker', 'rb') as f: os.dup2(f.fileno(), fd, inheritable=True)
os.execv(sys.argv[1], sys.argv[1:])",
                program,
            ])
            .args(args)
            .output()
    };
    let control = run("./probe", &[])?;
    assert!(
        control.status.success(),
        "descriptor control needs Python 3 and two available descriptors"
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&control.stdout)?["title"],
        "low,high,env"
    );
    let isolated = run(
        env!("CARGO_BIN_EXE_docket"),
        &[&["--vault-home", "home"][..], &discover].concat(),
    )?;
    if cfg!(target_os = "linux") && !isolated.status.success() {
        // Linux's trusted launcher refuses inherited descriptors before user code.
        assert_eq!(isolated.status.code(), Some(1));
        assert!(String::from_utf8(isolated.stderr)?.contains("plugin sandbox unavailable"));
        assert_eq!(isolated.stdout.as_slice(), b"");
    } else {
        assert!(isolated.status.success());
        assert_eq!(
            serde_json::from_slice::<Value>(&isolated.stdout)?[0]["title"],
            "closed"
        );
    }
    Ok(())
}

#[cfg(windows)]
#[test]
fn plugin_fail_closed_before_running_windows_commands() -> TestResult {
    let cli = CliFixture::new()?;
    fs::write(
        cli.path("docket-adapter-probe.cmd"),
        "@echo off\r\necho ran>marker\r\n",
    )?;
    for (command, code) in [("discover", 1), ("sync", 1), ("collect", 2)] {
        let mut args = vec![
            command,
            "--plugin-bin",
            "./docket-adapter-probe.cmd",
            "--plugin-name",
            "probe",
        ];
        if command == "collect" {
            args.extend(["--plugin-session", "s1"]);
        }
        let error = cli.run(&args, code)?;
        assert!(error.contains("plugin sandbox unavailable"));
        assert!(!cli.path("marker").exists());
    }
    Ok(())
}
