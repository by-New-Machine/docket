use std::fs;
use std::process::Command;

use serde_json::Value;

use super::{CASE, CliFixture, TestResult, collect_failure, workspace_root};

#[test]
fn json_errors_cover_parser_and_runtime_and_gc_is_read_only() -> TestResult {
    let cli = CliFixture::new()?;
    cli.run(&["init"], 0)?;
    assert_eq!(cli.json(&["gc"])?, cli.json(&["gc", "--dry-run"])?);
    for args in [
        &["gc", "--execute", "--json"][..],
        &["--json", "search", "--limit", "oops"],
        &["--json", "missing-subcommand"],
    ] {
        let diagnostic: Value = serde_json::from_str(&cli.run(args, 2)?)?;
        assert!(
            diagnostic["error"]
                .as_str()
                .is_some_and(|s| !s.is_empty() && !s.contains("Milestone"))
        );
    }
    let missing: Value = serde_json::from_str(&cli.run(&["--json", "read", CASE], 1)?)?;
    assert!(missing["error"].is_string());
    Ok(())
}

#[test]
fn list_masks_restricted_metadata_and_pages_like_search() -> TestResult {
    let cli = CliFixture::new()?;
    let secret = collect_failure(&cli, "confidential", "client-nda", "secret")?;
    collect_failure(&cli, "first", "own-private", "normal")?;
    collect_failure(&cli, "second", "own-private", "normal")?;
    let all = cli.json(&["list"])?;
    let restricted = all
        .as_array()
        .and_then(|v| v.iter().find(|r| r["case_id"] == secret))
        .ok_or("restricted case")?;
    assert_eq!(restricted["title"], "[vault_only]");
    assert!(restricted.get("repo_id").is_none());
    let explicit = cli.json(&["list", "--include-vault-only"])?;
    assert!(explicit.as_array().is_some_and(|v| {
        v.iter()
            .any(|r| r["case_id"] == secret && r.get("repo_id").is_some())
    }));
    let title = explicit
        .as_array()
        .and_then(|v| v.iter().find(|r| r["case_id"] == secret))
        .ok_or("missing restricted title")?["title"]
        .clone();
    assert_ne!(title, "[vault_only]");
    assert!(title.as_str().is_some_and(|s| !s.is_empty()));
    cli.run(&["upload-and-verify", &secret, "--purge-staging"], 0)?;
    fs::rename(cli.path("home/keys/raw.agekey"), cli.path("offline-key"))?;
    let restored = cli.json(&["list", "--include-vault-only"])?;
    assert_eq!(explicit, restored);
    assert_eq!(cli.json(&["list"])?, all);
    cli.run(&["read", &secret], 1)?;
    for name in ["list", "search"] {
        let rows = cli.json(&[name])?;
        let page = cli.json(&[name, "--limit", "1", "--offset", "1"])?;
        assert_eq!(page, serde_json::json!([rows[1]]));
    }
    assert!(cli.run(&["list"], 0)?.contains("own-private/normal"));
    Ok(())
}

#[test]
fn doctor_checks_private_key_binding_and_policy_diagnostics() -> TestResult {
    let cli = CliFixture::new()?;
    cli.run(&["init"], 0)?;
    let output = || {
        Command::new(env!("CARGO_BIN_EXE_docket"))
            .current_dir(cli.0.path())
            .args(["--vault-home", "home", "--json", "doctor"])
            .output()
    };
    assert!(output()?.status.success());
    let policy = cli.path("home/policy.toml");
    fs::write(&policy, "allow_export = \"private-marker\"")?;
    let result = output()?;
    assert_eq!(result.status.code(), Some(1));
    let report = String::from_utf8(result.stdout)?;
    assert!(!report.contains("private-marker"));
    assert!(
        report.contains("boolean") && report.contains("line 1"),
        "{report}"
    );
    fs::write(
        &policy,
        "allow_export = true\ndefault_sensitivity = \"secret\"",
    )?;
    let result = output()?;
    assert!(String::from_utf8(result.stdout)?.contains("vault_only"));
    fs::write(&policy, "exclude_paths = [\"[unclosed\"]")?;
    let result = output()?;
    assert_eq!(result.status.code(), Some(1));
    assert!(String::from_utf8(result.stdout)?.contains("invalid glob"));
    fs::write(&policy, "")?;
    let other = CliFixture::new()?;
    other.run(&["init"], 0)?;
    for name in ["sanitized", "raw"] {
        let path = format!("home/keys/{name}.agekey");
        let original = fs::read(cli.path(&path))?;
        fs::copy(other.path(&path), cli.path(&path))?;
        assert_eq!(output()?.status.code(), Some(1));
        fs::write(cli.path(&path), "private-key-marker")?;
        let result = output()?;
        assert_eq!(result.status.code(), Some(1));
        assert!(!String::from_utf8(result.stdout)?.contains("private-key-marker"));
        fs::write(cli.path(&path), original)?;
    }
    Ok(())
}

#[test]
fn earlier_staged_revision_survives_escalation_and_only_verified_staging_can_be_purged()
-> TestResult {
    let cli = CliFixture::new()?;
    let id = collect_failure(&cli, "session", "own-open", "normal")?;
    collect_failure(&cli, "session", "client-nda", "secret")?;
    let root = cli.path(&format!("home/staging/cases/{id}"));
    cli.run(&["upload-and-verify", &id, "--revision", "1"], 0)?;
    cli.run(&["scrub", &id, "--revision", "1"], 0)?;
    cli.run(&["read", &id, "--revision", "1"], 1)?;
    let other = collect_failure(&cli, "other", "own-private", "normal")?;
    cli.run(&["upload-and-verify", &other], 0)?;
    let other_dir = cli.path(&format!("home/staging/cases/{other}/rev-1"));
    cli.run(&["purge-staging", "--case-id", &id], 0)?;
    assert!(!root.join("rev-1").exists());
    assert!(root.join("rev-2").exists() && other_dir.exists());
    cli.run(&["upload-and-verify", &id, "--purge-staging"], 0)?;
    assert!(!root.join("rev-2").exists());
    cli.run(&["purge-staging"], 0)?;
    cli.run(&["purge-staging"], 0)?;
    assert!(!other_dir.exists());
    assert!(cli.path("claude/project/session.jsonl").is_file());
    Ok(())
}

#[cfg(unix)]
#[test]
fn purge_refuses_redirected_ancestors_and_unindexed_staging() -> TestResult {
    use std::os::unix::fs::symlink;
    let cli = CliFixture::uploaded()?;
    let cases = cli.path("home/staging/cases");
    let external = cli.path("elsewhere");
    fs::rename(&cases, &external)?;
    symlink(&external, &cases)?;
    assert!(cli.run(&["purge-staging"], 1)?.contains("symlink"));
    assert!(external.join(CASE).join("rev-1/manifest.json").is_file());
    fs::remove_file(&cases)?;
    fs::rename(&external, &cases)?;
    let unknown = cases.join(CASE).join("rev-2");
    fs::create_dir(&unknown)?;
    fs::write(unknown.join("keep"), "keep")?;
    cli.run(&["purge-staging"], 0)?;
    assert!(unknown.join("keep").exists());
    Ok(())
}

#[test]
fn config_and_http_credentials_fail_closed() -> TestResult {
    let cli = CliFixture::new()?;
    cli.run(&["init"], 0)?;
    for config in [
        "backend = 'unknown'",
        "backend = 'local'\ntoken = 'private-marker'",
        "backend = 'http'\nurl = 'https://private-marker@localhost'\ntoken = 'private-marker'",
    ] {
        fs::write(cli.path("home/config.toml"), config)?;
        let error = cli.run(&["init"], 2)?;
        assert!(!error.contains("private-marker"));
    }
    fs::write(cli.path("home/config.toml"), "backend = 'local'")?;
    cli.run(&["init"], 0)?;
    let error = cli.run(
        &[
            "init",
            "--vault-url",
            "https://private-marker@localhost",
            "--vault-token-file",
            "absent",
        ],
        2,
    )?;
    assert!(!error.contains("private-marker"));
    Ok(())
}

#[test]
fn discover_and_sync_builtins_skip_unchanged_and_retry_pending_uploads() -> TestResult {
    let cli = CliFixture::new()?;
    let inputs = workspace_root().join("fixtures/t3-codex-basic/inputs");
    let run = |cmd, extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_docket"))
            .current_dir(cli.0.path())
            .env_remove("DOCKET_HOME")
            .env("TRACEVAULT_HOME", "home")
            .args([cmd, "--json", "--source", "t3", "--t3-db"])
            .arg(inputs.join("t3/statev2.sqlite"))
            .arg("--codex-dir")
            .arg(inputs.join("codex"))
            .args(extra)
            .output()
    };
    let discover = run("discover", &[])?;
    assert!(
        discover.status.success(),
        "{}",
        String::from_utf8_lossy(&discover.stderr)
    );
    let rows: Value = serde_json::from_slice(&discover.stdout)?;
    assert_eq!(rows[0]["native_id"], "t3:fixture-0001");
    assert!(!cli.path("home").exists());
    for (flags, count) in [
        (&["--since", "2026-12-03"][..], 1),
        (
            &["--upload", "--secondary-dir", "backup", "--purge-staging"],
            0,
        ),
        (&["--since", "1d"], 0),
    ] {
        let output = run("sync", flags)?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(report["collected"], count);
    }
    assert_eq!(cli.json(&["status"])?["total_revisions"], 1);
    assert_eq!(
        cli.json(&["gc"])?["candidates"][0]["state"],
        "replicated_secondary"
    );
    assert!(
        !cli.path(&format!("home/staging/cases/{CASE}/rev-1"))
            .exists()
    );
    assert!(
        cli.path(&format!("backup/refs/{CASE}/rev-1.json.age"))
            .exists()
    );
    Ok(())
}

#[test]
fn reinitializing_an_existing_vault_never_replaces_offline_keys() -> TestResult {
    let cli = CliFixture::new()?;
    cli.run(&["init"], 0)?;
    for role in ["sanitized", "raw"] {
        let path = cli.path(&format!("home/keys/{role}.agekey"));
        let backup = cli.path("offline");
        fs::rename(&path, &backup)?;
        let error = cli.run(&["init"], 1)?;
        assert!(!path.exists(), "a replacement {role} key was generated");
        assert!(error.contains("missing") && error.contains(role), "{error}");
        fs::rename(&backup, &path)?;
        cli.run(&["init"], 0)?;
    }
    Ok(())
}

#[test]
fn init_refuses_half_initialized_sanitized_only_key_state() -> TestResult {
    let cli = CliFixture::new()?;
    let keys_dir = cli.path("home/keys");
    fs::create_dir_all(&keys_dir)?;
    let san_key = keys_dir.join("sanitized.agekey");
    let raw_key = keys_dir.join("raw.agekey");
    docket_vault::AgeSanitizedKeyRing::generate().save_file_0600(&san_key)?;
    assert!(!cli.path("home/vault/vault.meta.json").exists());
    assert!(!cli.path("home/index.sqlite").exists());
    let error = cli.run(&["init"], 1)?;
    assert!(error.contains("missing keys/raw.agekey"), "{error}");
    assert!(!raw_key.exists(), "raw.agekey must not be created");
    Ok(())
}

#[test]
fn owner_listing_refuses_a_tampered_staged_title() -> TestResult {
    let cli = CliFixture::new()?;
    let id = collect_failure(&cli, "private", "client-nda", "secret")?;
    let card = cli.path(&format!(
        "home/staging/cases/{id}/rev-1/distilled/card.json"
    ));
    fs::write(
        &card,
        serde_json::json!({"case_id":id,"title":"forged-title"}).to_string(),
    )?;
    assert_eq!(cli.json(&["list"])?[0]["title"], "[vault_only]");
    let error = cli.run(&["list", "--include-vault-only"], 1)?;
    assert!(!error.contains("forged-title") && error.contains("digest mismatch"));
    Ok(())
}

#[test]
fn concurrent_initialization_binds_a_single_key_pair() -> TestResult {
    use std::process::Stdio;
    let cli = CliFixture::new()?;
    let children = (0..4)
        .map(|_| {
            Command::new(env!("CARGO_BIN_EXE_docket"))
                .current_dir(cli.0.path())
                .env("HOME", cli.0.path())
                .env("USERPROFILE", cli.0.path())
                .env("LOCALAPPDATA", cli.0.path().join("AppData").join("Local"))
                .env("DOCKET_HOME", "home")
                .env_remove("TRACEVAULT_HOME")
                .args(["init", "--json"])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
        })
        .collect::<Result<Vec<_>, _>>()?;
    let results = children
        .into_iter()
        .map(std::process::Child::wait_with_output)
        .collect::<Result<Vec<_>, _>>()?;
    for result in &results {
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(result.stdout == results[0].stdout);
    }
    assert_eq!(cli.json(&["doctor"])?["healthy"], true);
    Ok(())
}

#[test]
fn blob_reads_validate_the_reference_and_report_the_original_character_window() -> TestResult {
    let cli = CliFixture::uploaded()?;
    cli.run(&["read", CASE, "--view", "blob"], 2)?;
    let blob = "ffbb66f3904fba22930b7d2d6439c131e35de658420b3d56bb994faf7336912f";
    let args = ["read", CASE, "--view", "blob", "--blob-ref", blob];
    let first = cli.json(&args)?;
    assert_eq!(first["page"]["offset"], 0);
    assert_eq!(first["page"]["returned"], 8192);
    assert_eq!(first["page"]["has_more"], true);
    let next = cli.json(&[&args[..], &["--offset", "8192", "--limit", "17"]].concat())?;
    assert_eq!(next["page"]["offset"], 8192);
    assert_eq!(next["page"]["returned"], 17);
    assert_eq!(first["page"]["total"], next["page"]["total"]);
    Ok(())
}

#[test]
fn staged_purge_rejects_unexpected_files_and_bad_manifests_before_removing_any_file() -> TestResult
{
    let cli = CliFixture::uploaded()?;
    let dir = cli.path(&format!("home/staging/cases/{CASE}/rev-1"));
    let card = dir.join("distilled/card.json");
    let bytes = fs::read(&card)?;
    fs::write(dir.join("unrelated"), "keep")?;
    let failed = cli.run(&["purge-staging"], 1)?;
    assert!(failed.contains("unexpected file"));
    assert!(fs::read(&card)? == bytes);
    fs::rename(dir.join("unrelated"), cli.path("moved"))?;
    let manifest = dir.join("manifest.json");
    let original = fs::read(&manifest)?;
    fs::write(&manifest, "{}")?;
    assert!(cli.run(&["purge-staging"], 1)?.contains("sha256 mismatch"));
    assert!(fs::read(&card)? == bytes);
    fs::write(manifest, original)?;
    assert_eq!(cli.json(&["purge-staging"])?["purged"], 1);
    assert_eq!(fs::read_to_string(cli.path("moved"))?, "keep");
    Ok(())
}

#[test]
fn staged_purge_sweeps_orphaned_tombstones_and_rejects_unverified_ones() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let case_dir = cli.path(&format!("home/staging/cases/{CASE}"));
    let rev_dir = case_dir.join("rev-1");
    let crashed_mid_unlink = case_dir.join(".removing-rev-1-99999-0");
    fs::rename(&rev_dir, &crashed_mid_unlink)?;
    assert_eq!(cli.json(&["purge-staging"])?["purged"], 1);
    assert!(!crashed_mid_unlink.exists());

    let crashed_after_manifest = case_dir.join(".removing-rev-1-99999-1");
    fs::create_dir_all(crashed_after_manifest.join("raw"))?;
    assert_eq!(cli.json(&["purge-staging"])?["purged"], 1);
    assert!(!crashed_after_manifest.exists());

    let unverified = case_dir.join(".removing-rev-1-99999-2");
    fs::create_dir_all(&unverified)?;
    let stray = unverified.join("stray.txt");
    fs::write(&stray, "keep")?;
    assert!(
        cli.run(&["purge-staging"], 1)?
            .contains("missing manifest.json")
    );
    assert_eq!(fs::read_to_string(&stray)?, "keep");
    Ok(())
}

#[test]
fn premature_backup_commands_do_not_leave_an_uninitializable_archive() -> TestResult {
    for argv in [
        &["upload-and-verify", CASE][..],
        &["replicate", CASE, "--secondary-dir", "other"],
    ] {
        let cli = CliFixture::new()?;
        cli.run(argv, 1)?;
        assert!(!cli.path("home").exists());
        assert!(!cli.path("other").exists());
        cli.run(&["init"], 0)?;
    }
    let cli = CliFixture::new()?;
    docket_index::SqliteIndex::open(&cli.path("home/index.sqlite"))?;
    cli.run(&["init"], 0)?;
    assert_eq!(cli.json(&["doctor"])?["healthy"], true);
    Ok(())
}

fn run_with_default_home(
    home_root: &std::path::Path,
    envs: &[(&str, &str)],
    args: &[&str],
) -> std::io::Result<std::process::Output> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_docket"));
    cmd.current_dir(home_root)
        .env("HOME", home_root)
        .env("USERPROFILE", home_root)
        .env("LOCALAPPDATA", home_root.join("AppData").join("Local"))
        .env_remove("DOCKET_HOME")
        .env_remove("TRACEVAULT_HOME")
        .env_remove("CASE_VAULT_HOME")
        .env_remove("XDG_DATA_HOME");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.args(args).output()
}

#[test]
fn default_home_prefers_docket_falls_back_to_legacy() -> TestResult {
    // 1. Fresh HOME creates ~/.local/share/docket.
    let fresh = CliFixture::new()?;
    let init = run_with_default_home(fresh.0.path(), &[], &["--json", "init"])?;
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let docket_dir = fresh.path(".local/share/docket");
    assert!(docket_dir.join("vault/vault.meta.json").is_file());
    assert!(!fresh.path(".local/share/tracevault").exists());

    // 2. Existing ~/.local/share/tracevault is used automatically when ~/.local/share/docket is absent.
    let legacy_fx = CliFixture::new()?;
    let legacy_dir = legacy_fx
        .0
        .path()
        .join(".local")
        .join("share")
        .join("tracevault");
    let init_legacy = run_with_default_home(
        legacy_fx.0.path(),
        &[("TRACEVAULT_HOME", &legacy_dir.to_string_lossy())],
        &["--json", "init"],
    )?;
    assert!(
        init_legacy.status.success(),
        "{}",
        String::from_utf8_lossy(&init_legacy.stderr)
    );
    let status = run_with_default_home(legacy_fx.0.path(), &[], &["--json", "status"])?;
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    let parsed: Value = serde_json::from_slice(&status.stdout)?;
    assert_eq!(parsed["vault_home"], legacy_dir.display().to_string());
    assert!(!legacy_fx.path(".local/share/docket").exists());

    // 3. Env precedence: DOCKET_HOME overrides TRACEVAULT_HOME and CASE_VAULT_HOME.
    let env_docket = legacy_fx.path("env-docket");
    let env_docket_s = env_docket.to_string_lossy().into_owned();
    let legacy_s = legacy_dir.to_string_lossy().into_owned();
    let init_env = run_with_default_home(
        legacy_fx.0.path(),
        &[
            ("DOCKET_HOME", &env_docket_s),
            ("TRACEVAULT_HOME", &legacy_s),
            ("CASE_VAULT_HOME", &legacy_s),
        ],
        &["--json", "init"],
    )?;
    assert!(
        init_env.status.success(),
        "{}",
        String::from_utf8_lossy(&init_env.stderr)
    );
    assert!(env_docket.join("vault/vault.meta.json").is_file());
    Ok(())
}

#[test]
fn empty_docket_home_falls_back_and_symlinks_fail_closed() -> TestResult {
    let legacy_fx = CliFixture::new()?;
    let legacy_dir = legacy_fx
        .0
        .path()
        .join(".local")
        .join("share")
        .join("tracevault");
    let init_legacy = run_with_default_home(
        legacy_fx.0.path(),
        &[("TRACEVAULT_HOME", &legacy_dir.to_string_lossy())],
        &["--json", "init"],
    )?;
    assert!(
        init_legacy.status.success(),
        "{}",
        String::from_utf8_lossy(&init_legacy.stderr)
    );

    // Empty DOCKET_HOME="" falls back instead of failing argument parsing.
    let empty_env_status = run_with_default_home(
        legacy_fx.0.path(),
        &[("DOCKET_HOME", "")],
        &["--json", "status"],
    )?;
    assert!(
        empty_env_status.status.success(),
        "{}",
        String::from_utf8_lossy(&empty_env_status.stderr)
    );
    let empty_parsed: Value = serde_json::from_slice(&empty_env_status.stdout)?;
    assert_eq!(empty_parsed["vault_home"], legacy_dir.display().to_string());
    let empty_skills = run_with_default_home(
        legacy_fx.0.path(),
        &[("DOCKET_HOME", "")],
        &["skills", "get"],
    )?;
    assert!(
        empty_skills.status.success(),
        "{}",
        String::from_utf8_lossy(&empty_skills.stderr)
    );

    // Hostile symlinks (dangling and existing-target) at ~/.local/share/docket must fail closed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let docket_link = legacy_fx.path(".local/share/docket");
        symlink(legacy_fx.path("nonexistent-target"), &docket_link)?;
        let rejected = run_with_default_home(legacy_fx.0.path(), &[], &["init"])?;
        assert!(!rejected.status.success());
        let stderr = String::from_utf8(rejected.stderr)?;
        assert!(stderr.contains("invalid vault home"), "{stderr}");

        fs::remove_file(&docket_link)?;
        let existing_target = legacy_fx.path("existing-target");
        fs::create_dir_all(&existing_target)?;
        symlink(&existing_target, &docket_link)?;
        let rejected_existing = run_with_default_home(legacy_fx.0.path(), &[], &["init"])?;
        assert!(!rejected_existing.status.success());
        let stderr_existing = String::from_utf8(rejected_existing.stderr)?;
        assert!(
            stderr_existing.contains("invalid vault home"),
            "{stderr_existing}"
        );

        let rejected_discover = run_with_default_home(
            legacy_fx.0.path(),
            &[],
            &["discover", "--source", "plugin", "--json"],
        )?;
        assert!(!rejected_discover.status.success());
        let stderr_discover = String::from_utf8(rejected_discover.stderr)?;
        assert!(
            stderr_discover.contains("invalid vault home"),
            "{stderr_discover}"
        );
    }
    Ok(())
}

#[test]
fn doctor_reports_archive_classification_and_preserves_legacy_json_contract() -> TestResult {
    // Strict v0.4.0 client wire contract for `docket --json doctor`.
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LegacyDoctorCheck {
        name: String,
        ok: bool,
        status: String,
        detail: String,
    }

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LegacyDoctorReport {
        healthy: bool,
        checks: Vec<LegacyDoctorCheck>,
    }

    let cli = CliFixture::new()?;
    cli.run(&["init"], 0)?;
    let empty_report: LegacyDoctorReport =
        serde_json::from_str(&cli.run(&["--json", "doctor"], 0)?)?;
    assert!(empty_report.healthy);
    let empty_diag = empty_report
        .checks
        .iter()
        .find(|c| c.name == "archive_classification")
        .ok_or("missing empty archive_classification check")?;
    assert_eq!(empty_diag.detail, "0 cases indexed");

    let _secret_id = collect_failure(
        &cli,
        "SUPER_SECRET_CLIENT_TITLE_MARKER",
        "client-nda",
        "secret",
    )?;
    let _open_id = collect_failure(&cli, "normal-open-session", "own-private", "normal")?;

    let raw = cli.run(&["--json", "doctor"], 0)?;
    assert!(
        !raw.contains("SUPER_SECRET_CLIENT_TITLE_MARKER"),
        "doctor output must never leak vault-only titles"
    );

    let report: LegacyDoctorReport = serde_json::from_str(&raw)?;
    assert!(report.healthy);
    let diag = report
        .checks
        .iter()
        .find(|c| c.name == "archive_classification")
        .ok_or("missing archive_classification check")?;
    assert!(diag.ok);
    assert_eq!(diag.status, "pass");
    assert!(
        diag.detail
            .contains("vault_only=1 (client_nda=1, secret=0)"),
        "unexpected archive_classification detail: {}",
        diag.detail
    );

    // Also verify text mode prints the diagnostic line cleanly without secrets.
    let text = cli.run(&["doctor"], 0)?;
    assert!(text.contains("[OK] archive_classification:"));
    assert!(!text.contains("SUPER_SECRET_CLIENT_TITLE_MARKER"));
    Ok(())
}

#[test]
fn status_json_fails_on_corrupt_vault_meta_but_allows_uninitialized() -> TestResult {
    let cli = CliFixture::new()?;
    cli.run(&["init"], 0)?;
    let meta_path = cli.path("home/vault/vault.meta.json");

    // Missing vault.meta.json keeps soft uninitialized status with null metadata.
    fs::remove_file(&meta_path)?;
    let uninit = cli.json(&["status"])?;
    assert!(uninit["vault_meta"].is_null());

    // Corrupt vault.meta.json must fail instead of masking corruption behind null.
    fs::write(&meta_path, "{corrupt json")?;
    let err = cli.run(&["--json", "status"], 1)?;
    assert!(
        err.to_ascii_lowercase().contains("vault"),
        "expected vault metadata error, got: {err}"
    );
    Ok(())
}

fn copy_dir_recursive(src: &std::path::Path, dst: &std::path::Path) -> TestResult {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let target = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_recursive(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

#[test]
fn sync_detects_linked_codex_update_when_t3_updated_at_is_unchanged() -> TestResult {
    let cli = CliFixture::new()?;
    let inputs = cli.path("inputs");
    copy_dir_recursive(
        &workspace_root().join("fixtures/t3-codex-basic/inputs"),
        &inputs,
    )?;

    // Swap compressed rollout for plain JSONL so the test needs no external zstd binary.
    let archived = inputs.join("codex/archived_sessions");
    let stem = "rollout-2026-12-03T08-54-52-00000000-0000-4000-8000-000000000001";
    fs::remove_file(archived.join(format!("{stem}.jsonl.zst")))?;
    let rollout = archived.join(format!("{stem}.jsonl"));
    let first_line = serde_json::json!({
        "timestamp": "2026-12-03T08:55:00Z",
        "type": "response_item",
        "payload": {
            "type": "message",
            "role": "user",
            "content": [{"type": "input_text", "text": "Initial Codex child message"}]
        }
    });
    fs::write(&rollout, format!("{first_line}\n"))?;

    let t3_db = inputs
        .join("t3/statev2.sqlite")
        .to_string_lossy()
        .into_owned();
    let codex_dir = inputs.join("codex").to_string_lossy().into_owned();
    let sync_args = [
        "sync",
        "--source",
        "t3",
        "--t3-db",
        &t3_db,
        "--codex-dir",
        &codex_dir,
    ];

    let first = cli.json(&sync_args)?;
    assert_eq!(first["collected"], 1, "{first}");
    assert_eq!(cli.json(&["status"])?["total_revisions"], 1);

    // Unchanged second run skips via payload equality.
    let second = cli.json(&sync_args)?;
    assert_eq!(second["collected"], 0, "{second}");
    assert_eq!(second["skipped"], 1, "{second}");
    assert_eq!(cli.json(&["status"])?["total_revisions"], 1);

    // Mutate only the linked Codex rollout while leaving T3 updated_at untouched.
    let second_line = serde_json::json!({
        "timestamp": "2026-12-03T08:56:00Z",
        "type": "response_item",
        "payload": {
            "type": "message",
            "role": "user",
            "content": [{"type": "input_text", "text": "Updated Codex child message"}]
        }
    });
    fs::write(&rollout, format!("{first_line}\n{second_line}\n"))?;

    let third = cli.json(&sync_args)?;
    assert_eq!(third["collected"], 1, "{third}");
    assert_eq!(cli.json(&["status"])?["total_revisions"], 2);
    Ok(())
}
