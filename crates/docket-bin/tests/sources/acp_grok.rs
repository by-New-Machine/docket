use std::fs;

use serde_json::{Value, json};

use crate::{CliFixture, TestResult, TestValue};

const SOURCES: [(&str, &str); 2] = [("acp", "--acp-session"), ("grok", "--grok-session")];
const PATHS: [&str; 4] = ["--acp-dir", "acp-sessions", "--grok-dir", "grok-sessions"];
const TITLE: &str =
    "Inspect \x1b[31mcolor\u{202e}\nrepo-marker user-marker API_KEY=private_value_998877";
const UPDATED: &str = "2026-04-03T11:00:00Z";
const ACP_ID: &str = "acp-cli-1";
const GROK_ID: &str = "grok-cli-1";

fn write_acp_fixture(cli: &CliFixture, repo: &std::path::Path) -> TestResult {
    let acp_dir = cli.path("acp-sessions");
    fs::create_dir_all(&acp_dir)?;
    let acp_lines = [
        json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "timestamp": UPDATED,
            "cwd": repo.to_string_lossy(),
            "params": {
                "sessionId": ACP_ID,
                "update": {
                    "sessionUpdate": "user_message_chunk",
                    "content": {"type": "text", "text": TITLE}
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "timestamp": UPDATED,
            "params": {
                "sessionId": ACP_ID,
                "update": {
                    "sessionUpdate": "tool_call",
                    "toolCallId": "tc-acp",
                    "kind": "execute",
                    "rawInput": {"command": "cargo test"}
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "timestamp": UPDATED,
            "params": {
                "sessionId": ACP_ID,
                "update": {
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "tc-acp",
                    "status": "completed",
                    "rawOutput": {"exitCode": 0}
                }
            }
        }),
    ];
    fs::write(
        acp_dir.join(format!("{ACP_ID}.jsonl")),
        format!(
            "{}\n",
            acp_lines
                .iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join("\n")
        ),
    )?;
    Ok(())
}

fn write_grok_fixture(cli: &CliFixture, repo: &std::path::Path) -> TestResult {
    let grok_sess = cli.path(&format!("grok-sessions/repo_nested/{GROK_ID}"));
    fs::create_dir_all(&grok_sess)?;
    fs::write(
        grok_sess.join("summary.json"),
        serde_json::to_vec_pretty(&json!({
            "info": {"id": GROK_ID, "cwd": repo.to_string_lossy()},
            "generated_title": TITLE,
            "created_at": UPDATED,
            "last_active_at": UPDATED,
            "current_model_id": "grok-code-synthetic",
            "head_branch": "main"
        }))?,
    )?;
    fs::write(
        grok_sess.join("signals.json"),
        serde_json::to_vec_pretty(&json!({
            "primaryModelId": "grok-code-synthetic",
            "modelsUsed": ["grok-code-synthetic"]
        }))?,
    )?;
    let grok_lines = [
        json!({
            "jsonrpc": "2.0",
            "method": "_x.ai/session/update",
            "timestamp": UPDATED,
            "params": {
                "sessionId": GROK_ID,
                "update": {
                    "sessionUpdate": "user_message_chunk",
                    "content": {"type": "text", "text": TITLE}
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "_x.ai/session/update",
            "timestamp": UPDATED,
            "params": {
                "sessionId": GROK_ID,
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": {"type": "text", "text": "Checked."}
                }
            }
        }),
    ];
    fs::write(
        grok_sess.join("updates.jsonl"),
        format!(
            "{}\n",
            grok_lines
                .iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join("\n")
        ),
    )?;
    Ok(())
}

fn fixture() -> TestValue<CliFixture> {
    let cli = CliFixture::new()?;
    let repo = cli.path("repo/nested");
    fs::create_dir_all(&repo)?;
    write_acp_fixture(&cli, &repo)?;
    write_grok_fixture(&cli, &repo)?;
    Ok(cli)
}

fn write_policies(cli: &CliFixture, repo: &str, user: &str) -> TestResult {
    fs::write(
        cli.path("repo/.archive-policy.toml"),
        format!("redact_extra_patterns = ['repo-marker']\n{repo}"),
    )?;
    fs::write(
        cli.path("home/policy.toml"),
        format!("redact_extra_patterns = ['user-marker']\n{user}"),
    )?;
    Ok(())
}

fn assert_redacted(text: &str) {
    assert!(text.contains("Inspect"));
    assert!(text.contains("[REDACTED:ENV_SECRET]"));
    assert_eq!(text.matches("[REDACTED:CUSTOM_SECRET]").count(), 2);
    for forbidden in ["repo-marker", "user-marker", "private_value_998877"] {
        assert!(!text.contains(forbidden));
    }
}

fn doctor(cli: &CliFixture, flags: &[&str], code: i32) -> TestValue<String> {
    let out = cli
        .command()
        .args(["doctor", "--json"])
        .args(flags)
        .output()?;
    assert_eq!(out.status.code(), Some(code));
    let report: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(report["healthy"], code == 0);
    let check = report["checks"]
        .as_array()
        .ok_or("checks")?
        .iter()
        .find(|c| c["name"] == "local_sources_detected")
        .ok_or("local_sources_detected")?;
    assert_eq!(check["ok"], code == 0);
    Ok(check["detail"].as_str().ok_or("detail")?.to_owned())
}

#[test]
fn discover_collect_sync_and_doctor_work_for_acp_and_grok() -> TestResult {
    let cli = fixture()?;
    cli.run(&["init"], 0)?;
    write_policies(&cli, "", "")?;

    for (source, expected_id) in [("acp", ACP_ID), ("grok", GROK_ID)] {
        let args = [&["discover", "--source", source][..], &PATHS].concat();
        let rows = cli.json(&args)?;
        assert_eq!(rows.as_array().ok_or("rows")?.len(), 1);
        assert_eq!(rows[0]["source"], source);
        assert_eq!(rows[0]["native_id"], expected_id);
        let title = rows[0]["title"].as_str().ok_or("title")?;
        assert_redacted(title);
        assert!(!title.contains(['\x1b', '\u{202e}', '\n']));
    }

    // Collect ACP and Grok sessions.
    let acp_receipt = cli.json(&[
        "collect",
        "--acp-session",
        ACP_ID,
        "--acp-dir",
        "acp-sessions",
        "--data-rights",
        "own-open",
    ])?;
    assert_eq!(acp_receipt["artifacts"], 1);
    assert_eq!(acp_receipt["events"], 3);

    let grok_receipt = cli.json(&[
        "collect",
        "--grok-session",
        GROK_ID,
        "--grok-dir",
        "grok-sessions",
        "--data-rights",
        "own-open",
    ])?;
    assert_eq!(grok_receipt["artifacts"], 3);
    assert_eq!(grok_receipt["events"], 2);

    // Sync watermarks skip already-collected sessions on a fresh archive after first sync.
    let sync_cli = fixture()?;
    sync_cli.run(&["init"], 0)?;
    for (source, _) in SOURCES {
        let args = [&["sync", "--source", source][..], &PATHS].concat();
        let first = sync_cli.json(&args)?;
        assert_eq!(first["discovered"], 1);
        assert_eq!(first["collected"], 1);
        assert_eq!(first["skipped"], 0);

        let second = sync_cli.json(&args)?;
        assert_eq!(second["discovered"], 1);
        assert_eq!(second["collected"], 0);
        assert_eq!(second["skipped"], 1);
    }

    // Doctor counts explicit CLI and env-override sources and detects defaults without probing.
    assert_eq!(
        doctor(&cli, &PATHS, 0)?,
        "acp (1 sessions), grok (1 sessions)"
    );
    let out = cli
        .command()
        .env("DOCKET_ACP_DIR", cli.path("acp-sessions"))
        .env("DOCKET_GROK_DIR", cli.path("grok-sessions"))
        .args(["doctor", "--json"])
        .output()?;
    assert!(out.status.success());
    let env_report: Value = serde_json::from_slice(&out.stdout)?;
    let detail = env_report["checks"]
        .as_array()
        .ok_or("checks")?
        .iter()
        .find(|c| c["name"] == "local_sources_detected")
        .and_then(|c| c["detail"].as_str())
        .ok_or("detail")?;
    assert_eq!(detail, "acp (1 sessions), grok (1 sessions)");
    Ok(())
}

#[test]
fn env_vars_and_default_dirs_discover_acp_and_grok_sessions() -> TestResult {
    let cli = fixture()?;
    // Env vars DOCKET_ACP_DIR / DOCKET_GROK_DIR override defaults.
    for (source, env_key, dir_name, expected_id) in [
        ("acp", "DOCKET_ACP_DIR", "acp-sessions", ACP_ID),
        ("grok", "DOCKET_GROK_DIR", "grok-sessions", GROK_ID),
    ] {
        let out = cli
            .command()
            .env(env_key, cli.path(dir_name))
            .args(["discover", "--source", source, "--json"])
            .output()?;
        assert!(out.status.success());
        let rows: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(rows[0]["source"], source);
        assert_eq!(rows[0]["native_id"], expected_id);
    }

    // Default directories (~/.local/share/acp/sessions and ~/.grok/sessions) auto-discover.
    fs::create_dir_all(cli.path(".local/share/acp"))?;
    fs::rename(
        cli.path("acp-sessions"),
        cli.path(".local/share/acp/sessions"),
    )?;
    fs::create_dir_all(cli.path(".grok"))?;
    fs::rename(cli.path("grok-sessions"), cli.path(".grok/sessions"))?;
    for (source, expected_id) in [("acp", ACP_ID), ("grok", GROK_ID)] {
        let rows = cli.json(&["discover", "--source", source])?;
        assert_eq!(rows[0]["source"], source);
        assert_eq!(rows[0]["native_id"], expected_id);
    }
    Ok(())
}

#[test]
fn reserved_plugin_names_and_conflicting_flags_reject_acp_and_grok() -> TestResult {
    let cli = CliFixture::new()?;
    for (name, flag) in SOURCES {
        let err = cli.run(
            &[
                "collect",
                "--plugin-name",
                name,
                "--plugin-bin",
                "./absent",
                "--plugin-session",
                "s1",
            ],
            2,
        )?;
        assert!(err.contains("reserved for a built-in adapter"), "{err}");

        let err_disc = cli.run(
            &[
                "discover",
                "--plugin-name",
                name,
                "--plugin-bin",
                "./absent",
            ],
            2,
        )?;
        assert!(
            err_disc.contains("reserved for a built-in adapter"),
            "{err_disc}"
        );

        let conflict = cli.run(&["collect", flag, "s1", "--claude-session", "s2"], 2)?;
        assert!(conflict.contains("specify only one source flag"));
        assert!(conflict.contains("--acp-session") && conflict.contains("--grok-session"));
    }
    assert!(!cli.path("home").exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn colliding_acp_and_grok_path_plugins_are_never_executed() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let cli = CliFixture::new()?;
    for (name, _) in SOURCES {
        let path = cli.path(&format!("docket-adapter-{name}"));
        fs::write(&path, "#!/bin/sh\nprintf invoked > called\nexit 1\n")?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    assert_eq!(cli.json(&["discover", "--source", "plugin"])?, json!([]));
    assert_eq!(cli.json(&["sync", "--source", "plugin"])?["discovered"], 0);
    assert!(!cli.path("called").exists());
    Ok(())
}

#[test]
fn t3_multi_provider_linking_loads_grok_session() -> TestResult {
    let cli = CliFixture::new()?;
    cli.run(&["init"], 0)?;
    let repo = cli.path("repo");
    fs::create_dir_all(&repo)?;
    write_grok_fixture(&cli, &repo)?;

    let t3 = rusqlite::Connection::open(cli.path("t3.sqlite"))?;
    t3.execute_batch(
        "CREATE TABLE projection_projects (project_id TEXT PRIMARY KEY, title TEXT, workspace_root TEXT);
         CREATE TABLE orchestration_v2_projection_threads (
             thread_id TEXT PRIMARY KEY, project_id TEXT, title TEXT, default_provider TEXT,
             runtime_mode TEXT, interaction_mode TEXT, active_provider_thread_id TEXT,
             created_at TEXT, updated_at TEXT, deleted_at TEXT, branch TEXT, settings_json TEXT
         );
         CREATE TABLE orchestration_v2_projection_provider_threads (
             thread_id TEXT, provider_thread_id TEXT, provider TEXT, status TEXT, ordinal INTEGER, payload_json TEXT
         );
         CREATE TABLE orchestration_v2_projection_messages (
             thread_id TEXT, message_id TEXT, run_id TEXT, role TEXT, created_at TEXT, updated_at TEXT, payload_json TEXT
         );
         CREATE TABLE orchestration_v2_projection_turn_items (
             thread_id TEXT, turn_item_id TEXT, run_id TEXT, parent_item_id TEXT,
             ordinal INTEGER, type TEXT, payload_json TEXT
         );",
    )?;
    t3.execute(
        "INSERT INTO projection_projects VALUES ('p1', 'demo', ?1)",
        [repo.to_string_lossy().as_ref()],
    )?;
    t3.execute_batch(&format!(
        "INSERT INTO orchestration_v2_projection_threads VALUES (
             't3-grok', 'p1', 'Grok thread', 'grok', 'auto', 'default', 'pt-grok',
             '{UPDATED}', '{UPDATED}', NULL, NULL, '{{}}'
         );
         INSERT INTO orchestration_v2_projection_provider_threads VALUES
             ('t3-grok', 'pt-grok', 'grok', 'active', 1, '{{\"nativeThreadRef\":{{\"strength\":\"strong\",\"nativeId\":\"{GROK_ID}\"}}}}');
         INSERT INTO orchestration_v2_projection_turn_items VALUES
             ('t3-grok', 'ti-1', 'r1', NULL, 1, 'user_message', '{{\"text\":\"Run Grok checks\",\"startedAt\":\"{UPDATED}\"}}');"
    ))?;
    drop(t3);

    let receipt = cli.json(&[
        "collect",
        "--t3-thread",
        "t3-grok",
        "--t3-db",
        "t3.sqlite",
        "--grok-dir",
        "grok-sessions",
    ])?;
    // 1 T3 thread + 3 Grok Build artifacts (updates.jsonl + summary.json + signals.json)
    assert_eq!(receipt["artifacts"], 4);

    let case_id = receipt["case_id"].as_str().ok_or("case_id")?;
    let manifest_raw =
        fs::read_to_string(cli.path(&format!("home/staging/cases/{case_id}/rev-1/manifest.json")))?;
    let manifest: Value = serde_json::from_str(&manifest_raw)?;
    let sources: Vec<&str> = manifest["artifacts"]
        .as_array()
        .ok_or("artifacts")?
        .iter()
        .filter_map(|a| a["source"].as_str())
        .collect();
    assert!(sources.contains(&"t3"), "{sources:?}");
    assert!(sources.contains(&"grok"), "{sources:?}");

    let help = cli.run(&["collect", "--help"], 0)?;
    assert!(
        help.contains("--grok-dir"),
        "collect --help missing --grok-dir"
    );
    assert!(
        help.contains("DOCKET_ACP_DIR") && help.contains("DOCKET_GROK_DIR"),
        "collect --help missing DOCKET_ACP_DIR / DOCKET_GROK_DIR"
    );
    Ok(())
}

#[test]
fn acp_and_grok_env_overrides_fail_closed_without_home_fallback() -> TestResult {
    let cli = fixture()?;
    cli.run(&["init"], 0)?;

    // Populate default $HOME stores to prove invalid env vars NEVER fall back to $HOME.
    fs::create_dir_all(cli.path(".local/share/acp"))?;
    fs::rename(
        cli.path("acp-sessions"),
        cli.path(".local/share/acp/sessions"),
    )?;
    fs::create_dir_all(cli.path(".grok"))?;
    fs::rename(cli.path("grok-sessions"), cli.path(".grok/sessions"))?;

    let parent_traversal = cli.path("grok/../.grok/sessions");
    let parent_str = parent_traversal.to_string_lossy().into_owned();
    for (var, source, bad_val) in [
        ("DOCKET_ACP_DIR", "acp", "./acp-sessions"),
        ("DOCKET_ACP_DIR", "acp", "//unc/share"),
        ("DOCKET_ACP_DIR", "acp", parent_str.as_str()),
        ("DOCKET_GROK_DIR", "grok", "./grok-sessions"),
        ("DOCKET_GROK_DIR", "grok", "//unc/share"),
        ("DOCKET_GROK_DIR", "grok", parent_str.as_str()),
    ] {
        let disc = cli
            .command()
            .env(var, bad_val)
            .args(["discover", "--source", source, "--json"])
            .output()?;
        assert_eq!(
            disc.status.code(),
            Some(2),
            "{var}={bad_val} should fail closed on discover"
        );
        let doc = cli
            .command()
            .env(var, bad_val)
            .args(["doctor", "--json"])
            .output()?;
        assert_eq!(
            doc.status.code(),
            Some(1),
            "{var}={bad_val} should fail doctor"
        );
    }
    Ok(())
}

#[cfg(unix)]
fn write_t3_symlink_db(path: &std::path::Path, repo: &std::path::Path) -> TestResult {
    let t3 = rusqlite::Connection::open(path)?;
    t3.execute_batch(
        "CREATE TABLE projection_projects (project_id TEXT PRIMARY KEY, title TEXT, workspace_root TEXT);
         CREATE TABLE orchestration_v2_projection_threads (
             thread_id TEXT PRIMARY KEY, project_id TEXT, title TEXT, default_provider TEXT,
             runtime_mode TEXT, interaction_mode TEXT, active_provider_thread_id TEXT,
             created_at TEXT, updated_at TEXT, deleted_at TEXT, branch TEXT, settings_json TEXT
         );
         CREATE TABLE orchestration_v2_projection_provider_threads (
             thread_id TEXT, provider_thread_id TEXT, provider TEXT, status TEXT, ordinal INTEGER, payload_json TEXT
         );
         CREATE TABLE orchestration_v2_projection_messages (
             thread_id TEXT, message_id TEXT, run_id TEXT, role TEXT, created_at TEXT, updated_at TEXT, payload_json TEXT
         );
         CREATE TABLE orchestration_v2_projection_turn_items (
             thread_id TEXT, turn_item_id TEXT, run_id TEXT, parent_item_id TEXT,
             ordinal INTEGER, type TEXT, payload_json TEXT
         );",
    )?;
    t3.execute(
        "INSERT INTO projection_projects VALUES ('p1', 'demo', ?1)",
        [repo.to_string_lossy().as_ref()],
    )?;
    t3.execute_batch(&format!(
        "INSERT INTO orchestration_v2_projection_threads VALUES
             ('t3-grok-sym', 'p1', 'Grok sym', 'grok', 'auto', 'default', 'pt-g', '{UPDATED}', '{UPDATED}', NULL, NULL, '{{}}'),
             ('t3-oc-sym', 'p1', 'OC sym', 'opencode', 'auto', 'default', 'pt-o', '{UPDATED}', '{UPDATED}', NULL, NULL, '{{}}');
         INSERT INTO orchestration_v2_projection_provider_threads VALUES
             ('t3-grok-sym', 'pt-g', 'grok', 'active', 1, '{{\"nativeThreadRef\":{{\"strength\":\"strong\",\"nativeId\":\"{GROK_ID}\"}}}}'),
             ('t3-oc-sym', 'pt-o', 'opencode', 'active', 1, '{{\"nativeThreadRef\":{{\"strength\":\"strong\",\"nativeId\":\"oc-sym-1\"}}}}');
         INSERT INTO orchestration_v2_projection_turn_items VALUES
             ('t3-grok-sym', 'ti-1', 'r1', NULL, 1, 'user_message', '{{\"text\":\"Grok\",\"startedAt\":\"{UPDATED}\"}}'),
             ('t3-oc-sym', 'ti-2', 'r2', NULL, 1, 'user_message', '{{\"text\":\"OC\",\"startedAt\":\"{UPDATED}\"}}');"
    ))?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn symlinked_grok_env_and_opencode_db_fail_closed_in_discover_doctor_and_t3_linking() -> TestResult
{
    use std::os::unix::fs::symlink;

    let cli = fixture()?;
    cli.run(&["init"], 0)?;
    let repo = cli.path("repo");
    fs::create_dir_all(&repo)?;

    let grok_link = cli.path("grok-link");
    symlink(cli.path("grok-sessions"), &grok_link)?;

    let disc_grok = cli
        .command()
        .env("DOCKET_GROK_DIR", &grok_link)
        .args(["discover", "--source", "grok", "--json"])
        .output()?;
    assert_eq!(disc_grok.status.code(), Some(1));
    let doc_grok = cli
        .command()
        .env("DOCKET_GROK_DIR", &grok_link)
        .args(["doctor", "--json"])
        .output()?;
    assert_eq!(doc_grok.status.code(), Some(1));

    let oc_real = cli.path("opencode-real.db");
    let oc = rusqlite::Connection::open(&oc_real)?;
    oc.execute_batch(
        "CREATE TABLE session (id TEXT PRIMARY KEY, project_id TEXT, directory TEXT, title TEXT, time_created INTEGER, time_updated INTEGER);
         CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, data TEXT);
         CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT, time_created INTEGER, data TEXT);
         INSERT INTO session VALUES ('oc-sym-1', 'p1', '/repo', 'Symlink OC', 1775815200, 1775815205);
         INSERT INTO message VALUES ('m1', 'oc-sym-1', 1775815200, '{\"role\":\"user\"}');
         INSERT INTO part VALUES ('pt1', 'm1', 'oc-sym-1', 1775815201, '{\"type\":\"text\",\"text\":\"Hello\"}');",
    )?;
    drop(oc);
    let oc_link = cli.path("opencode-link.db");
    symlink(&oc_real, &oc_link)?;

    let disc_oc = cli.run(
        &[
            "discover",
            "--source",
            "opencode",
            "--opencode-db",
            "opencode-link.db",
        ],
        1,
    )?;
    assert!(
        disc_oc.contains("symlink") || disc_oc.contains("opencode discovery failed"),
        "{disc_oc}"
    );

    write_t3_symlink_db(&cli.path("t3.sqlite"), &repo)?;

    // Symlinked DOCKET_GROK_DIR fails closed during T3 linking instead of skipping.
    let col_grok = cli
        .command()
        .env("DOCKET_GROK_DIR", &grok_link)
        .args([
            "collect",
            "--t3-thread",
            "t3-grok-sym",
            "--t3-db",
            "t3.sqlite",
        ])
        .output()?;
    assert_eq!(col_grok.status.code(), Some(2));

    // Symlinked --opencode-db fails closed during T3 linking instead of following the link.
    let col_oc = cli.run(
        &[
            "collect",
            "--t3-thread",
            "t3-oc-sym",
            "--t3-db",
            "t3.sqlite",
            "--opencode-db",
            "opencode-link.db",
        ],
        2,
    )?;
    assert!(
        col_oc.contains("failed to load linked opencode"),
        "{col_oc}"
    );
    Ok(())
}
