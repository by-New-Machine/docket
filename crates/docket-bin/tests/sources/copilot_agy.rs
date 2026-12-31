use std::fs;
use std::path::Path;

use rusqlite::{Connection, params};
use serde_json::{Value, json};

use crate::{CliFixture, TestResult, TestValue};

const SOURCES: [(&str, &str); 2] = [("copilot", "--copilot-session"), ("agy", "--agy-session")];
const PATHS: [&str; 4] = ["--copilot-dir", "copilot", "--agy-dir", "agy"];
const UPDATED: &str = "2026-04-10T10:00:00Z";
const ID: &str = "session-1";

fn write_copilot_fixture(root: &Path, id: &str, repo: &Path, updated: &str) -> TestResult {
    let dir = root.join(id);
    fs::create_dir_all(&dir)?;
    fs::write(
        dir.join("workspace.yaml"),
        format!(
            "id: {id}\ncwd: \"{}\"\nname: \"Copilot check task\"\ncreated_at: {updated}\nupdated_at: {updated}\n",
            repo.to_string_lossy().replace('\\', "\\\\")
        ),
    )?;
    let events = [
        json!({
            "type": "session.start",
            "timestamp": updated,
            "data": { "sessionId": id, "startTime": updated, "context": { "cwd": repo } }
        })
        .to_string(),
        json!({
            "type": "user.message",
            "timestamp": updated,
            "data": { "content": "Run checks for Copilot" }
        })
        .to_string(),
    ]
    .join("\n");
    fs::write(dir.join("events.jsonl"), format!("{events}\n"))?;
    Ok(())
}

fn write_agy_fixture(root: &Path, id: &str, repo: &Path, updated: &str, title: &str) -> TestResult {
    let logs = root.join("brain").join(id).join(".system_generated/logs");
    fs::create_dir_all(&logs)?;
    let transcript = [
        json!({
            "step_index": 1,
            "type": "USER_INPUT",
            "created_at": updated,
            "content": format!("User prompt for {title}")
        })
        .to_string(),
        json!({
            "step_index": 2,
            "type": "PLANNER_RESPONSE",
            "created_at": updated,
            "model": "gemini-3-pro",
            "content": "Completed check"
        })
        .to_string(),
    ]
    .join("\n");
    fs::write(logs.join("transcript.jsonl"), format!("{transcript}\n"))?;

    let db = Connection::open(root.join("conversation_summaries.db"))?;
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS conversation_summaries (
            conversation_id TEXT PRIMARY KEY,
            title TEXT,
            step_count INTEGER,
            last_modified_time TEXT,
            workspace_uris TEXT,
            status TEXT,
            parent_conversation_id TEXT,
            nesting_depth INTEGER,
            killed INTEGER
        );",
    )?;
    let repo_str = repo.to_string_lossy().replace('\\', "/");
    let uri = if repo_str.starts_with('/') {
        format!("file://{repo_str}")
    } else {
        format!("file:///{repo_str}")
    };
    db.execute(
        "INSERT OR REPLACE INTO conversation_summaries VALUES (?1, ?2, 2, ?3, ?4, 'DONE', NULL, 0, 0)",
        params![id, title, updated, json!([uri]).to_string()],
    )?;
    Ok(())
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
        .ok_or("local sources")?;
    assert_eq!(check["ok"], code == 0);
    Ok(check["detail"].as_str().ok_or("detail")?.to_owned())
}

#[test]
fn copilot_and_agy_discover_collect_sync_and_doctor() -> TestResult {
    let cli = CliFixture::new()?;
    cli.run(&["init"], 0)?;
    let repo = cli.path("repo");
    fs::create_dir_all(&repo)?;
    write_copilot_fixture(&cli.path("copilot"), ID, &repo, UPDATED)?;
    write_agy_fixture(&cli.path("agy"), ID, &repo, UPDATED, "Agy check task")?;

    // Discover & sync (including idempotency / watermark parity on second run)
    for (name, flag) in SOURCES {
        let rows = cli.json(&[&["discover", "--source", name][..], &PATHS].concat())?;
        assert_eq!(rows.as_array().ok_or("rows")?.len(), 1);
        assert_eq!(rows[0]["source"], name);
        assert_eq!(rows[0]["native_id"], ID);

        for (collected, skipped) in [(1, 0), (0, 1)] {
            let report = cli.json(&[&["sync", "--source", name][..], &PATHS].concat())?;
            assert_eq!(report["discovered"], 1);
            assert_eq!(report["collected"], collected);
            assert_eq!(report["skipped"], skipped);
        }

        let receipt = cli.json(&[&["collect", flag, ID][..], &PATHS].concat())?;
        assert_eq!(receipt["revision"], 2);
        assert!(
            receipt["case_id"]
                .as_str()
                .is_some_and(|cid| cid.starts_with(&format!("2026-04-10_{name}_")))
        );
    }

    // Explicit doctor probes session counts
    assert_eq!(
        doctor(&cli, &PATHS, 0)?,
        "copilot (1 sessions), agy (1 sessions)"
    );

    // Invalid explicit paths fail doctor
    fs::write(cli.path("not-a-dir"), "plain file")?;
    assert!(doctor(&cli, &["--copilot-dir", "not-a-dir"], 1)?.contains("copilot discovery failed"));
    assert!(doctor(&cli, &["--agy-dir", "not-a-dir"], 1)?.contains("agy discovery failed"));

    // Env overrides DOCKET_COPILOT_DIR and DOCKET_AGY_DIR
    let out = cli
        .command()
        .env("DOCKET_COPILOT_DIR", cli.path("copilot"))
        .env("DOCKET_AGY_DIR", cli.path("agy"))
        .args(["discover", "--json"])
        .output()?;
    assert!(out.status.success());
    let env_rows: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(env_rows.as_array().ok_or("env rows")?.len(), 2);

    // Default multi-root discovery (standalone ~/.gemini/antigravity + T3-managed ACP + ~/.copilot/session-state)
    let default_copilot = cli.path(".copilot/session-state");
    write_copilot_fixture(&default_copilot, "def-cop", &repo, UPDATED)?;
    let default_agy_standalone = cli.path(".gemini/antigravity");
    write_agy_fixture(
        &default_agy_standalone,
        "def-agy-1",
        &repo,
        "2026-04-10T09:00:00Z",
        "Standalone Agy",
    )?;
    let default_agy_t3 = cli.path(".t3/userdata/providers/antigravity/inst-1/antigravity-acp");
    write_agy_fixture(
        &default_agy_t3,
        "def-agy-2",
        &repo,
        "2026-04-10T11:00:00Z",
        "T3 Managed Agy",
    )?;

    assert_eq!(doctor(&cli, &[], 0)?, "copilot, agy");
    let agy_default = cli.json(&["discover", "--source", "agy"])?;
    let agy_arr = agy_default.as_array().ok_or("agy default rows")?;
    assert_eq!(agy_arr.len(), 2);
    assert_eq!(agy_arr[0]["native_id"], "def-agy-2");
    assert_eq!(agy_arr[1]["native_id"], "def-agy-1");
    Ok(())
}

#[test]
fn copilot_and_agy_reject_reserved_plugin_names() -> TestResult {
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
                ID,
            ],
            2,
        )?;
        assert!(err.contains("reserved for a built-in adapter"));
        let conflict = cli.run(&["collect", flag, ID, "--claude-session", ID], 2)?;
        assert!(conflict.contains("specify only one source flag"));
    }
    Ok(())
}

fn write_t3_multi_provider_db(t3_db_path: &Path, repo: &Path) -> TestResult {
    let t3 = Connection::open(t3_db_path)?;
    t3.execute_batch(
        "CREATE TABLE projection_projects (project_id TEXT PRIMARY KEY, title TEXT, workspace_root TEXT);
         CREATE TABLE orchestration_v2_projection_threads (
             thread_id TEXT PRIMARY KEY, project_id TEXT, title TEXT, default_provider TEXT,
             runtime_mode TEXT, interaction_mode TEXT, active_provider_thread_id TEXT,
             created_at TEXT, updated_at TEXT, archived_at TEXT, deleted_at TEXT, payload_json TEXT
         );
         CREATE TABLE orchestration_v2_projection_provider_threads (
             thread_id TEXT, provider_thread_id TEXT, provider TEXT, status TEXT, first_run_ordinal INTEGER, payload_json TEXT
         );
         CREATE TABLE orchestration_v2_projection_runs (
             thread_id TEXT, run_id TEXT, ordinal INTEGER, provider TEXT, provider_thread_id TEXT,
             status TEXT, requested_at TEXT, completed_at TEXT, payload_json TEXT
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
    t3.execute_batch(
        "INSERT INTO orchestration_v2_projection_threads VALUES (
             't3-multi', 'p1', 'Multi-provider thread', 'antigravity', 'auto', 'default', 'pt-agy',
             '2026-04-10T10:00:00Z', '2026-04-10T10:05:00Z', NULL, NULL, '{}'
         );
         INSERT INTO orchestration_v2_projection_provider_threads VALUES
             ('t3-multi', 'pt-agy', 'antigravity', 'active', 1, '{\"nativeThreadRef\":{\"strength\":\"strong\",\"nativeId\":\"agy-linked-1\"}}'),
             ('t3-multi', 'pt-oc', 'opencode', 'active', 2, '{\"nativeThreadRef\":{\"strength\":\"strong\",\"nativeId\":\"oc-linked-1\"}}'),
             ('t3-multi', 'pt-cl', 'claudeAgent', 'active', 3, '{\"nativeThreadRef\":{\"strength\":\"strong\",\"nativeId\":\"claude-linked-1\"}}'),
             ('t3-multi', 'pt-unk', 'future-provider', 'active', 4, '{\"nativeThreadRef\":{\"strength\":\"strong\",\"nativeId\":\"unk-1\"}}');
         INSERT INTO orchestration_v2_projection_turn_items VALUES
             ('t3-multi', 'ti-1', 'r1', NULL, 1, 'user_message', '{\"text\":\"Coordinate across providers\",\"startedAt\":\"2026-04-10T10:00:00Z\"}'),
             ('t3-multi', 'ti-2', 'r1', NULL, 2, 'file_search', '{\"query\":\"load_linked_case\",\"startedAt\":\"2026-04-10T10:00:01Z\"}'),
             ('t3-multi', 'ti-3', 'r1', NULL, 3, 'subagent', '{\"role\":\"auditor\",\"startedAt\":\"2026-04-10T10:00:02Z\"}');",
    )?;
    Ok(())
}

#[test]
fn t3_multi_provider_linking_loads_agy_opencode_claude_and_skips_unknown() -> TestResult {
    let cli = CliFixture::new()?;
    cli.run(&["init"], 0)?;
    let repo = cli.path("repo");
    fs::create_dir_all(&repo)?;

    write_agy_fixture(
        &cli.path("agy"),
        "agy-linked-1",
        &repo,
        UPDATED,
        "Linked Agy",
    )?;

    let oc = Connection::open(cli.path("opencode.db"))?;
    oc.execute_batch(
        "CREATE TABLE session (id TEXT PRIMARY KEY, project_id TEXT, directory TEXT, title TEXT, time_created INTEGER, time_updated INTEGER);
         CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, data TEXT);
         CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT, time_created INTEGER, data TEXT);
         INSERT INTO session VALUES ('oc-linked-1', 'p1', '/repo', 'Linked OC', 1775815200, 1775815205);
         INSERT INTO message VALUES ('m1', 'oc-linked-1', 1775815200, '{\"role\":\"user\"}');
         INSERT INTO part VALUES ('pt1', 'm1', 'oc-linked-1', 1775815201, '{\"type\":\"text\",\"text\":\"Hello from OpenCode\"}');",
    )?;
    drop(oc);

    let claude_dir = cli.path("claude/proj");
    fs::create_dir_all(&claude_dir)?;
    fs::write(
        claude_dir.join("claude-linked-1.jsonl"),
        format!(
            "{}\n",
            json!({
                "type": "user",
                "uuid": "u1",
                "timestamp": UPDATED,
                "cwd": repo,
                "message": { "role": "user", "content": "Hello from Claude" }
            })
        ),
    )?;

    write_t3_multi_provider_db(&cli.path("t3.sqlite"), &repo)?;

    let receipt = cli.json(&[
        "collect",
        "--t3-thread",
        "t3-multi",
        "--t3-db",
        "t3.sqlite",
        "--agy-dir",
        "agy",
        "--opencode-db",
        "opencode.db",
        "--claude-dir",
        "claude",
    ])?;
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
    assert!(sources.contains(&"agy"), "{sources:?}");
    assert!(sources.contains(&"opencode"), "{sources:?}");
    assert!(sources.contains(&"claude"), "{sources:?}");
    Ok(())
}

#[test]
fn copilot_and_agy_env_overrides_fail_closed_and_match_cli_parity() -> TestResult {
    let cli = CliFixture::new()?;
    cli.run(&["init"], 0)?;
    let repo = cli.path("repo");
    fs::create_dir_all(&repo)?;

    // Populate default $HOME stores to prove invalid env vars NEVER fall back to $HOME
    write_copilot_fixture(
        &cli.path(".copilot/session-state"),
        "home-cop",
        &repo,
        UPDATED,
    )?;
    write_agy_fixture(
        &cli.path(".gemini/antigravity"),
        "home-agy",
        &repo,
        UPDATED,
        "Home Agy",
    )?;
    write_copilot_fixture(&cli.path("env-cop"), "env-cop-1", &repo, UPDATED)?;
    write_agy_fixture(&cli.path("env-agy"), "env-agy-1", &repo, UPDATED, "Env Agy")?;

    // Valid env overrides are treated as explicit in doctor (probing session counts)
    let out = cli
        .command()
        .env("DOCKET_COPILOT_DIR", cli.path("env-cop"))
        .env("DOCKET_AGY_DIR", cli.path("env-agy"))
        .args(["doctor", "--json"])
        .output()?;
    assert_eq!(out.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&out.stdout)?;
    let detail = report["checks"]
        .as_array()
        .ok_or("checks")?
        .iter()
        .find(|c| c["name"] == "local_sources_detected")
        .and_then(|c| c["detail"].as_str())
        .ok_or("detail")?;
    assert_eq!(detail, "copilot (1 sessions), agy (1 sessions)");

    // Relative and UNC env overrides must fail closed rather than falling back to $HOME
    for (var, source, bad_val) in [
        ("DOCKET_COPILOT_DIR", "copilot", "./env-cop"),
        ("DOCKET_COPILOT_DIR", "copilot", "//unc/share"),
        ("DOCKET_AGY_DIR", "agy", "./env-agy"),
        ("DOCKET_AGY_DIR", "agy", "//unc/share"),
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

    // CLI --t3-thread help lists all multi-provider isolation flags
    let help = cli.run(&["collect", "--help"], 0)?;
    for flag in ["--codex-dir", "--agy-dir", "--opencode-db", "--claude-dir"] {
        assert!(help.contains(flag), "collect --help missing {flag}");
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn copilot_agy_and_claude_symlink_parity_and_sync_skip_errors() -> TestResult {
    use std::os::unix::fs::symlink;

    let cli = CliFixture::new()?;
    cli.run(&["init"], 0)?;
    let repo = cli.path("repo");
    fs::create_dir_all(&repo)?;
    write_copilot_fixture(&cli.path("env-cop"), "env-cop-1", &repo, UPDATED)?;
    write_agy_fixture(&cli.path("env-agy"), "env-agy-1", &repo, UPDATED, "Env Agy")?;

    let sym_cop = cli.path("sym-cop");
    let sym_agy = cli.path("sym-agy");
    let sym_claude = cli.path("sym-claude");
    symlink(cli.path("env-cop"), &sym_cop)?;
    symlink(cli.path("env-agy"), &sym_agy)?;
    fs::create_dir_all(cli.path("real-claude"))?;
    symlink(cli.path("real-claude"), &sym_claude)?;

    for (var, source, sym_path) in [
        ("DOCKET_COPILOT_DIR", "copilot", &sym_cop),
        ("DOCKET_AGY_DIR", "agy", &sym_agy),
    ] {
        let disc = cli
            .command()
            .env(var, sym_path)
            .args(["discover", "--source", source, "--json"])
            .output()?;
        assert_eq!(
            disc.status.code(),
            Some(1),
            "symlink {var} should fail strict root discovery"
        );
        let doc = cli
            .command()
            .env(var, sym_path)
            .args(["doctor", "--json"])
            .output()?;
        assert_eq!(
            doc.status.code(),
            Some(1),
            "symlink {var} should fail doctor"
        );
    }

    // Carbon Low #3: ClaudeAdapter refuses symlinked projects_dir
    assert!(doctor(&cli, &["--claude-dir", "sym-claude"], 1)?.contains("claude discovery failed"));

    // sync --skip-errors succeeds when a sibling Copilot session has symlinked workspace.yaml
    let sync_cop = cli.path("sync-cop");
    write_copilot_fixture(&sync_cop, "good-sess", &repo, UPDATED)?;
    let bad_dir = sync_cop.join("bad-sym-ws");
    fs::create_dir_all(&bad_dir)?;
    fs::write(
        bad_dir.join("events.jsonl"),
        format!(
            "{}\n",
            json!({
                "type": "user.message",
                "timestamp": UPDATED,
                "data": { "content": "symlink ws" }
            })
        ),
    )?;
    let ext_ws = cli.path("ext.yaml");
    fs::write(&ext_ws, "name: external\n")?;
    symlink(&ext_ws, bad_dir.join("workspace.yaml"))?;

    let report = cli.json(&[
        "sync",
        "--source",
        "copilot",
        "--copilot-dir",
        "sync-cop",
        "--skip-errors",
    ])?;
    assert_eq!(report["discovered"], 1);
    assert_eq!(report["collected"], 1);
    assert_eq!(report["errored"], 0);
    Ok(())
}
