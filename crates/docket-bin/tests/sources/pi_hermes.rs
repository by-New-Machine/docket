use std::fs;
use std::path::Path;

use rusqlite::{Connection, params};
use serde_json::{Value, json};

use crate::{CliFixture, TestResult, TestValue};

const SOURCES: [(&str, &str); 2] = [("pi", "--pi-session"), ("hermes", "--hermes-session")];
const PATHS: [&str; 4] = ["--pi-dir", "pi-sessions", "--hermes-db", "hermes.db"];
const TITLE: &str =
    "Check \x1b[31mcolor\u{202e}\nrepo-marker user-marker API_KEY=private_value_998877";
const UPDATED: &str = "2026-03-11T10:00:00Z";
const UPDATED_EPOCH: f64 = 1_773_223_200.0;
const ID: &str = "session-1";

fn sessions() -> TestValue<CliFixture> {
    let cli = CliFixture::new()?;
    let repo = cli.path("repo/nested");
    fs::create_dir_all(&repo)?;

    let pi_dir = cli.path("pi-sessions/-repo");
    fs::create_dir_all(&pi_dir)?;
    let pi_lines = [
        json!({
            "type": "session",
            "version": 3,
            "id": ID,
            "timestamp": UPDATED,
            "cwd": repo
        }),
        json!({
            "type": "message",
            "id": "m1",
            "parentId": null,
            "timestamp": UPDATED,
            "message": {"role": "user", "content": TITLE}
        }),
        json!({
            "type": "session_info",
            "id": "m2",
            "parentId": "m1",
            "timestamp": UPDATED,
            "name": TITLE
        }),
    ];
    fs::write(
        pi_dir.join("2026-03-11_session-1.jsonl"),
        pi_lines
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n")
            + "\n",
    )?;

    let db = Connection::open(cli.path("hermes.db"))?;
    db.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE sessions (
            id TEXT PRIMARY KEY,
            title TEXT,
            cwd TEXT,
            started_at REAL,
            last_activity_at REAL
         );
         CREATE TABLE messages (
            id INTEGER PRIMARY KEY,
            session_id TEXT,
            role TEXT,
            content TEXT,
            timestamp REAL,
            active INTEGER
         );",
    )?;
    db.execute(
        "INSERT INTO sessions VALUES (?1, ?2, ?3, ?4, ?4)",
        params![ID, TITLE, repo.to_string_lossy(), UPDATED_EPOCH],
    )?;
    db.execute(
        "INSERT INTO messages VALUES (1, ?1, 'user', ?2, ?3, 1)",
        params![ID, TITLE, UPDATED_EPOCH],
    )?;
    Ok(cli)
}

fn policies(cli: &CliFixture, repo: &str, user: &str) -> TestResult {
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

fn assert_redacted(value: &str) {
    assert!(value.contains("Check"));
    assert!(value.contains("[REDACTED:ENV_SECRET]"));
    assert_eq!(value.matches("[REDACTED:CUSTOM_SECRET]").count(), 2);
    for marker in ["repo-marker", "user-marker", "private_value_998877"] {
        assert!(!value.contains(marker));
    }
}

fn assert_no_sidecars(db: &Path) {
    for suffix in ["-shm", "-wal"] {
        let mut path = db.as_os_str().to_owned();
        path.push(suffix);
        assert!(
            !Path::new(&path).exists(),
            "unexpected SQLite {suffix} file"
        );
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
        .ok_or("local sources")?;
    assert_eq!(check["ok"], code == 0);
    Ok(check["detail"].as_str().ok_or("detail")?.to_owned())
}

#[test]
fn pi_and_hermes_discover_collect_sync_and_doctor_work_end_to_end() -> TestResult {
    let cli = sessions()?;
    cli.run(&["init"], 0)?;
    policies(&cli, "", "")?;

    for (name, _) in SOURCES {
        let args = [&["discover", "--source", name][..], &PATHS].concat();
        let rows = cli.json(&args)?;
        assert_eq!(rows.as_array().ok_or("sessions")?.len(), 1);
        assert_eq!(rows[0]["source"], name);
        assert_eq!(rows[0]["native_id"], ID);
        let title = rows[0]["title"].as_str().ok_or("title")?;
        assert_redacted(title);
        assert!(!title.contains(['\x1b', '\u{202e}', '\n']));
    }

    assert_eq!(
        doctor(&cli, &PATHS, 0)?,
        "pi (1 sessions), hermes (1 sessions)"
    );

    for (name, flag) in SOURCES {
        let args = [
            &["collect", flag, ID, "--data-rights", "own-open"][..],
            &PATHS,
        ]
        .concat();
        let receipt = cli.json(&args)?;
        assert_eq!(receipt["events"], 1);
        let case_id = receipt["case_id"].as_str().ok_or("case_id")?;
        assert!(case_id.starts_with(&format!("2026-03-11_{name}_")));
        let dir = cli.path(&format!("home/staging/cases/{case_id}/rev-1"));
        let event: Value = serde_json::from_slice(&fs::read(dir.join("sanitized/events.jsonl"))?)?;
        assert_eq!(event["source"], name);
        assert_redacted(event["content"].as_str().ok_or("event content")?);
    }

    // Sync watermarks skip already-collected sessions.
    for (name, _) in SOURCES {
        let args = [&["sync", "--source", name][..], &PATHS].concat();
        let report = cli.json(&args)?;
        assert_eq!(report["discovered"], 1);
        assert_eq!(report["collected"], 0);
        assert_eq!(report["skipped"], 1);
    }

    assert_no_sidecars(&cli.path("hermes.db"));
    Ok(())
}

#[test]
fn pi_and_hermes_env_var_defaults_and_reserved_names_are_enforced() -> TestResult {
    let cli = sessions()?;
    let pi_env_dir = cli.path("custom-pi-agent");
    fs::create_dir_all(&pi_env_dir)?;
    fs::rename(cli.path("pi-sessions"), pi_env_dir.join("sessions"))?;

    let hermes_home = cli.path("custom-hermes");
    fs::create_dir_all(&hermes_home)?;
    fs::rename(cli.path("hermes.db"), hermes_home.join("state.db"))?;

    // PI_CODING_AGENT_DIR -> <dir>/sessions
    let out = cli
        .command()
        .env("PI_CODING_AGENT_DIR", &pi_env_dir)
        .args(["discover", "--source", "pi", "--json"])
        .output()?;
    assert!(out.status.success());
    let rows: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(rows[0]["source"], "pi");
    assert_eq!(rows[0]["native_id"], ID);

    // PI_CODING_AGENT_SESSION_DIR takes precedence directly.
    let out = cli
        .command()
        .env("PI_CODING_AGENT_SESSION_DIR", pi_env_dir.join("sessions"))
        .env("PI_CODING_AGENT_DIR", cli.path("nonexistent"))
        .args(["discover", "--source", "pi", "--json"])
        .output()?;
    assert!(out.status.success());
    let rows: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(rows[0]["native_id"], ID);

    // HERMES_HOME -> <HERMES_HOME>/state.db
    let out = cli
        .command()
        .env("HERMES_HOME", &hermes_home)
        .args(["discover", "--source", "hermes", "--json"])
        .output()?;
    assert!(out.status.success());
    let rows: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(rows[0]["source"], "hermes");
    assert_eq!(rows[0]["native_id"], ID);

    // Reserved plugin names and conflicting selectors.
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
        let err = cli.run(&["collect", flag, ID, "--claude-session", "other"], 2)?;
        assert!(err.contains("specify only one source flag"));
    }
    Ok(())
}
