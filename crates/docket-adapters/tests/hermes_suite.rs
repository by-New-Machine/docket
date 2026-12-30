use std::fs;
use std::path::Path;

use docket_adapters::{AdapterError, HermesAdapter, SourceAdapter, hash::sha256_digest};
use docket_spec::{Actor, CheckBasis, EventType, OutcomeOrigin};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn assert_no_sidecars(db: &Path) {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut p = db.as_os_str().to_owned();
        p.push(suffix);
        assert!(!Path::new(&p).exists(), "unexpected sidecar {suffix}");
    }
}

fn create_full_wal_fixture(dir: &Path) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    let repo = dir.join("hermes-repo");
    fs::create_dir_all(repo.join(".git"))?;
    fs::write(
        repo.join(".git/config"),
        "[remote \"origin\"]\n\turl = git@github.com:example/hermes-app.git\n",
    )?;

    let db_path = dir.join("state.db");
    let conn = Connection::open(&db_path)?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE sessions (
            id TEXT PRIMARY KEY,
            source TEXT,
            title TEXT,
            display_name TEXT,
            cwd TEXT,
            git_repo_root TEXT,
            model TEXT,
            parent_session_id TEXT,
            started_at REAL,
            ended_at REAL,
            end_reason TEXT,
            last_activity_at REAL,
            input_tokens INTEGER,
            output_tokens INTEGER,
            cache_read_tokens INTEGER,
            cache_write_tokens INTEGER,
            reasoning_tokens INTEGER
         );
         CREATE TABLE messages (
            id INTEGER PRIMARY KEY,
            session_id TEXT,
            role TEXT,
            content TEXT,
            tool_call_id TEXT,
            tool_calls TEXT,
            tool_name TEXT,
            timestamp REAL,
            token_count INTEGER,
            finish_reason TEXT,
            reasoning TEXT,
            reasoning_content TEXT,
            active INTEGER,
            _compressed_summary INTEGER
         );",
    )?;

    // 1773223200.0 == 2026-03-11T10:00:00Z
    conn.execute(
        "INSERT INTO sessions VALUES (?1, 'cli', 'Investigate Hermes DB', 'Fallback Name', ?2, ?2, \
         'claude-sonnet-4', 'hermes-parent-0', 1773223200.0, 1773223260.0, 'completed', \
         1773223260.5, 500, 200, 50, 25, 10)",
        params!["h-sess-1", repo.to_string_lossy()],
    )?;

    let openai_calls = json!([
        {"id": "call-oai", "type": "function", "function": {"name": "shell", "arguments": "{\"cmd\":\"ls\"}"}},
        {"id": "call-flat", "name": "read_file", "arguments": {"path": "README.md"}}
    ])
    .to_string();

    conn.execute(
        "INSERT INTO messages VALUES (1, 'h-sess-1', 'system', 'Compressed context', NULL, NULL, NULL, 1773223201.0, NULL, NULL, NULL, NULL, 1, 1)",
        [],
    )?;
    conn.execute(
        "INSERT INTO messages VALUES (2, 'h-sess-1', 'user', 'Check files in repo', NULL, NULL, NULL, 1773223202.0, 12, NULL, NULL, NULL, 1, 0)",
        [],
    )?;
    // Inactive message (active = 0) must be excluded.
    conn.execute(
        "INSERT INTO messages VALUES (3, 'h-sess-1', 'assistant', 'INACTIVE_MARKER', NULL, NULL, NULL, 1773223203.0, 99, 'stop', NULL, NULL, 0, 0)",
        [],
    )?;
    conn.execute(
        "INSERT INTO messages VALUES (4, 'h-sess-1', 'assistant', 'Inspecting repository.', NULL, ?1, NULL, 1773223204.0, 80, 'tool_calls', 'fallback reasoning', 'primary reasoning', 1, 0)",
        params![openai_calls],
    )?;
    conn.execute(
        "INSERT INTO messages VALUES (5, 'h-sess-1', 'tool', '{\"exit_code\":0,\"stdout\":\"README.md\"}', 'call-oai', NULL, 'shell', 1773223205.0, NULL, NULL, NULL, NULL, 1, 0)",
        [],
    )?;
    conn.execute(
        "INSERT INTO messages VALUES (6, 'h-sess-1', 'tool', '{\"is_error\":true,\"error\":\"file not found\"}', 'call-flat', NULL, NULL, 1773223206.0, NULL, NULL, NULL, NULL, 1, 0)",
        [],
    )?;
    conn.execute(
        "INSERT INTO messages VALUES (7, 'h-sess-1', 'assistant', 'Done checking.', NULL, NULL, NULL, 1773223260.0, 30, 'stop', NULL, NULL, 1, 0)",
        [],
    )?;
    drop(conn);
    Ok(db_path)
}

#[test]
fn full_schema_wal_snapshot_parses_openai_and_flat_tool_calls_reasoning_and_timestamps()
-> TestResult {
    let dir = TempDir::new()?;
    let db_path = create_full_wal_fixture(dir.path())?;
    assert_no_sidecars(&db_path);

    let adapter = HermesAdapter::new(db_path.clone());
    let discovered = adapter.discover()?;
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].source, "hermes");
    assert_eq!(discovered[0].native_id, "h-sess-1");
    assert_eq!(discovered[0].title, "Investigate Hermes DB");
    assert_eq!(discovered[0].updated_at, "2026-03-11T10:01:00Z");
    assert_eq!(
        discovered[0].repo_id.as_deref(),
        Some("github.com/example/hermes-app")
    );

    let session = adapter.load_session("h-sess-1")?;
    assert_no_sidecars(&db_path);
    assert_eq!(session.title, "Investigate Hermes DB");
    assert_eq!(session.created_at, "2026-03-11T10:00:00Z");
    assert_eq!(session.updated_at, "2026-03-11T10:01:00Z");
    assert_eq!(session.models, vec!["claude-sonnet-4"]);
    assert_eq!(
        session.parent_session_id.as_deref(),
        Some("hermes:hermes-parent-0")
    );
    assert_eq!(session.outcome, "success");
    assert_eq!(session.outcome_origin, OutcomeOrigin::SessionStatus);

    for ev in &session.events {
        assert!(!ev.raw_content.contains("INACTIVE_MARKER"));
    }
    assert_eq!(session.events.len(), 8);
    assert_eq!(session.events[0].event_type, EventType::Compaction);
    assert_eq!(session.events[1].actor, Actor::User);
    assert_eq!(session.events[1].tokens, Some(12));

    assert_eq!(session.events[2].actor, Actor::Assistant);
    assert_eq!(
        session.events[2].reasoning.as_deref(),
        Some("primary reasoning")
    );
    assert_eq!(session.events[2].tokens, Some(80));

    // OpenAI shape tool call.
    assert_eq!(session.events[3].event_type, EventType::ToolCall);
    assert_eq!(session.events[3].span_id, "hermes:tool:call-oai");
    assert_eq!(session.events[3].tool_name.as_deref(), Some("shell"));
    assert_eq!(session.events[3].raw_content, "{\"cmd\":\"ls\"}");
    assert_eq!(session.events[3].tokens, None);

    // Flat shape tool call.
    assert_eq!(session.events[4].event_type, EventType::ToolCall);
    assert_eq!(session.events[4].span_id, "hermes:tool:call-flat");
    assert_eq!(session.events[4].tool_name.as_deref(), Some("read_file"));
    assert_eq!(session.events[4].raw_content, "{\"path\":\"README.md\"}");

    // Tool results.
    assert_eq!(session.events[5].actor, Actor::Tool);
    assert_eq!(session.events[5].event_type, EventType::ToolResult);
    assert_eq!(session.events[5].exit_code, Some(0));
    assert_eq!(session.events[5].check_basis, CheckBasis::ExitCode);
    assert_eq!(
        session.events[5].parent_span_id.as_deref(),
        Some("hermes:tool:call-oai")
    );

    assert_eq!(session.events[6].actor, Actor::Tool);
    assert_eq!(session.events[6].event_type, EventType::Error);
    assert_eq!(session.events[6].tool_name.as_deref(), Some("read_file"));
    assert_eq!(session.events[6].check_basis, CheckBasis::ToolStatus);

    // Deterministic raw artifact export.
    assert_eq!(
        session.raw_artifact.raw_filename.as_str(),
        "hermes-session.json"
    );
    let raw_bytes = session
        .raw_artifact
        .raw_bytes()
        .ok_or("expected single raw artifact")?;
    assert_eq!(session.raw_artifact.raw_sha256, sha256_digest(raw_bytes)?);
    let parsed: Value = serde_json::from_slice(raw_bytes)?;
    assert_eq!(parsed["schema"], "hermes_export_v0.1");
    assert_eq!(parsed["session"]["id"], "h-sess-1");
    assert_eq!(parsed["messages"].as_array().map(Vec::len), Some(6));
    Ok(())
}

#[test]
fn minimal_legacy_schema_without_optional_columns_loads_cleanly() -> TestResult {
    let dir = TempDir::new()?;
    let db_path = dir.path().join("legacy.db");
    let conn = Connection::open(&db_path)?;
    conn.execute_batch(
        "CREATE TABLE sessions (
            id TEXT PRIMARY KEY,
            started_at TEXT
         );
         CREATE TABLE messages (
            id INTEGER PRIMARY KEY,
            session_id TEXT,
            role TEXT,
            content TEXT,
            timestamp TEXT
         );",
    )?;
    conn.execute(
        "INSERT INTO sessions VALUES ('legacy-1', '2026-02-01T08:00:00Z')",
        [],
    )?;
    conn.execute(
        "INSERT INTO messages VALUES (1, 'legacy-1', 'user', 'Fix legacy query', '2026-02-01T08:00:05Z')",
        [],
    )?;
    conn.execute(
        "INSERT INTO messages VALUES (2, 'legacy-1', 'assistant', 'Fixed it.', '2026-02-01T08:00:10Z')",
        [],
    )?;
    drop(conn);

    let adapter = HermesAdapter::new(db_path);
    let discovered = adapter.discover()?;
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].native_id, "legacy-1");
    assert_eq!(discovered[0].title, "Fix legacy query");
    assert_eq!(discovered[0].updated_at, "2026-02-01T08:00:10Z");

    let session = adapter.load_session("legacy-1")?;
    assert_eq!(session.title, "Fix legacy query");
    assert_eq!(session.created_at, "2026-02-01T08:00:00Z");
    assert_eq!(session.updated_at, "2026-02-01T08:00:10Z");
    assert_eq!(session.events.len(), 2);
    assert_eq!(session.outcome, "success");

    assert!(matches!(
        adapter.load_session("missing"),
        Err(AdapterError::NotFound(_))
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn rejects_symlink_database_and_symlink_sidecar() -> TestResult {
    use std::os::unix::fs::symlink;
    let dir = TempDir::new()?;
    let real_db = dir.path().join("real.db");
    let conn = Connection::open(&real_db)?;
    conn.execute_batch(
        "CREATE TABLE sessions (id TEXT PRIMARY KEY);
         CREATE TABLE messages (id INTEGER PRIMARY KEY, session_id TEXT, role TEXT);",
    )?;
    drop(conn);

    let linked_db = dir.path().join("linked.db");
    symlink(&real_db, &linked_db)?;
    assert!(matches!(
        HermesAdapter::new(linked_db).discover(),
        Err(AdapterError::SourceIo(_))
    ));

    let wal_link = dir.path().join("real.db-wal");
    symlink("/dev/zero", &wal_link)?;
    assert!(matches!(
        HermesAdapter::new(real_db).discover(),
        Err(AdapterError::SourceIo(_))
    ));
    Ok(())
}
