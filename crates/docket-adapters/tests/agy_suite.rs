use std::fs;
use std::path::Path;

use docket_adapters::{
    AdapterError, AgyAdapter, RolloutLimits, SourceAdapter, StageOptions, T3Adapter, link_sessions,
    stage_case,
};
use docket_redact::RedactionEngine;
use docket_spec::{Actor, CheckBasis, EventType, LinkConfidence, OutcomeOrigin, RevisionNumber};
use rusqlite::{Connection, params};
use serde_json::json;
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_agy_transcript(
    root: &Path,
    conv_id: &str,
    filename: &str,
    lines: &[String],
) -> TestResult {
    let logs = root
        .join("brain")
        .join(conv_id)
        .join(".system_generated")
        .join("logs");
    fs::create_dir_all(&logs)?;
    let mut body = lines.join("\n");
    body.push('\n');
    fs::write(logs.join(filename), body)?;
    Ok(())
}

fn create_full_summaries_db(root: &Path) -> Result<Connection, Box<dyn std::error::Error>> {
    let db_path = root.join("conversation_summaries.db");
    let conn = Connection::open(&db_path)?;
    conn.execute_batch(
        "CREATE TABLE conversation_summaries (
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
    Ok(conn)
}

fn agy_primary_lines() -> Vec<String> {
    vec![
        json!({
            "step_index": 1,
            "type": "SYSTEM_MESSAGE",
            "created_at": "2026-04-01T12:00:00Z",
            "content": "Workspace loaded"
        })
        .to_string(),
        json!({
            "step_index": 2,
            "type": "USER_INPUT",
            "created_at": "2026-04-01T12:00:05Z",
            "content": "Run cargo test and verify"
        })
        .to_string(),
        json!({
            "step_index": 3,
            "type": "PLANNER_RESPONSE",
            "created_at": "2026-04-01T12:00:10Z",
            "model": "gemini-3-pro",
            "input_tokens": 100,
            "cache_read_tokens": 50,
            "output_tokens": 25,
            "thinking": "Need to run tests via run_command.",
            "content": "Running cargo test now.",
            "tool_calls": [
                {
                    "name": "run_command",
                    "args": { "CommandLine": "cargo test" }
                }
            ]
        })
        .to_string(),
        json!({
            "step_index": 4,
            "type": "GENERIC",
            "created_at": "2026-04-01T12:00:20Z",
            "status": "DONE",
            "exit_code": 0,
            "content": "test result: ok"
        })
        .to_string(),
        json!({
            "step_index": 5,
            "type": "UNKNOWN_FUTURE_STEP",
            "created_at": "2026-04-01T12:00:25Z",
            "content": "ignored"
        })
        .to_string(),
    ]
}

#[test]
fn agy_parses_transcript_summaries_db_evidence_and_watermark_parity() -> TestResult {
    let tmp = TempDir::new()?;
    let root = tmp.path().join("antigravity");
    fs::create_dir_all(&root)?;

    let workspace_dir = tmp.path().join("my workspace");
    fs::create_dir_all(&workspace_dir)?;
    let encoded_uri = url::Url::from_file_path(&workspace_dir)
        .map_err(|()| "file uri failed")?
        .to_string();

    let conn = create_full_summaries_db(&root)?;
    conn.execute(
        "INSERT INTO conversation_summaries VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            "conv-1",
            "Refactor parser safely",
            5_i64,
            "2026-04-01T12:05:00Z",
            json!([
                "file:///tmp/../../etc/passwd",
                "file://remote-host/share",
                encoded_uri
            ])
            .to_string(),
            "DONE",
            "parent-0",
            1_i64,
            0_i64
        ],
    )?;
    drop(conn);

    write_agy_transcript(&root, "conv-1", "transcript.jsonl", &agy_primary_lines())?;

    // Also verify DB-less fallback conversation + transcript_full.jsonl fallback
    let fallback_lines = vec![
        json!({
            "step_index": 1,
            "type": "USER_INPUT",
            "created_at": "2026-04-01T11:00:00Z",
            "content": "Fallback transcript full check"
        })
        .to_string(),
        json!({
            "step_index": 2,
            "type": "ERROR_MESSAGE",
            "created_at": "2026-04-01T11:00:10Z",
            "error_code": "E_TIMEOUT",
            "error": "Upstream timed out"
        })
        .to_string(),
    ];
    write_agy_transcript(
        &root,
        "conv-fallback",
        "transcript_full.jsonl",
        &fallback_lines,
    )?;

    let adapter = AgyAdapter::new(root.clone());
    assert_eq!(adapter.source_name(), "agy");

    let discovered = adapter.discover()?;
    assert_eq!(discovered.len(), 2);
    assert_eq!(discovered[0].native_id, "conv-1");
    assert_eq!(discovered[0].title, "Refactor parser safely");
    assert_eq!(discovered[0].cwd.as_deref(), Some(workspace_dir.as_path()));
    assert_eq!(discovered[0].updated_at, "2026-04-01T12:05:00Z");

    assert_eq!(discovered[1].native_id, "conv-fallback");
    assert_eq!(discovered[1].title, "Fallback transcript full check");
    assert_eq!(discovered[1].updated_at, "2026-04-01T11:00:10Z");

    // Verify no SQLite sidecars created
    assert!(!root.join("conversation_summaries.db-wal").exists());
    assert!(!root.join("conversation_summaries.db-shm").exists());

    let sess = adapter.load_session("conv-1")?;
    assert_eq!(sess.updated_at, discovered[0].updated_at);
    assert_eq!(sess.created_at, "2026-04-01T12:00:00Z");
    assert_eq!(sess.models, vec!["gemini-3-pro".to_owned()]);
    assert_eq!(sess.parent_session_id.as_deref(), Some("agy:parent-0"));
    assert_eq!(
        sess.linked_native_ids,
        vec![("agy".to_owned(), "parent-0".to_owned())]
    );
    assert_eq!(
        sess.events.iter().filter_map(|e| e.tokens).sum::<u64>(),
        175
    );

    let linked = link_sessions(sess, Vec::new(), LinkConfidence::Exact)?;
    let staged = stage_case(
        &linked,
        &RedactionEngine::default_engine()?,
        None,
        &StageOptions::new(&tmp.path().join("stage"), RevisionNumber::new(1)?),
    )?;
    let evidence = staged.card.evidence.ok_or("missing evidence")?;
    assert_eq!(evidence.checks.attempts, 1);
    assert_eq!(evidence.checks.passed, 1);
    assert!(evidence.checks.tests_passed);

    let fb = adapter.load_session("conv-fallback")?;
    assert_eq!(fb.updated_at, discovered[1].updated_at);
    assert_eq!(fb.outcome, "failed");
    assert!(fb.events.iter().any(|e| {
        e.actor == Actor::System
            && e.event_type == EventType::Error
            && e.raw_content == "[E_TIMEOUT] Upstream timed out"
    }));
    Ok(())
}

#[test]
fn agy_multi_root_dedup_missing_columns_and_killed_status() -> TestResult {
    let tmp = TempDir::new()?;
    let standalone = tmp.path().join("standalone");
    let t3_root = tmp.path().join("t3-acp");
    fs::create_dir_all(&standalone)?;
    fs::create_dir_all(&t3_root)?;

    // Minimal conversation_summaries schema (missing optional columns) in standalone
    let conn = Connection::open(standalone.join("conversation_summaries.db"))?;
    conn.execute_batch(
        "CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, title TEXT);
         INSERT INTO conversation_summaries VALUES ('shared-id', 'Older Standalone');",
    )?;
    drop(conn);

    write_agy_transcript(
        &standalone,
        "shared-id",
        "transcript.jsonl",
        &[json!({
            "step_index": 1,
            "type": "USER_INPUT",
            "created_at": "2026-04-01T10:00:00Z",
            "content": "Old copy"
        })
        .to_string()],
    )?;

    // Newer copy in t3_root with killed = 1
    let conn2 = create_full_summaries_db(&t3_root)?;
    conn2.execute(
        "INSERT INTO conversation_summaries VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            "shared-id",
            "Newer T3 Copy",
            2_i64,
            "2026-04-02T10:00:00Z",
            "",
            "KILLED",
            Option::<String>::None,
            0_i64,
            1_i64
        ],
    )?;
    drop(conn2);
    write_agy_transcript(
        &t3_root,
        "shared-id",
        "transcript.jsonl",
        &[json!({
            "step_index": 1,
            "type": "USER_INPUT",
            "created_at": "2026-04-02T09:00:00Z",
            "content": "New copy"
        })
        .to_string()],
    )?;

    // Equal timestamp tie-breaker: deterministic by path order
    let same_ts = json!({
        "step_index": 1,
        "type": "USER_INPUT",
        "created_at": "2026-04-03T00:00:00Z",
        "content": "Tie test"
    })
    .to_string();
    write_agy_transcript(
        &standalone,
        "tie-id",
        "transcript.jsonl",
        std::slice::from_ref(&same_ts),
    )?;
    write_agy_transcript(&t3_root, "tie-id", "transcript.jsonl", &[same_ts])?;

    let adapter = AgyAdapter::from_roots(vec![t3_root.clone(), standalone.clone()]);
    let found = adapter.discover()?;
    assert_eq!(found.len(), 2);

    let shared = found
        .iter()
        .find(|s| s.native_id == "shared-id")
        .ok_or("missing shared-id")?;
    assert_eq!(shared.title, "Newer T3 Copy");
    assert_eq!(shared.updated_at, "2026-04-02T10:00:00Z");

    let loaded_shared = adapter.load_session("shared-id")?;
    assert_eq!(loaded_shared.title, "Newer T3 Copy");
    assert_eq!(loaded_shared.outcome, "failed");
    assert_eq!(loaded_shared.outcome_origin, OutcomeOrigin::SessionStatus);

    // Reversed root order yields identical tie-break winner
    let reversed = AgyAdapter::from_roots(vec![standalone, t3_root]);
    let tie_a = adapter.load_session("tie-id")?;
    let tie_b = reversed.load_session("tie-id")?;
    assert_eq!(
        tie_a.raw_artifact.source_path,
        tie_b.raw_artifact.source_path
    );
    Ok(())
}

#[test]
fn agy_generic_evidence_rejects_synthesized_zero_contradictions_and_duplicates() -> TestResult {
    let tmp = TempDir::new()?;
    let root = tmp.path().join("agy");
    fs::create_dir_all(&root)?;

    let lines = vec![
        json!({
            "step_index": 1,
            "type": "PLANNER_RESPONSE",
            "created_at": "2026-04-04T08:00:00Z",
            "tool_calls": [
                { "name": "run_command", "args": { "CommandLine": "cargo test" } },
                { "name": "run_command", "args": { "CommandLine": "cargo test" } },
                { "name": "run_command", "args": { "CommandLine": "cargo test" } }
            ]
        })
        .to_string(),
        // 1. Status only (no exit_code) -> ToolStatus, exit_code: None
        json!({
            "step_index": 2,
            "type": "GENERIC",
            "created_at": "2026-04-04T08:00:01Z",
            "status": "DONE",
            "content": "ok"
        })
        .to_string(),
        // 2. Contradiction: status FAILED + exit_code 0 -> Ambiguous, exit_code: None
        json!({
            "step_index": 3,
            "type": "GENERIC",
            "created_at": "2026-04-04T08:00:02Z",
            "status": "FAILED",
            "exit_code": 0,
            "content": "failed"
        })
        .to_string(),
        // 3. Duplicate JSON keys -> Ambiguous, exit_code: None
        r#"{"step_index":4,"type":"GENERIC","created_at":"2026-04-04T08:00:03Z","status":"DONE","exit_code":1,"exit_code":0,"content":"ok"}"#.to_owned(),
    ];
    write_agy_transcript(&root, "ev-edge", "transcript.jsonl", &lines)?;

    let adapter = AgyAdapter::new(root);
    let sess = adapter.load_session("ev-edge")?;

    let results: Vec<_> = sess
        .events
        .iter()
        .filter(|e| e.actor == Actor::Tool)
        .collect();
    assert_eq!(results.len(), 3);

    assert_eq!(results[0].check_basis, CheckBasis::ToolStatus);
    assert_eq!(results[0].exit_code, None);
    assert_eq!(results[0].event_type, EventType::ToolResult);

    assert_eq!(results[1].check_basis, CheckBasis::Ambiguous);
    assert_eq!(results[1].exit_code, None);
    assert_eq!(results[1].event_type, EventType::Error);

    assert_eq!(results[2].check_basis, CheckBasis::Ambiguous);
    assert_eq!(results[2].exit_code, None);

    let linked = link_sessions(sess, Vec::new(), LinkConfidence::Exact)?;
    let staged = stage_case(
        &linked,
        &RedactionEngine::default_engine()?,
        None,
        &StageOptions::new(&tmp.path().join("stage"), RevisionNumber::new(1)?),
    )?;
    let evidence = staged.card.evidence.ok_or("missing evidence")?;
    assert!(!evidence.checks.tests_passed);
    assert_eq!(evidence.checks.passed, 0);
    Ok(())
}

#[test]
fn agy_enforces_chunking_limits_and_path_traversal_rejection() -> TestResult {
    let tmp = TempDir::new()?;
    let root = tmp.path().join("agy");
    fs::create_dir_all(&root)?;

    let lines = vec![
        json!({
            "step_index": 1,
            "type": "USER_INPUT",
            "created_at": "2026-04-05T00:00:00Z",
            "content": "X".repeat(200)
        })
        .to_string(),
        json!({
            "step_index": 2,
            "type": "PLANNER_RESPONSE",
            "created_at": "2026-04-05T00:00:01Z",
            "content": "Y".repeat(200)
        })
        .to_string(),
    ];
    write_agy_transcript(&root, "chunked", "transcript.jsonl", &lines)?;

    let chunked = AgyAdapter::new(root.clone())
        .with_limits(RolloutLimits {
            single_object_bytes: 128,
            chunk_bytes: 100,
            ..RolloutLimits::default()
        })
        .load_session("chunked")?;
    assert!(chunked.raw_artifact.raw_data.is_chunked());
    assert!(chunked.raw_artifact.chunks().len() >= 2);

    let line_err = AgyAdapter::new(root.clone())
        .with_limits(RolloutLimits {
            max_line_bytes: 64,
            ..RolloutLimits::default()
        })
        .load_session("chunked")
        .err()
        .ok_or("expected oversized line error")?;
    assert!(matches!(line_err, AdapterError::OversizedRecord(_)));

    let adapter = AgyAdapter::new(root);
    for bad_id in ["../escape", "a/b", "..", ".", "foo\\bar", ""] {
        assert!(matches!(
            adapter.load_session(bad_id),
            Err(AdapterError::NotFound(_))
        ));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn agy_rejects_symlinks_and_fifos() -> TestResult {
    use std::os::unix::fs::symlink;
    use std::process::Command;

    let tmp = TempDir::new()?;
    let root = tmp.path().join("agy");
    fs::create_dir_all(root.join("brain"))?;

    let outside = tmp.path().join("outside.jsonl");
    fs::write(
        &outside,
        "{\"step_index\":1,\"type\":\"USER_INPUT\",\"created_at\":\"2026-04-06T00:00:00Z\",\"content\":\"secret\"}\n",
    )?;

    // Symlink root rejected
    let sym_root = tmp.path().join("sym-root");
    symlink(&root, &sym_root)?;
    assert!(matches!(
        AgyAdapter::new(sym_root).discover(),
        Err(AdapterError::SourceIo(_))
    ));

    // Symlink transcript rejected
    let sym_logs = root.join("brain/sym-conv/.system_generated/logs");
    fs::create_dir_all(&sym_logs)?;
    symlink(&outside, sym_logs.join("transcript.jsonl"))?;
    let adapter = AgyAdapter::new(root.clone());
    assert_eq!(adapter.discover()?.len(), 0);
    assert!(matches!(
        adapter.load_session("sym-conv"),
        Err(AdapterError::SourceIo(_))
    ));

    // FIFO transcript rejected without blocking
    let fifo_logs = root.join("brain/fifo-conv/.system_generated/logs");
    fs::create_dir_all(&fifo_logs)?;
    let status = Command::new("mkfifo")
        .arg(fifo_logs.join("transcript.jsonl"))
        .status()?;
    assert!(status.success());
    assert!(matches!(
        adapter.load_session("fifo-conv"),
        Err(AdapterError::SourceIo(_))
    ));

    // Symlink conversation_summaries.db rejected
    let outside_db = tmp.path().join("outside.db");
    Connection::open(&outside_db)?;
    symlink(&outside_db, root.join("conversation_summaries.db"))?;
    assert!(matches!(adapter.discover(), Err(AdapterError::SourceIo(_))));
    Ok(())
}

#[test]
fn t3_maps_file_search_and_subagent_turn_items_to_tool_calls() -> TestResult {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("statev2.sqlite");
    let conn = Connection::open(&db_path)?;
    conn.execute_batch(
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
         );
         INSERT INTO projection_projects VALUES ('p1', 'demo', '/workspace/demo');
         INSERT INTO orchestration_v2_projection_threads VALUES (
             't3-tools', 'p1', 'Tool items test', 'antigravity', 'auto', 'default', 'pt-1',
             '2026-04-07T09:00:00Z', '2026-04-07T09:05:00Z', NULL, NULL, '{}'
         );
         INSERT INTO orchestration_v2_projection_turn_items VALUES (
             't3-tools', 'i1', 'r1', NULL, 1, 'file_search', '{\"query\":\"AgyAdapter\",\"startedAt\":\"2026-04-07T09:01:00Z\"}'
         );
         INSERT INTO orchestration_v2_projection_turn_items VALUES (
             't3-tools', 'i2', 'r1', NULL, 2, 'subagent', '{\"role\":\"reviewer\",\"startedAt\":\"2026-04-07T09:02:00Z\"}'
         );",
    )?;
    drop(conn);

    let session = T3Adapter::new(db_path).load_session("t3-tools")?;
    assert_eq!(session.events.len(), 2);
    assert_eq!(session.events[0].actor, Actor::Tool);
    assert_eq!(session.events[0].event_type, EventType::ToolCall);
    assert_eq!(session.events[0].tool_name.as_deref(), Some("file_search"));
    assert_eq!(session.events[1].actor, Actor::Tool);
    assert_eq!(session.events[1].event_type, EventType::ToolCall);
    assert_eq!(session.events[1].tool_name.as_deref(), Some("subagent"));
    Ok(())
}
