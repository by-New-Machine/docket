use std::fs;
use std::io::Write;
use std::path::Path;

use docket_adapters::{
    AgyAdapter, ClaudeAdapter, CodexAdapter, GeminiCliAdapter, HermesAdapter, OpenCodeAdapter,
    T3Adapter, ZedAdapter,
};
use docket_pipeline::hash::sha256_digest;
use docket_pipeline::{
    AdapterError, RawArtifactData, RolloutLimits, SourceAdapter, StageOptions, link_sessions,
    stage_case,
};
use docket_redact::RedactionEngine;
use docket_spec::{LinkConfidence, RevisionNumber};
use rusqlite::Connection;
use serde_json::json;
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn claude_streams_and_spools_chunked_session_with_full_event_extraction() -> TestResult {
    let tmp = TempDir::new()?;
    let proj = tmp.path().join("proj-a");
    fs::create_dir_all(&proj)?;
    let session_path = proj.join("sess-big.jsonl");
    let mut file = fs::File::create(&session_path)?;

    let mut expected_count = 0usize;
    for i in 0..80usize {
        let role = if i % 2 == 0 { "user" } else { "assistant" };
        let body = format!("message-{i}-{}", "x".repeat(2000));
        let rec = json!({
            "uuid": format!("u-{i}"),
            "cwd": "/tmp/example-repo",
            "gitBranch": "main",
            "timestamp": format!("2026-06-01T10:{:02}:{:02}Z", i / 60, i % 60),
            "message": {
                "role": role,
                "model": "claude-sonnet-4",
                "content": body
            }
        });
        writeln!(file, "{rec}")?;
        expected_count += 1;
    }
    file.flush()?;
    let disk_bytes = fs::read(&session_path)?;
    assert!(disk_bytes.len() > 128 * 1024);

    let limits = RolloutLimits {
        single_object_bytes: 64 * 1024,
        chunk_bytes: 32 * 1024,
        max_raw_bytes: 1024 * 1024,
        max_stream_bytes: 1024 * 1024,
        max_line_bytes: 64 * 1024,
        max_extracted_events_bytes: 2 * 1024 * 1024,
    };
    let adapter = ClaudeAdapter::new(tmp.path().to_path_buf()).with_rollout_limits(limits);
    let session = adapter.load_session("sess-big")?;

    assert_eq!(session.events.len(), expected_count);
    assert_eq!(session.models, vec!["claude-sonnet-4"]);
    assert_eq!(session.branch.as_deref(), Some("main"));
    assert!(session.raw_artifact.raw_data.is_chunked());
    let RawArtifactData::Spool(spool) = &session.raw_artifact.raw_data else {
        return Err("expected Claude session to spool to disk".into());
    };
    let spool_len = spool.len();
    assert!(spool_len >= 5);
    assert_eq!(session.raw_artifact.raw_sha256, sha256_digest(&disk_bytes)?);

    let stage_root = TempDir::new()?;
    let linked = link_sessions(session, vec![], LinkConfidence::Exact)?;
    let staged = stage_case(
        &linked,
        &RedactionEngine::default_engine()?,
        None,
        &StageOptions::new(stage_root.path(), RevisionNumber::new(1)?),
    )?;
    let mut staged_bytes = Vec::new();
    for idx in 0..spool_len {
        let part_path = staged
            .stage_dir
            .join(format!("raw/claude_sess-big.jsonl.part-{:04}", idx + 1));
        assert!(part_path.is_file(), "missing staged part {}", idx + 1);
        staged_bytes.extend_from_slice(&fs::read(&part_path)?);
    }
    assert_eq!(staged_bytes, disk_bytes);
    Ok(())
}

#[test]
fn claude_prepare_batch_caches_directory_walk() -> TestResult {
    let tmp = TempDir::new()?;
    let proj = tmp.path().join("proj-a");
    fs::create_dir_all(&proj)?;
    let write_sess = |name: &str, text: &str| -> Result<(), Box<dyn std::error::Error>> {
        let rec = json!({
            "uuid": format!("u-{name}"),
            "timestamp": "2026-06-01T10:00:00Z",
            "message": {"role": "user", "content": text}
        });
        fs::write(proj.join(format!("{name}.jsonl")), format!("{rec}\n"))?;
        Ok(())
    };
    write_sess("s1", "first")?;
    write_sess("s2", "second")?;

    let adapter = ClaudeAdapter::new(tmp.path().to_path_buf());
    let batch = adapter.prepare_batch()?.ok_or("expected batch adapter")?;
    let found = batch.discover()?;
    assert_eq!(found.len(), 2);

    // Add a new session after discover(); batch must reuse its cached index and not re-walk.
    write_sess("s3", "third")?;
    assert_eq!(batch.load_session("s1")?.events.len(), 1);
    assert_eq!(batch.load_session("s2")?.events.len(), 1);
    assert!(matches!(
        batch.load_session("s3"),
        Err(AdapterError::NotFound(_))
    ));
    // A fresh adapter sees the new session immediately.
    assert_eq!(adapter.load_session("s3")?.events.len(), 1);
    Ok(())
}

#[test]
fn gemini_cli_spools_chunked_jsonl_beyond_single_object_limit() -> TestResult {
    let tmp = TempDir::new()?;
    let chats = tmp.path().join("proj/chats");
    fs::create_dir_all(&chats)?;
    let path = chats.join("big.jsonl");
    let mut file = fs::File::create(&path)?;
    writeln!(
        file,
        "{}",
        json!({"sessionId": "gem-big", "projectHash": "p", "startTime": "2026-06-01T00:00:00Z"})
    )?;
    for i in 0..40usize {
        writeln!(
            file,
            "{}",
            json!({
                "id": format!("m-{i}"),
                "type": if i % 2 == 0 { "user" } else { "gemini" },
                "timestamp": format!("2026-06-01T00:00:{:02}Z", i % 60),
                "content": format!("g-{i}-{}", "y".repeat(3000))
            })
        )?;
    }
    file.flush()?;
    let disk_bytes = fs::read(&path)?;

    let limits = RolloutLimits {
        single_object_bytes: 32 * 1024,
        chunk_bytes: 16 * 1024,
        max_raw_bytes: 1024 * 1024,
        max_stream_bytes: 1024 * 1024,
        max_line_bytes: 64 * 1024,
        max_extracted_events_bytes: 2 * 1024 * 1024,
    };
    let adapter = GeminiCliAdapter::new(tmp.path().to_path_buf()).with_rollout_limits(limits);
    assert_eq!(adapter.discover()?[0].native_id, "gem-big");
    let loaded = adapter.load_session("gem-big")?;
    assert!(loaded.raw_artifact.raw_data.is_chunked());
    assert!(loaded.raw_artifact.chunk_count() >= 4);
    assert_eq!(loaded.raw_artifact.raw_data.read_all_bytes()?, disk_bytes);
    assert_eq!(loaded.raw_artifact.raw_sha256, sha256_digest(&disk_bytes)?);
    assert_eq!(loaded.events.len(), 40);
    Ok(())
}

#[test]
fn gemini_cli_spooled_jsonl_rejects_oversized_conversation_memory() -> TestResult {
    let tmp = TempDir::new()?;
    let chats = tmp.path().join("proj/chats");
    fs::create_dir_all(&chats)?;
    let path = chats.join("mem-cap.jsonl");
    let mut file = fs::File::create(&path)?;
    writeln!(
        file,
        "{}",
        json!({"sessionId": "gem-mem", "projectHash": "p", "startTime": "2026-06-01T00:00:00Z"})
    )?;
    for i in 0..30usize {
        writeln!(
            file,
            "{}",
            json!({
                "id": format!("m-{i}"),
                "type": if i % 2 == 0 { "user" } else { "gemini" },
                "timestamp": format!("2026-06-01T00:00:{:02}Z", i % 60),
                "content": format!("m-{i}-{}", "z".repeat(3000))
            })
        )?;
    }
    file.flush()?;

    let limits = RolloutLimits {
        single_object_bytes: 32 * 1024,
        chunk_bytes: 16 * 1024,
        max_raw_bytes: 1024 * 1024,
        max_stream_bytes: 1024 * 1024,
        max_line_bytes: 64 * 1024,
        max_extracted_events_bytes: 16 * 1024,
    };
    let adapter = GeminiCliAdapter::new(tmp.path().to_path_buf()).with_rollout_limits(limits);
    let err = adapter
        .load_session("gem-mem")
        .err()
        .ok_or("expected OversizedRecord when Conversation exceeds max_extracted_events_bytes")?;
    assert!(
        matches!(err, AdapterError::OversizedRecord(ref msg) if msg.contains("extracted events exceed")),
        "unexpected error: {err:?}"
    );
    Ok(())
}

#[test]
fn gemini_cli_large_jsonl_discovery_returns_tail_updated_at_matching_load() -> TestResult {
    let tmp = TempDir::new()?;
    let chats = tmp.path().join("proj/chats");
    fs::create_dir_all(&chats)?;

    // Session 1: > 128 KiB so tail is well past the 64 KiB header window; updated_at comes from
    // the final message timestamp in the tail.
    let path1 = chats.join("tail-msg.jsonl");
    let mut f1 = fs::File::create(&path1)?;
    writeln!(
        f1,
        "{}",
        json!({"sessionId": "gem-tail-msg", "projectHash": "p", "startTime": "2026-06-01T00:00:00Z"})
    )?;
    for i in 0..50usize {
        writeln!(
            f1,
            "{}",
            json!({
                "id": format!("m-{i}"),
                "type": if i % 2 == 0 { "user" } else { "gemini" },
                "timestamp": format!("2026-06-01T00:{:02}:{:02}Z", i / 60, i % 60),
                "content": format!("msg-{i}-{}", "q".repeat(3000))
            })
        )?;
    }
    f1.flush()?;
    assert!(fs::metadata(&path1)?.len() > 128 * 1024);

    // Session 2: > 128 KiB with a trailing `$set` updating `lastUpdated`.
    let path2 = chats.join("tail-set.jsonl");
    let mut f2 = fs::File::create(&path2)?;
    writeln!(
        f2,
        "{}",
        json!({"sessionId": "gem-tail-set", "projectHash": "p", "startTime": "2026-06-01T00:00:00Z"})
    )?;
    for i in 0..45usize {
        writeln!(
            f2,
            "{}",
            json!({
                "id": format!("m-{i}"),
                "type": if i % 2 == 0 { "user" } else { "gemini" },
                "timestamp": format!("2026-06-01T01:00:{:02}Z", i % 60),
                "content": format!("set-{i}-{}", "r".repeat(3000))
            })
        )?;
    }
    writeln!(
        f2,
        "{}",
        json!({"$set": {"lastUpdated": "2026-06-01T09:30:00Z"}})
    )?;
    f2.flush()?;
    assert!(fs::metadata(&path2)?.len() > 128 * 1024);

    let limits = RolloutLimits {
        single_object_bytes: 32 * 1024,
        chunk_bytes: 16 * 1024,
        max_raw_bytes: 1024 * 1024,
        max_stream_bytes: 1024 * 1024,
        max_line_bytes: 64 * 1024,
        max_extracted_events_bytes: 2 * 1024 * 1024,
    };
    let adapter = GeminiCliAdapter::new(tmp.path().to_path_buf()).with_rollout_limits(limits);
    let discovered = adapter.discover()?;
    assert_eq!(discovered.len(), 2);

    for disc in &discovered {
        let loaded = adapter.load_session(&disc.native_id)?;
        assert_eq!(
            disc.updated_at, loaded.updated_at,
            "discovery updated_at must match load_session for {}",
            disc.native_id
        );
    }
    let msg_disc = discovered
        .iter()
        .find(|s| s.native_id == "gem-tail-msg")
        .ok_or("missing gem-tail-msg")?;
    assert_eq!(msg_disc.updated_at, "2026-06-01T00:00:49Z");
    let set_disc = discovered
        .iter()
        .find(|s| s.native_id == "gem-tail-set")
        .ok_or("missing gem-tail-set")?;
    assert_eq!(set_disc.updated_at, "2026-06-01T09:30:00Z");
    Ok(())
}

#[test]
fn t3_and_zed_stream_canonical_exports_and_share_sqlite_snapshots() -> TestResult {
    // T3
    let t3_dir = TempDir::new()?;
    let t3_db = t3_dir.path().join("state.sqlite");
    let conn = Connection::open(&t3_db)?;
    conn.execute_batch(
        "CREATE TABLE projection_projects (project_id TEXT PRIMARY KEY, title TEXT, workspace_root TEXT);
         CREATE TABLE orchestration_v2_projection_threads (
           thread_id TEXT PRIMARY KEY, project_id TEXT, title TEXT, default_provider TEXT,
           runtime_mode TEXT, interaction_mode TEXT, active_provider_thread_id TEXT,
           created_at TEXT, updated_at TEXT, archived_at TEXT, deleted_at TEXT, payload_json TEXT
         );
         CREATE TABLE orchestration_v2_projection_provider_threads (
           provider_thread_id TEXT PRIMARY KEY, thread_id TEXT, provider TEXT, status TEXT, payload_json TEXT
         );
         CREATE TABLE orchestration_v2_projection_runs (
           run_id TEXT PRIMARY KEY, thread_id TEXT, ordinal INTEGER, provider TEXT,
           provider_thread_id TEXT, status TEXT, requested_at TEXT, completed_at TEXT, payload_json TEXT
         );
         CREATE TABLE orchestration_v2_projection_messages (
           message_id TEXT PRIMARY KEY, thread_id TEXT, run_id TEXT, role TEXT,
           created_at TEXT, updated_at TEXT, payload_json TEXT
         );
         CREATE TABLE orchestration_v2_projection_turn_items (
           turn_item_id TEXT PRIMARY KEY, thread_id TEXT, run_id TEXT, parent_item_id TEXT,
           ordinal INTEGER, type TEXT, payload_json TEXT
         );
         INSERT INTO projection_projects VALUES ('p1', 'Proj', '/tmp/proj');
         INSERT INTO orchestration_v2_projection_threads VALUES ('t1', 'p1', 'One', 'codex', 'default', 'default', NULL, '2026-06-01T00:00:00Z', '2026-06-01T00:01:00Z', NULL, NULL, '{}');",
    )?;
    let big_text = "z".repeat(4000);
    let payload = json!({"text": big_text, "startedAt": "2026-06-01T00:00:01Z"}).to_string();
    conn.execute(
        "INSERT INTO orchestration_v2_projection_turn_items VALUES ('i1', 't1', NULL, NULL, 1, 'user_message', ?1)",
        [payload],
    )?;
    drop(conn);

    let t3_adapter = T3Adapter::new(t3_db.clone()).with_rollout_limits(RolloutLimits {
        single_object_bytes: 1024,
        chunk_bytes: 512,
        ..RolloutLimits::default()
    });
    let t3_batch = t3_adapter.prepare_batch()?.ok_or("expected T3 batch")?;
    let live_t3 = Connection::open(&t3_db)?;
    live_t3.execute(
        "INSERT INTO orchestration_v2_projection_threads VALUES ('t2', 'p1', 'After', 'codex', 'default', 'default', NULL, '2026-06-01T00:02:00Z', '2026-06-01T00:02:00Z', NULL, NULL, '{}')",
        [],
    )?;
    drop(live_t3);
    assert_eq!(t3_batch.discover()?.len(), 1);
    let t3_sess = t3_batch.load_session("t1")?;
    assert!(t3_sess.raw_artifact.raw_data.is_chunked());
    let t3_json = t3_sess.raw_artifact.raw_data.read_all_bytes()?;
    let t3_val: serde_json::Value = serde_json::from_slice(&t3_json)?;
    assert_eq!(t3_val["schema"], "t3_v2_export_v0.1");
    let mut expected_canonical =
        serde_json::to_vec_pretty(&docket_pipeline::hash::sort_json_keys(t3_val))?;
    expected_canonical.push(b'\n');
    assert_eq!(t3_json, expected_canonical);

    // Zed
    let zed_dir = TempDir::new()?;
    let zed_db = zed_dir.path().join("threads.db");
    let conn = Connection::open(&zed_db)?;
    conn.execute(
        "CREATE TABLE threads (id TEXT PRIMARY KEY, summary TEXT, updated_at TEXT, data_type TEXT, data BLOB)",
        [],
    )?;
    let zed_payload = serde_json::to_vec(&json!({
        "z_key": 1,
        "a_key": 2,
        "messages": [{"id": 1, "role": "user", "text": "z".repeat(4000)}]
    }))?;
    conn.execute(
        "INSERT INTO threads VALUES ('z1', 'Zed One', '2026-06-01T00:00:00Z', 'json', ?1)",
        [zed_payload],
    )?;
    drop(conn);

    let zed_adapter = ZedAdapter::new(zed_db.clone()).with_rollout_limits(RolloutLimits {
        single_object_bytes: 1024,
        chunk_bytes: 512,
        ..RolloutLimits::default()
    });
    let zed_batch = zed_adapter.prepare_batch()?.ok_or("expected Zed batch")?;
    let live_zed = Connection::open(&zed_db)?;
    live_zed.execute(
        "INSERT INTO threads VALUES ('z2', 'After', '2026-06-01T00:01:00Z', 'json', X'7B7D')",
        [],
    )?;
    drop(live_zed);
    assert_eq!(zed_batch.discover()?.len(), 1);
    let zed_sess = zed_batch.load_session("z1")?;
    assert!(zed_sess.raw_artifact.raw_data.is_chunked());
    let zed_json = zed_sess.raw_artifact.raw_data.read_all_bytes()?;
    let zed_val: serde_json::Value = serde_json::from_slice(&zed_json)?;
    let mut zed_expected =
        serde_json::to_vec_pretty(&docket_pipeline::hash::sort_json_keys(zed_val))?;
    zed_expected.push(b'\n');
    assert_eq!(zed_json, zed_expected);
    Ok(())
}

#[test]
fn opencode_codex_and_hermes_prepare_batch_reuse_single_snapshot() -> TestResult {
    // OpenCode
    let oc_dir = TempDir::new()?;
    let oc_db = oc_dir.path().join("opencode.db");
    let conn = Connection::open(&oc_db)?;
    conn.execute_batch(
        "CREATE TABLE session (id TEXT PRIMARY KEY, project_id TEXT, directory TEXT, title TEXT, model TEXT, time_created INTEGER, time_updated INTEGER);
         CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, data TEXT);
         CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT, time_created INTEGER, data TEXT);
         INSERT INTO session VALUES ('oc1', 'p', '/tmp/p', 'First', 'm1', 1700000000, 1700000001);",
    )?;
    drop(conn);
    let oc_batch = OpenCodeAdapter::new(oc_db.clone())
        .prepare_batch()?
        .ok_or("expected OpenCode batch")?;
    let oc_live = Connection::open(&oc_db)?;
    oc_live.execute(
        "INSERT INTO session VALUES ('oc2', 'p', '/tmp/p', 'Second', 'm1', 1700000002, 1700000003)",
        [],
    )?;
    drop(oc_live);
    assert_eq!(oc_batch.discover()?.len(), 1);
    assert_eq!(oc_batch.load_session("oc1")?.native_id, "oc1");
    assert!(matches!(
        oc_batch.load_session("oc2"),
        Err(AdapterError::NotFound(_))
    ));

    // Codex
    let cx_dir = TempDir::new()?;
    let rollout_path = cx_dir.path().join("rollout-1.jsonl");
    fs::write(
        &rollout_path,
        "{\"type\":\"event_msg\",\"payload\":{\"type\":\"user_message\",\"message\":\"hi\"}}\n",
    )?;
    let cx_db = cx_dir.path().join("state_5.sqlite");
    let conn = Connection::open(&cx_db)?;
    conn.execute(
        "CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, cwd TEXT, title TEXT, git_origin_url TEXT, created_at INTEGER, updated_at INTEGER, first_user_message TEXT)",
        [],
    )?;
    conn.execute(
        "INSERT INTO threads VALUES ('cx1', ?1, '/tmp/p', 'First', NULL, 1700000000, 1700000001, 'hi')",
        [rollout_path.to_string_lossy().as_ref()],
    )?;
    drop(conn);
    let cx_batch = CodexAdapter::new(cx_dir.path().to_path_buf())
        .prepare_batch()?
        .ok_or("expected Codex batch")?;
    let cx_live = Connection::open(&cx_db)?;
    cx_live.execute(
        "INSERT INTO threads VALUES ('cx2', ?1, '/tmp/p', 'Second', NULL, 1700000002, 1700000003, 'hi')",
        [rollout_path.to_string_lossy().as_ref()],
    )?;
    drop(cx_live);
    assert_eq!(cx_batch.discover()?.len(), 1);
    assert_eq!(cx_batch.load_session("cx1")?.native_id, "cx1");
    assert!(matches!(
        cx_batch.load_session("cx2"),
        Err(AdapterError::NotFound(_))
    ));

    // Hermes
    let hm_dir = TempDir::new()?;
    let hm_db = hm_dir.path().join("hermes.db");
    let conn = Connection::open(&hm_db)?;
    conn.execute_batch(
        "CREATE TABLE sessions (id TEXT PRIMARY KEY, source TEXT, title TEXT, started_at INTEGER);
         CREATE TABLE messages (id INTEGER PRIMARY KEY, session_id TEXT, role TEXT, content TEXT, timestamp INTEGER);
         INSERT INTO sessions VALUES ('hm1', 'cli', 'First', 1700000000);
         INSERT INTO messages VALUES (1, 'hm1', 'user', 'hello', 1700000001);",
    )?;
    drop(conn);
    let hm_batch = HermesAdapter::new(hm_db.clone())
        .prepare_batch()?
        .ok_or("expected Hermes batch")?;
    let hm_live = Connection::open(&hm_db)?;
    hm_live.execute(
        "INSERT INTO sessions VALUES ('hm2', 'cli', 'Second', 1700000002)",
        [],
    )?;
    drop(hm_live);
    assert_eq!(hm_batch.discover()?.len(), 1);
    assert_eq!(hm_batch.load_session("hm1")?.native_id, "hm1");
    assert!(matches!(
        hm_batch.load_session("hm2"),
        Err(AdapterError::NotFound(_))
    ));
    Ok(())
}

fn write_agy_transcript(
    root: &Path,
    id: &str,
    text: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let logs = root.join("brain").join(id).join(".system_generated/logs");
    fs::create_dir_all(&logs)?;
    let line = json!({
        "type": "user_input",
        "created_at": "2026-06-01T00:00:00Z",
        "content": text
    });
    fs::write(logs.join("transcript.jsonl"), format!("{line}\n"))?;
    Ok(())
}

#[test]
fn agy_summaries_handles_over_100k_rows_without_oversized_error() -> TestResult {
    let tmp = TempDir::new()?;
    let root = tmp.path();
    let db_path = root.join("conversation_summaries.db");
    let mut conn = Connection::open(&db_path)?;
    conn.execute(
        "CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, title TEXT, last_modified_time TEXT)",
        [],
    )?;
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO conversation_summaries VALUES (?1, ?2, '2026-06-01T00:00:00Z')",
        )?;
        for i in 0..100_005usize {
            let id = format!("c-{i}");
            let title = format!("Title {i}");
            stmt.execute([id.as_str(), title.as_str()])?;
        }
    }
    tx.commit()?;
    drop(conn);

    write_agy_transcript(root, "c-100004", "last row")?;
    let adapter = AgyAdapter::new(root.to_path_buf());
    let found = adapter.discover()?;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].native_id, "c-100004");
    assert_eq!(found[0].title, "Title 100004");
    Ok(())
}
