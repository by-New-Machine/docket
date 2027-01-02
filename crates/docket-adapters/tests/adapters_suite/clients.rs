use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

use docket_adapters::{ClaudeAdapter, CodexAdapter, OpenCodeAdapter, T3Adapter};
use docket_pipeline::AdapterError;
use docket_pipeline::{RolloutLimits, SourceAdapter};
use docket_spec::EventType;
use rusqlite::Connection;
use tempfile::TempDir;

use super::{TestResult, workspace_root};

#[test]
fn claude_discovery_reads_head_and_tail_but_does_not_scan_the_middle() -> TestResult {
    let tmp = TempDir::new()?;
    let path = tmp.path().join("large.jsonl");
    let mut file = File::create(&path)?;
    file.write_all(br#"{"type":"user","cwd":"/work","message":{"content":"First request"},"timestamp":"2026-01-01T00:00:00Z"}
"#)?;
    file.seek(SeekFrom::Start(700_000))?;
    file.write_all(&[0xff, b'\n'])?;
    // Stay well past HEAD_BYTES (512 KiB) + middle invalid UTF-8 + TAIL_BYTES (64 KiB)
    // without zero-filling 128 MiB of NTFS disk blocks on Windows CI.
    file.seek(SeekFrom::Start(2 * 1024 * 1024 + 1))?;
    file.write_all(b"\n{\"timestamp\":\"2026-03-01T00:00:00Z\"}\n{\"truncated\":")?;
    drop(file);
    let adapter = ClaudeAdapter::new(tmp.path().to_path_buf()).with_rollout_limits(RolloutLimits {
        single_object_bytes: 1024 * 1024,
        chunk_bytes: 512 * 1024,
        ..RolloutLimits::default()
    });
    let sessions = adapter.discover()?;
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].title, "First request");
    assert_eq!(sessions[0].cwd.as_deref(), Some(Path::new("/work")));
    assert_eq!(sessions[0].updated_at, "2026-03-01T00:00:00Z");
    let loaded = adapter.load_session("large")?;
    assert!(loaded.raw_artifact.raw_data.is_chunked());
    assert!(loaded.raw_artifact.chunk_count() >= 3);
    assert_eq!(loaded.events[0].raw_content, "First request");
    Ok(())
}

#[test]
fn claude_discovery_limits_lines_and_bytes_and_understands_user_blocks() -> TestResult {
    let tmp = TempDir::new()?;
    let late = r#"{"type":"user","cwd":"/late","message":{"content":"Late title"},"timestamp":"2026-12-01T00:00:00Z"}"#;
    fs::write(
        tmp.path().join("lines.jsonl"),
        format!("{}{late}", "{}\n".repeat(64)),
    )?;
    fs::write(
        tmp.path().join("bytes.jsonl"),
        format!("{}\n{late}", "x".repeat(512 * 1024)),
    )?;
    fs::write(
        tmp.path().join("blocks.jsonl"),
        r#"{"type":"user","message":{"content":[{"type":"text","text":"Block title"}]}}"#,
    )?;
    let adapter = ClaudeAdapter::new(tmp.path().to_path_buf());
    let sessions = adapter.discover()?;
    assert_eq!(sessions.len(), 3);
    assert_eq!(sessions[0].title, "Block title");
    for session in &sessions[1..] {
        assert_eq!(session.title, session.native_id);
        assert!(session.cwd.is_none());
        assert_eq!(session.updated_at, "2026-12-01T00:00:00Z");
    }
    Ok(())
}

#[test]
fn claude_only_recovers_after_a_resolution_or_confirmed_success() -> TestResult {
    let tmp = TempDir::new()?;
    let adapter = ClaudeAdapter::new(tmp.path().to_path_buf());
    let path = tmp.path().join("session.jsonl");
    let failure = r#"{"type":"user","message":{"content":[{"type":"tool_result","is_error":true,"content":"failed"}]}}"#;
    let thinking =
        r#"{"type":"assistant","message":{"content":[{"type":"thinking","thinking":"checking"}]}}"#;
    let resolved = r#"{"type":"assistant","message":{"content":"It works now"}}"#;
    let success = r#"{"type":"user","message":{"content":[{"type":"tool_result","is_error":false,"content":"ok"}]}}"#;
    for (ending, expected) in [
        (thinking, "failed"),
        (resolved, "success"),
        (success, "success"),
    ] {
        fs::write(&path, format!("{failure}\n{ending}\n"))?;
        let session = adapter.load_session("session")?;
        assert_eq!(session.outcome, expected);
        assert_eq!(session.events[0].event_type, EventType::Error);
    }
    Ok(())
}

#[test]
fn claude_empty_git_branch_does_not_mask_later_branch() -> TestResult {
    let tmp = TempDir::new()?;
    fs::write(
        tmp.path().join("branch.jsonl"),
        concat!(
            r#"{"type":"user","gitBranch":"","message":{"content":"Start"}}"#,
            "\n",
            r#"{"type":"assistant","gitBranch":"feat/real-branch","message":{"content":"Ok"}}"#,
            "\n"
        ),
    )?;
    let adapter = ClaudeAdapter::new(tmp.path().to_path_buf());
    let session = adapter.load_session("branch")?;
    assert_eq!(session.branch.as_deref(), Some("feat/real-branch"));
    Ok(())
}

fn write_codex_db(path: &Path, rollout: &Path) -> TestResult {
    let conn = Connection::open(path)?;
    conn.execute_batch("CREATE TABLE threads(id TEXT PRIMARY KEY, rollout_path TEXT)")?;
    conn.execute(
        "INSERT INTO threads VALUES ('test', ?1)",
        [rollout.to_string_lossy().as_ref()],
    )?;
    Ok(())
}

#[test]
fn codex_probes_numeric_versions_and_preserves_compressed_rollouts() -> TestResult {
    let tmp = TempDir::new()?;
    let path = tmp.path().join("session.jsonl.zst");
    let data = br#"{"type":"response_item","payload":{"type":"message","role":"user","content":"Request"}}
{"type":"response_item","payload":{"type":"function_call","name":"read","call_id":"c","arguments":"{}"}}
{"type":"response_item","payload":{"type":"function_call_output","call_id":"c","output":"Process exited with code 7\nfailure"}}
{"type":"event_msg","payload":{"type":"task_complete"}}
{"incomplete":"#;
    let compressed = zstd::stream::encode_all(data.as_slice(), 1)?;
    fs::write(&path, &compressed)?;
    fs::write(tmp.path().join("state_5.sqlite"), b"old schema")?;
    fs::write(tmp.path().join("state_x.sqlite"), b"unrelated")?;
    let version = tmp.path().join("state_7.sqlite");
    write_codex_db(&version, &path)?;
    let adapter = CodexAdapter::new(tmp.path().to_path_buf());
    assert_eq!(adapter.discover()?[0].native_id, "test");
    let session = adapter.load_session("test")?;
    assert_eq!(session.first_user_text, "Request");
    assert_eq!(session.models, Vec::<String>::new());
    assert_eq!(session.events.len(), 4);
    assert_eq!(session.events[2].exit_code, Some(7));
    assert_eq!(
        session.events[2].check_basis,
        docket_spec::CheckBasis::OutputText
    );
    assert_eq!(session.events[2].parent_span_id.as_deref(), Some("codex:c"));
    assert_eq!(session.outcome, "failed");
    assert_eq!(
        session.raw_artifact.raw_bytes().map(AsRef::as_ref),
        Some(compressed.as_slice())
    );
    assert_eq!(
        session.raw_artifact.raw_sha256,
        docket_pipeline::hash::sha256_digest(&compressed)?
    );
    write_codex_db(&tmp.path().join("state_10.sqlite"), &path)?;
    fs::write(&version, b"superseded")?;
    assert_eq!(adapter.list_summaries()?.len(), 1);
    assert!(!tmp.path().join("state_10.sqlite-shm").exists());
    Ok(())
}

#[test]
fn codex_rejects_malformed_interior_records_and_enforces_streaming_and_chunking_limits()
-> TestResult {
    let tmp = TempDir::new()?;
    let path = tmp.path().join("session.jsonl.zst");
    write_codex_db(&tmp.path().join("state_5.sqlite"), &path)?;
    let adapter = CodexAdapter::new(tmp.path().to_path_buf());
    fs::write(&path, zstd::stream::encode_all(b"{\n\n{}\n".as_slice(), 1)?)?;
    assert!(matches!(
        adapter.load_session("test"),
        Err(AdapterError::MalformedRecord(_))
    ));

    // A compressed rollout whose decompressed stream exceeds 128 MiB succeeds when disk size <= 128 MiB.
    let mut encoder = zstd::stream::write::Encoder::new(File::create(&path)?, 1)?;
    let first = br#"{"type":"response_item","payload":{"type":"message","role":"user","content":"Big session"}}
"#;
    encoder.write_all(first)?;
    let mut block = vec![b' '; 64 * 1024];
    block[0] = b'{';
    block[1] = b'}';
    block[65_535] = b'\n';
    for _ in 0..2050 {
        encoder.write_all(&block)?;
    }
    encoder.finish()?;
    let big = adapter.load_session("test")?;
    assert_eq!(big.first_user_text, "Big session");
    assert!(!big.raw_artifact.raw_data.is_chunked());
    assert_eq!(
        big.raw_artifact.raw_sha256,
        docket_pipeline::hash::sha256_digest(&fs::read(&path)?)?
    );

    // Enforcing stream, line, extracted-content, and raw limits via RolloutLimits.
    let stream_capped = adapter
        .clone()
        .with_rollout_limits(docket_pipeline::RolloutLimits {
            max_stream_bytes: 64 * 1024,
            ..docket_pipeline::RolloutLimits::default()
        });
    assert!(matches!(
        stream_capped.load_session("test"),
        Err(AdapterError::OversizedRecord(ref msg)) if msg.contains("decompression stream cap")
    ));

    let plain_path = tmp.path().join("large.jsonl");
    let line_a = "{\"type\":\"response_item\",\"payload\":{\"type\":\"message\",\"role\":\"user\",\"content\":\"alpha\"}}\n";
    let line_b = "{\"type\":\"response_item\",\"payload\":{\"type\":\"message\",\"role\":\"assistant\",\"content\":\"beta\"}}\n";
    let body = format!("{line_a}{line_b}");
    fs::write(&plain_path, &body)?;
    write_codex_db(&tmp.path().join("state_6.sqlite"), &plain_path)?;

    // Chunked raw artifact: file > single_object_bytes splits cleanly into deterministic chunks with whole-file SHA-256.
    let chunked_adapter = CodexAdapter::new(tmp.path().to_path_buf()).with_rollout_limits(
        docket_pipeline::RolloutLimits {
            single_object_bytes: 64,
            chunk_bytes: 50,
            max_raw_bytes: 1024,
            max_stream_bytes: 1024,
            max_line_bytes: 512,
            max_extracted_events_bytes: 1024,
        },
    );
    let chunked = chunked_adapter.load_session("test")?;
    assert!(chunked.raw_artifact.raw_data.is_chunked());
    assert!(chunked.raw_artifact.chunk_count() >= 3);
    let reassembled = chunked.raw_artifact.raw_data.read_all_bytes()?;
    assert_eq!(reassembled, body.as_bytes());
    assert_eq!(chunked.raw_artifact.total_bytes(), body.len() as u64);
    assert_eq!(
        chunked.raw_artifact.raw_sha256,
        docket_pipeline::hash::sha256_digest(body.as_bytes())?
    );

    // Per-line cap rejects a single oversized line without newline.
    let line_capped = CodexAdapter::new(tmp.path().to_path_buf()).with_rollout_limits(
        docket_pipeline::RolloutLimits {
            max_line_bytes: 32,
            ..docket_pipeline::RolloutLimits::default()
        },
    );
    assert!(matches!(
        line_capped.load_session("test"),
        Err(AdapterError::OversizedRecord(ref msg)) if msg.contains("rollout line exceeds")
    ));

    // Extracted events cap rejects dense event streams cleanly.
    let extracted_capped = CodexAdapter::new(tmp.path().to_path_buf()).with_rollout_limits(
        docket_pipeline::RolloutLimits {
            max_extracted_events_bytes: 4,
            ..docket_pipeline::RolloutLimits::default()
        },
    );
    assert!(matches!(
        extracted_capped.load_session("test"),
        Err(AdapterError::OversizedRecord(ref msg)) if msg.contains("extracted events exceed")
    ));

    // Raw file cap rejects files larger than max_raw_bytes immediately.
    let raw_capped = CodexAdapter::new(tmp.path().to_path_buf()).with_rollout_limits(
        docket_pipeline::RolloutLimits {
            max_raw_bytes: 32,
            ..docket_pipeline::RolloutLimits::default()
        },
    );
    assert!(matches!(
        raw_capped.load_session("test"),
        Err(AdapterError::OversizedRecord(ref msg)) if msg.contains("raw rollout exceeds")
    ));
    Ok(())
}

#[test]
fn codex_bounds_extracted_metadata_chunk_edges_and_long_rollout_filenames() -> TestResult {
    let tmp = TempDir::new()?;
    let line_a = "{\"type\":\"response_item\",\"payload\":{\"type\":\"message\",\"role\":\"user\",\"content\":\"alpha\"}}\n";
    let line_b = "{\"type\":\"response_item\",\"payload\":{\"type\":\"message\",\"role\":\"assistant\",\"content\":\"beta\"}}\n";
    let body = format!("{line_a}{line_b}");
    let plain_path = tmp.path().join("edge.jsonl");
    fs::write(&plain_path, &body)?;
    write_codex_db(&tmp.path().join("state_6.sqlite"), &plain_path)?;

    // Exact boundary: file == single_object_bytes stays Single, and exact multiple of chunk_bytes splits cleanly without empty trailing chunk.
    let exact_single = CodexAdapter::new(tmp.path().to_path_buf()).with_rollout_limits(
        docket_pipeline::RolloutLimits {
            single_object_bytes: body.len() as u64,
            chunk_bytes: 50,
            ..docket_pipeline::RolloutLimits::default()
        },
    );
    assert!(
        !exact_single
            .load_session("test")?
            .raw_artifact
            .raw_data
            .is_chunked()
    );

    let half = body.len() / 2;
    let exact_two_chunks = CodexAdapter::new(tmp.path().to_path_buf()).with_rollout_limits(
        docket_pipeline::RolloutLimits {
            single_object_bytes: half as u64,
            chunk_bytes: half,
            ..docket_pipeline::RolloutLimits::default()
        },
    );
    let split = exact_two_chunks.load_session("test")?;
    assert!(split.raw_artifact.raw_data.is_chunked());
    assert!(split.raw_artifact.raw_data.is_chunked());
    assert!(split.raw_artifact.chunk_count() >= 2);
    let spool = split
        .raw_artifact
        .raw_data
        .as_spool()
        .ok_or("expected spool")?;
    assert!(spool.chunks_meta().iter().all(|c| c.size_bytes > 0));

    // Empty-content function_call with large call_id / call_spans is counted against max_extracted_events_bytes.
    let call_path = tmp.path().join("call_id_oom.jsonl");
    let big_id = "x".repeat(512);
    let call_line = format!(
        r#"{{"type":"response_item","payload":{{"type":"function_call","call_id":"{big_id}","name":"run","arguments":""}}}}"#
    );
    fs::write(&call_path, format!("{call_line}\n"))?;
    write_codex_db(&tmp.path().join("state_7.sqlite"), &call_path)?;
    let meta_capped = CodexAdapter::new(tmp.path().to_path_buf()).with_rollout_limits(
        docket_pipeline::RolloutLimits {
            max_extracted_events_bytes: 1024,
            ..docket_pipeline::RolloutLimits::default()
        },
    );
    assert!(matches!(
        meta_capped.load_session("test"),
        Err(AdapterError::OversizedRecord(ref msg)) if msg.contains("extracted events exceed")
    ));

    // Long (>220 byte) rollout filename is deterministically shortened so chunked .part-0001 fits filesystem limits.
    let long_name = format!("{}.jsonl", "a".repeat(235));
    let long_path = tmp.path().join(&long_name);
    fs::write(&long_path, line_a)?;
    write_codex_db(&tmp.path().join("state_8.sqlite"), &long_path)?;
    let long_sess = CodexAdapter::new(tmp.path().to_path_buf()).load_session("test")?;
    let raw_name = long_sess.raw_artifact.raw_filename.as_str();
    assert!(raw_name.len() <= 226);
    assert!(
        Path::new(raw_name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("jsonl"))
    );
    Ok(())
}

#[test]
fn codex_error_without_a_tool_and_later_success() -> TestResult {
    let tmp = TempDir::new()?;
    let path = tmp.path().join("plain.jsonl");
    write_codex_db(&tmp.path().join("state_7.sqlite"), &path)?;
    let adapter = CodexAdapter::new(tmp.path().to_path_buf());
    let error = r#"{"type":"event_msg","payload":{"type":"error","message":"Failed to connect"}}"#;
    let success = r#"{"type":"response_item","payload":{"type":"function_call_output","output":{"metadata":{"exit_code":0}}}}"#;
    fs::write(&path, error)?;
    assert_eq!(adapter.load_session("test")?.outcome, "failed");
    fs::write(&path, format!("{error}\n{success}\n"))?;
    assert_eq!(adapter.load_session("test")?.outcome, "success");
    assert_eq!(
        adapter.load_session("test")?.events[1].check_basis,
        docket_spec::CheckBasis::ExitCode
    );
    Ok(())
}

#[test]
fn opencode_missing_optional_columns_and_completed_nonzero_exit() -> TestResult {
    let tmp = TempDir::new()?;
    let db = tmp.path().join("oc.db");
    let conn = Connection::open(&db)?;
    conn.execute_batch(
        "CREATE TABLE session(id TEXT PRIMARY KEY, directory TEXT);
         CREATE TABLE message(id TEXT PRIMARY KEY, session_id TEXT, data TEXT);
         CREATE TABLE part(id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT, data TEXT);
         INSERT INTO session VALUES ('id','/work');
         INSERT INTO message VALUES ('m','id','{\"role\":\"assistant\",\"modelID\":\"from-message\"}');
         INSERT INTO part VALUES ('p','m','id','{\"type\":\"tool\",\"tool\":\"bash\",\"state\":{\"status\":\"completed\",\"metadata\":{\"exit\":2},\"output\":\"bad\"}}');",
    )?;
    drop(conn);
    let adapter = OpenCodeAdapter::new(db.clone());
    assert_eq!(
        adapter.discover()?[0].cwd.as_deref(),
        Some(Path::new("/work"))
    );
    let session = adapter.load_session("id")?;
    assert_eq!(session.models, ["from-message"]);
    assert_eq!(session.events[1].exit_code, Some(2));
    assert_eq!(
        session.events[1].check_basis,
        docket_spec::CheckBasis::ExitCode
    );
    assert_eq!(session.outcome, "failed");
    let conn = Connection::open(&db)?;
    conn.execute_batch(
        "INSERT INTO part VALUES ('q','m','id','{\"type\":\"tool\",\"tool\":\"bash\",\"state\":{\"status\":\"completed\",\"output\":\"\"}}');",
    )?;
    drop(conn);
    let updated = adapter.load_session("id")?;
    assert_eq!(updated.outcome, "success");
    assert_eq!(
        updated.events[3].check_basis,
        docket_spec::CheckBasis::ToolStatus
    );
    Ok(())
}

#[test]
fn t3_prefers_normalized_origin_and_tolerates_missing_optional_columns() -> TestResult {
    let tmp = TempDir::new()?;
    let db = tmp.path().join("statev2.sqlite");
    let fixture = workspace_root().join("fixtures/t3-codex-basic/inputs/t3/statev2.sqlite");
    fs::copy(fixture, &db)?;
    let conn = Connection::open(&db)?;
    conn.execute(
        "UPDATE projection_projects SET workspace_root=?1, title='Fallback'",
        [tmp.path().to_string_lossy().as_ref()],
    )?;
    conn.execute_batch(
        "ALTER TABLE orchestration_v2_projection_threads DROP COLUMN active_provider_thread_id;
         ALTER TABLE orchestration_v2_projection_threads DROP COLUMN archived_at;
         ALTER TABLE orchestration_v2_projection_threads DROP COLUMN deleted_at;
         ALTER TABLE orchestration_v2_projection_turn_items DROP COLUMN parent_item_id;
         ALTER TABLE orchestration_v2_projection_runs DROP COLUMN completed_at;",
    )?;
    drop(conn);
    let adapter = T3Adapter::new(db);
    assert_eq!(adapter.discover()?.len(), 1);
    assert_eq!(
        adapter.load_session("t3:fixture-0001")?.repo_id.as_deref(),
        Some("Fallback")
    );
    fs::create_dir(tmp.path().join(".git"))?;
    fs::write(
        tmp.path().join(".git/config"),
        "[remote \"upstream\"]\n\turl = https://wrong.invalid/repo\n[remote \"origin\"]\n\turl = https://test-user:private@example.invalid/org/repo.git\n",
    )?;
    assert_eq!(
        adapter.load_session("t3:fixture-0001")?.repo_id.as_deref(),
        Some("example.invalid/org/repo")
    );
    Ok(())
}

#[test]
fn codex_reads_session_cwd_across_compressed_frames_without_a_database_column() -> TestResult {
    let tmp = TempDir::new()?;
    let path = tmp.path().join("session.jsonl.zst");
    write_codex_db(
        &tmp.path().join("state_7.sqlite"),
        Path::new("session.jsonl"),
    )?;
    let mut compressed = zstd::stream::encode_all(
        br#"{"type":"session_meta","payload":{"cwd":"/work/restricted"}}
"#
        .as_slice(),
        1,
    )?;
    compressed.extend(zstd::stream::encode_all(
        br#"{"type":"response_item","payload":{"type":"message","role":"user","content":"Request"}}
"#
        .as_slice(),
        1,
    )?);
    fs::write(&path, &compressed)?;
    let adapter = CodexAdapter::new(tmp.path().to_path_buf());
    let session = adapter.load_session("test")?;
    assert_eq!(session.cwd.as_deref(), Some(Path::new("/work/restricted")));
    assert_eq!(session.first_user_text, "Request");
    assert_eq!(
        session.raw_artifact.raw_bytes().map(AsRef::as_ref),
        Some(compressed.as_slice())
    );
    Ok(())
}

#[test]
fn t3_origin_handles_quoted_ssh_and_rejects_ambiguous_userinfo() -> TestResult {
    let tmp = TempDir::new()?;
    let db = tmp.path().join("t3.db");
    let conn = Connection::open(&db)?;
    conn.execute_batch(
        "CREATE TABLE projection_projects(project_id TEXT PRIMARY KEY, title TEXT, workspace_root TEXT);
         CREATE TABLE orchestration_v2_projection_threads(thread_id TEXT, project_id TEXT);
         INSERT INTO orchestration_v2_projection_threads VALUES ('a','p');",
    )?;
    conn.execute(
        "INSERT INTO projection_projects VALUES ('p', 'Demo', ?1)",
        [tmp.path().to_string_lossy().as_ref()],
    )?;
    drop(conn);
    let adapter = T3Adapter::new(db);
    fs::create_dir(tmp.path().join(".git"))?;
    let path = tmp.path().join(".git/config");
    fs::write(
        &path,
        "[Remote \"origin\"]\n URL = \"git@example.invalid:org/a.git\" # demo\n",
    )?;
    assert_eq!(
        adapter.load_session("a")?.repo_id.as_deref(),
        Some("example.invalid/org/a")
    );
    fs::write(
        &path,
        r#"[remote "origin"]
    url = "https://private\"value@example.invalid/org/a.git"
"#,
    )?;
    assert_eq!(
        adapter.load_session("a")?.repo_id.as_deref(),
        Some("example.invalid/org/a")
    );
    fs::write(
        &path,
        "[remote \"origin\"]\n url = https://private\\\nvalue@example.invalid/org/a.git\n",
    )?;
    assert_eq!(adapter.load_session("a")?.repo_id, None);
    Ok(())
}
