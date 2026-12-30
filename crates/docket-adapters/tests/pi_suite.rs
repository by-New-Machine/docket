use std::fs;
use std::path::Path;

use docket_adapters::{
    AdapterError, PiAdapter, RawArtifactData, RolloutLimits, SourceAdapter, hash::sha256_digest,
};
use docket_spec::{Actor, CheckBasis, EventType};
use serde_json::json;
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_jsonl(path: &Path, lines: &[serde_json::Value]) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let body = lines
        .iter()
        .map(serde_json::Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(path, body)?;
    Ok(())
}

fn v3_active_tail_entries(base64_payload: &str) -> Vec<serde_json::Value> {
    vec![
        json!({
            "type": "message", "id": "e4", "parentId": "e3", "timestamp": "2026-03-11T10:00:06Z",
            "message": {
                "role": "toolResult", "toolCallId": "tc-1", "toolName": "read", "isError": false,
                "content": [
                    {"type": "text", "text": "[package]\nname = \"demo\""},
                    {"type": "image", "mimeType": "image/jpeg", "data": base64_payload}
                ]
            }
        }),
        json!({
            "type": "message", "id": "e5", "parentId": "e4", "timestamp": "2026-03-11T10:00:07Z",
            "message": {
                "role": "toolResult", "toolCallId": "tc-missing", "toolName": "write", "isError": true,
                "content": [{"type": "text", "text": "permission denied"}]
            }
        }),
        json!({
            "type": "message", "id": "e6", "parentId": "e5", "timestamp": "2026-03-11T10:00:08Z",
            "message": {
                "role": "bashExecution", "command": "cargo test", "output": "test result: ok",
                "exitCode": 0, "cancelled": false
            }
        }),
        json!({"type": "compaction", "id": "e7", "parentId": "e6", "timestamp": "2026-03-11T10:00:09Z", "summary": "Compacted earlier turns"}),
        json!({"type": "message", "id": "e8", "parentId": "e7", "timestamp": "2026-03-11T10:00:10Z", "message": {"role": "custom", "content": "Hook note"}}),
        json!({"type": "future_unknown_entry", "id": "e9", "parentId": "e8", "timestamp": "2026-03-11T10:00:11Z", "extra": 123}),
        json!({"type": "session_info", "id": "e10", "parentId": "e9", "timestamp": "2026-03-11T10:00:12Z", "name": "Fix Pi integration"}),
    ]
}

fn create_v3_tree_fixture(
    dir: &Path,
) -> Result<(std::path::PathBuf, std::path::PathBuf), Box<dyn std::error::Error>> {
    let repo = dir.join("workspace");
    fs::create_dir_all(repo.join(".git"))?;
    fs::write(
        repo.join(".git/config"),
        "[remote \"origin\"]\n\turl = https://github.com/example/pi-repo.git\n",
    )?;

    let sessions_dir = dir.join("sessions");
    let session_file = sessions_dir.join("-workspace/2026-03-11T10-00-00Z_pi-sess-1.jsonl");
    let base64_payload = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=".repeat(40);
    let mut lines = vec![
        json!({"type": "session", "version": 3, "id": "pi-sess-1", "timestamp": "2026-03-11T10:00:00Z", "cwd": repo, "parentSession": "pi-root-0"}),
        json!({"type": "model_change", "id": "e1", "parentId": null, "timestamp": "2026-03-11T10:00:01Z", "provider": "anthropic", "modelId": "claude-sonnet-4"}),
        json!({
            "type": "message", "id": "e2", "parentId": "e1", "timestamp": "2026-03-11T10:00:02Z",
            "message": {
                "role": "user",
                "content": [
                    {"type": "text", "text": "Inspect the screenshot and run tests"},
                    {"type": "image", "mimeType": "image/png", "data": base64_payload}
                ]
            }
        }),
        // Abandoned sibling branch off e2 (must NOT appear in active path).
        json!({"type": "message", "id": "e-dead", "parentId": "e2", "timestamp": "2026-03-11T10:00:03Z", "message": {"role": "assistant", "content": [{"type": "text", "text": "ABANDONED_BRANCH_MARKER"}]}}),
        json!({"type": "session_info", "id": "e-dead-info", "parentId": "e-dead", "timestamp": "2026-03-11T10:00:04Z", "name": "Abandoned Branch Title"}),
        // Active branch off e2.
        json!({
            "type": "message", "id": "e3", "parentId": "e2", "timestamp": "2026-03-11T10:00:05Z",
            "message": {
                "role": "assistant", "provider": "anthropic", "model": "claude-sonnet-4",
                "usage": {"input": 100, "output": 40, "cacheRead": 10, "cacheWrite": 5},
                "content": [
                    {"type": "thinking", "thinking": "Check cargo test first"},
                    {"type": "thinking", "thinking": "SECRET_REDACTED", "redacted": true},
                    {"type": "text", "text": "Running cargo test now."},
                    {"type": "toolCall", "id": "tc-1", "name": "read", "arguments": {"path": "Cargo.toml"}}
                ]
            }
        }),
    ];
    lines.extend(v3_active_tail_entries(&base64_payload));
    write_jsonl(&session_file, &lines)?;
    Ok((sessions_dir, session_file))
}

#[test]
fn v3_tree_resolves_active_branch_excludes_abandoned_sibling_and_parses_all_blocks() -> TestResult {
    let dir = TempDir::new()?;
    let (sessions_dir, session_file) = create_v3_tree_fixture(dir.path())?;

    let adapter = PiAdapter::new(sessions_dir);
    let discovered = adapter.discover()?;
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].source, "pi");
    assert_eq!(discovered[0].native_id, "pi-sess-1");
    assert_eq!(discovered[0].title, "Fix Pi integration");
    assert_eq!(
        discovered[0].repo_id.as_deref(),
        Some("github.com/example/pi-repo")
    );
    assert_eq!(discovered[0].updated_at, "2026-03-11T10:00:12Z");

    let session = adapter.load_session("pi-sess-1")?;
    assert_eq!(session.title, "Fix Pi integration");
    assert_eq!(session.parent_session_id.as_deref(), Some("pi:pi-root-0"));
    assert_eq!(session.models, vec!["anthropic/claude-sonnet-4"]);
    assert_eq!(
        session.repo_id.as_deref(),
        Some("github.com/example/pi-repo")
    );
    assert_eq!(session.outcome, "success");

    for ev in &session.events {
        assert!(!ev.raw_content.contains("ABANDONED_BRANCH_MARKER"));
        assert!(
            !ev.raw_content
                .contains("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=")
        );
        assert!(
            ev.reasoning
                .as_deref()
                .is_none_or(|r| !r.contains("SECRET_REDACTED"))
        );
    }

    assert_eq!(session.events[0].actor, Actor::User);
    assert!(
        session.events[0]
            .raw_content
            .contains("Inspect the screenshot")
    );
    assert!(session.events[0].raw_content.contains("[image: image/png]"));

    assert_eq!(session.events[1].actor, Actor::Assistant);
    assert_eq!(session.events[1].event_type, EventType::Message);
    assert_eq!(
        session.events[1].reasoning.as_deref(),
        Some("Check cargo test first")
    );
    assert_eq!(session.events[1].tokens, Some(155));

    assert_eq!(session.events[2].event_type, EventType::ToolCall);
    assert_eq!(session.events[2].span_id, "pi:tool:tc-1");
    assert_eq!(session.events[2].tool_name.as_deref(), Some("read"));
    assert_eq!(session.events[2].tokens, None);

    assert_eq!(session.events[3].actor, Actor::Tool);
    assert_eq!(session.events[3].event_type, EventType::ToolResult);
    assert_eq!(
        session.events[3].parent_span_id.as_deref(),
        Some("pi:tool:tc-1")
    );
    assert!(
        session.events[3]
            .raw_content
            .contains("[image: image/jpeg]")
    );

    assert_eq!(session.events[4].actor, Actor::Tool);
    assert_eq!(session.events[4].event_type, EventType::Error);
    assert_eq!(session.events[4].exit_code, Some(1));
    assert_eq!(session.events[4].check_basis, CheckBasis::ToolStatus);

    assert_eq!(session.events[5].event_type, EventType::ToolCall);
    assert_eq!(session.events[5].tool_name.as_deref(), Some("bash"));
    assert_eq!(session.events[5].raw_content, "cargo test");

    assert_eq!(session.events[6].event_type, EventType::ToolResult);
    assert_eq!(session.events[6].exit_code, Some(0));
    assert_eq!(session.events[6].check_basis, CheckBasis::ExitCode);
    assert_eq!(
        session.events[6].parent_span_id.as_deref(),
        Some("pi:bash:e6")
    );

    assert_eq!(session.events[7].event_type, EventType::Compaction);
    assert_eq!(session.events[8].actor, Actor::System);
    assert_eq!(session.events[8].raw_content, "Hook note");

    let raw_disk = fs::read(&session_file)?;
    assert_eq!(session.raw_artifact.raw_sha256, sha256_digest(&raw_disk)?);
    assert_eq!(
        session.raw_artifact.raw_bytes().map(AsRef::as_ref),
        Some(raw_disk.as_slice())
    );
    Ok(())
}

#[test]
fn cycle_protection_v1_fallback_and_error_stop_reason_work_cleanly() -> TestResult {
    let dir = TempDir::new()?;
    let sessions = dir.path().join("sessions");

    // Cyclic parentId chain must terminate without looping.
    write_jsonl(
        &sessions.join("cyclic.jsonl"),
        &[
            json!({"type": "session", "version": 3, "id": "pi-cycle", "timestamp": "2026-03-11T10:00:00Z"}),
            json!({"type": "message", "id": "n1", "parentId": "n2", "timestamp": "2026-03-11T10:00:01Z", "message": {"role": "user", "content": "first"}}),
            json!({"type": "message", "id": "n2", "parentId": "n1", "timestamp": "2026-03-11T10:00:02Z", "message": {"role": "assistant", "stopReason": "aborted", "errorMessage": "user aborted", "content": []}}),
        ],
    )?;

    // v1 session without version or id/parentId directly under sessions_dir.
    write_jsonl(
        &sessions.join("v1.jsonl"),
        &[
            json!({"type": "session", "id": "pi-v1", "timestamp": "2026-03-11T09:00:00Z"}),
            json!({"type": "message", "timestamp": "2026-03-11T09:00:01Z", "message": {"role": "user", "content": "hello v1"}}),
            json!({"type": "message", "timestamp": "2026-03-11T09:00:02Z", "message": {"role": "assistant", "content": [{"type": "text", "text": "hi v1"}], "usage": {"totalTokens": 42}}}),
        ],
    )?;

    let adapter = PiAdapter::new(sessions);
    let cyclic = adapter.load_session("pi-cycle")?;
    assert_eq!(cyclic.events.len(), 2);
    assert_eq!(cyclic.events[1].event_type, EventType::Error);
    assert_eq!(cyclic.events[1].raw_content, "user aborted");
    assert_eq!(cyclic.outcome, "failed");

    let v1 = adapter.load_session("pi-v1")?;
    assert_eq!(v1.title, "hello v1");
    assert_eq!(v1.events.len(), 2);
    assert_eq!(v1.events[1].tokens, Some(42));
    assert_eq!(v1.outcome, "success");

    // Path traversal IDs rejected cleanly.
    for bad_id in ["", "..", "../etc/passwd", "a/b", "a\\b"] {
        assert!(matches!(
            adapter.load_session(bad_id),
            Err(AdapterError::NotFound(_))
        ));
    }
    Ok(())
}

#[test]
fn rollout_limits_support_chunked_artifacts_and_reject_oversized_or_malformed() -> TestResult {
    let dir = TempDir::new()?;
    let sessions = dir.path().join("sessions");
    let path = sessions.join("proj/chunked.jsonl");
    write_jsonl(
        &path,
        &[
            json!({"type": "session", "version": 3, "id": "pi-chunk", "timestamp": "2026-03-11T10:00:00Z"}),
            json!({"type": "message", "id": "u1", "parentId": null, "timestamp": "2026-03-11T10:00:01Z", "message": {"role": "user", "content": "x".repeat(300)}}),
        ],
    )?;
    let raw_disk = fs::read(&path)?;

    let chunked = PiAdapter::new(sessions.clone())
        .with_rollout_limits(RolloutLimits {
            single_object_bytes: 128,
            chunk_bytes: 100,
            ..RolloutLimits::default()
        })
        .load_session("pi-chunk")?;
    let RawArtifactData::Chunked(parts) = &chunked.raw_artifact.raw_data else {
        return Err("expected chunked raw artifact".into());
    };
    assert!(parts.len() >= 3);
    let reassembled: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
    assert_eq!(reassembled, raw_disk);
    assert_eq!(chunked.raw_artifact.raw_sha256, sha256_digest(&raw_disk)?);

    let oversized = PiAdapter::new(sessions.clone())
        .with_rollout_limits(RolloutLimits {
            max_raw_bytes: 64,
            ..RolloutLimits::default()
        })
        .load_session("pi-chunk");
    assert!(matches!(oversized, Err(AdapterError::OversizedRecord(_))));

    let bad_path = sessions.join("proj/malformed.jsonl");
    fs::write(
        &bad_path,
        "{\"type\":\"session\",\"id\":\"pi-bad\",\"timestamp\":\"2026-03-11T10:00:00Z\"}\nprivate-secret {not json\n",
    )?;
    let err = PiAdapter::new(sessions).load_session("pi-bad");
    let Err(AdapterError::MalformedRecord(msg)) = err else {
        return Err("expected MalformedRecord".into());
    };
    assert!(!msg.contains("private-secret"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn symlinks_are_ignored_and_symlinked_root_is_rejected() -> TestResult {
    use std::os::unix::fs::symlink;
    let dir = TempDir::new()?;
    let outside = TempDir::new()?;
    let external_file = outside.path().join("ext.jsonl");
    write_jsonl(
        &external_file,
        &[json!({"type": "session", "id": "pi-linked", "timestamp": "2026-03-11T10:00:00Z"})],
    )?;

    let sessions = dir.path().join("sessions");
    let proj = sessions.join("proj");
    fs::create_dir_all(&proj)?;
    symlink(&external_file, proj.join("linked.jsonl"))?;
    symlink(outside.path(), sessions.join("linked-dir"))?;
    write_jsonl(
        &proj.join("real.jsonl"),
        &[json!({"type": "session", "id": "pi-real", "timestamp": "2026-03-11T10:00:00Z"})],
    )?;

    let adapter = PiAdapter::new(sessions.clone());
    let found = adapter.discover()?;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].native_id, "pi-real");
    assert!(matches!(
        adapter.load_session("pi-linked"),
        Err(AdapterError::NotFound(_))
    ));

    let root_link = dir.path().join("sessions-link");
    symlink(&sessions, &root_link)?;
    assert!(matches!(
        PiAdapter::new(root_link).discover(),
        Err(AdapterError::SourceIo(_))
    ));
    Ok(())
}
