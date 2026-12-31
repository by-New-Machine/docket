use std::fs;
use std::path::Path;

use docket_adapters::{
    AdapterError, CopilotAdapter, RolloutLimits, SourceAdapter, StageOptions, link_sessions,
    stage_case,
};
use docket_redact::RedactionEngine;
use docket_spec::{Actor, CheckBasis, EventType, LinkConfidence, RevisionNumber};
use serde_json::{Value, json};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_modern_session(
    root: &Path,
    id: &str,
    workspace_yaml: Option<&str>,
    lines: &[String],
) -> TestResult {
    let dir = root.join(id);
    fs::create_dir_all(&dir)?;
    if let Some(yaml) = workspace_yaml {
        fs::write(dir.join("workspace.yaml"), yaml)?;
    }
    let mut body = lines.join("\n");
    body.push('\n');
    fs::write(dir.join("events.jsonl"), body)?;
    Ok(())
}

fn modern_fixture_lines() -> Vec<String> {
    let mut lines = vec![
        json!({
            "type": "session.start", "id": "ev-start", "timestamp": "2026-03-10T10:00:00Z",
            "data": {
                "sessionId": "sess-modern-1", "startTime": "2026-03-10T10:00:00Z",
                "context": {
                    "cwd": "/workspace/fallback", "gitRoot": "/workspace/fallback",
                    "branch": "main", "baseCommit": "1111111", "headCommit": "2222222",
                    "repository": "acme/fallback"
                }
            }
        })
        .to_string(),
        json!({
            "type": "session.model_change", "timestamp": "2026-03-10T10:00:01Z",
            "data": { "newModel": "gpt-5.4" }
        })
        .to_string(),
        json!({
            "type": "system.message", "id": "sys-1", "timestamp": "2026-03-10T10:00:02Z",
            "data": { "content": "System policy active" }
        })
        .to_string(),
        json!({
            "type": "user.message", "id": "usr-1", "timestamp": "2026-03-10T10:00:05Z",
            "data": { "content": "Run cargo test and fix failure" }
        })
        .to_string(),
        json!({
            "type": "assistant.turn_start", "timestamp": "2026-03-10T10:00:06Z",
            "data": { "turnId": "t1" }
        })
        .to_string(),
        json!({
            "type": "skill.invoked", "id": "sk-1", "timestamp": "2026-03-10T10:00:07Z",
            "data": {
                "name": "rust-debug", "path": "/skills/rust-debug/SKILL.md",
                "description": "Diagnose Rust build errors", "source": "user", "trigger": "auto"
            }
        })
        .to_string(),
    ];
    lines.extend(modern_fixture_tool_and_shutdown_lines());
    lines
}

fn modern_fixture_tool_and_shutdown_lines() -> Vec<String> {
    vec![
        json!({
            "type": "assistant.message", "id": "asst-1", "timestamp": "2026-03-10T10:00:10Z",
            "data": {
                "model": "claude-sonnet-4.6", "content": "Running tests now.",
                "reasoningText": "Check current test baseline first.", "outputTokens": 42,
                "toolRequests": [{
                    "toolCallId": "tc-1", "name": "bash", "arguments": { "command": "cargo test" }
                }]
            }
        })
        .to_string(),
        json!({
            "type": "tool.execution_start", "timestamp": "2026-03-10T10:00:11Z",
            "data": {
                "toolCallId": "tc-1", "toolName": "bash", "arguments": { "command": "cargo test" }
            }
        })
        .to_string(),
        json!({
            "type": "tool.execution_complete", "timestamp": "2026-03-10T10:00:20Z",
            "data": {
                "toolCallId": "tc-1", "success": true, "exitCode": 0,
                "result": { "content": "ok", "detailedContent": "test result: ok. 12 passed" }
            }
        })
        .to_string(),
        json!({
            "type": "assistant.turn_end", "timestamp": "2026-03-10T10:00:21Z",
            "data": { "turnId": "t1" }
        })
        .to_string(),
        json!({
            "type": "unknown.future_event", "timestamp": "2026-03-10T10:00:22Z",
            "data": { "ignored": true }
        })
        .to_string(),
        json!({
            "type": "session.shutdown", "timestamp": "2026-03-10T10:05:00Z",
            "data": {
                "currentModel": "gpt-5.4",
                "modelMetrics": {
                    "gpt-5.4": { "usage": { "inputTokens": 100, "outputTokens": 50 } },
                    "o3-mini": { "usage": { "inputTokens": 10, "outputTokens": 5 } }
                },
                "tokenDetails": { "inputTokens": 110, "outputTokens": 55 },
                "totalApiDurationMs": 2300
            }
        })
        .to_string(),
    ]
}

#[test]
fn copilot_modern_layout_parses_workspace_yaml_events_skills_and_watermark_parity() -> TestResult {
    let tmp = TempDir::new()?;
    let root = tmp.path().join("session-state");
    fs::create_dir_all(&root)?;

    let workspace = "\
---
# leading comment
id: 'sess-modern-1'
cwd: \"/workspace/demo\\x20app\" # inline comment
git_root: '/workspace/demo app'
repository: acme/demo-repo # trailing comment
host_type: github
branch: 'feat/it''s-ready'
name: \"Fix \\\"quoted\\\" build\\nstep\"
created_at: 2026-03-10T10:00:00Z
updated_at: 2026-03-10T10:06:00Z
nested_config:
  ignored_key: should_not_panic
  list:
    - one
    - two
null_key: ~
block_scalar: |
  indented block text
...
";

    let lines = modern_fixture_lines();
    write_modern_session(&root, "sess-modern-1", Some(workspace), &lines)?;

    let adapter = CopilotAdapter::new(root);
    assert_eq!(adapter.source_name(), "copilot");

    let discovered = adapter.discover()?;
    assert_eq!(discovered.len(), 1);
    let item = &discovered[0];
    assert_eq!(item.source, "copilot");
    assert_eq!(item.native_id, "sess-modern-1");
    assert_eq!(item.title, "Fix \"quoted\" build\nstep");
    assert_eq!(item.cwd.as_deref(), Some(Path::new("/workspace/demo app")));
    assert_eq!(item.repo_id.as_deref(), Some("github.com/acme/demo-repo"));
    assert_eq!(item.updated_at, "2026-03-10T10:06:00Z");

    let session = adapter.load_session("sess-modern-1")?;
    assert_eq!(session.updated_at, item.updated_at);
    assert_eq!(session.created_at, "2026-03-10T10:00:00Z");
    assert_eq!(session.branch.as_deref(), Some("feat/it's-ready"));
    assert_eq!(session.base_commit.as_deref(), Some("1111111"));
    assert_eq!(session.final_commit.as_deref(), Some("2222222"));
    assert_eq!(
        session.repo_id.as_deref(),
        Some("github.com/acme/demo-repo")
    );
    assert_eq!(session.first_user_text, "Run cargo test and fix failure");
    assert_eq!(session.outcome, "success");
    assert!(session.models.contains(&"gpt-5.4".to_owned()));
    assert!(session.models.contains(&"claude-sonnet-4.6".to_owned()));
    assert!(session.models.contains(&"o3-mini".to_owned()));

    // Verify skill.invoked became a structured ToolCall with tool_name = "skill"
    let skill_ev = session
        .events
        .iter()
        .find(|e| e.event_type == EventType::ToolCall && e.tool_name.as_deref() == Some("skill"))
        .ok_or("missing skill.invoked event")?;
    assert_eq!(skill_ev.actor, Actor::Assistant);
    let skill_json: Value = serde_json::from_str(&skill_ev.raw_content)?;
    assert_eq!(skill_json["name"], "rust-debug");
    assert_eq!(skill_json["path"], "/skills/rust-debug/SKILL.md");

    // Verify tc-1 was NOT duplicated between toolRequests and tool.execution_start
    let bash_calls: Vec<_> = session
        .events
        .iter()
        .filter(|e| e.event_type == EventType::ToolCall && e.tool_name.as_deref() == Some("bash"))
        .collect();
    assert_eq!(bash_calls.len(), 1);
    assert_eq!(bash_calls[0].span_id, "copilot:tool:tc-1");

    // Verify CheckObserver certifies cargo test with explicit exitCode: 0
    let linked = link_sessions(session, Vec::new(), LinkConfidence::Exact)?;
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
    Ok(())
}

#[test]
fn copilot_legacy_flat_layout_and_shutdown_token_fallback() -> TestResult {
    let tmp = TempDir::new()?;
    let root = tmp.path().join("session-state");
    fs::create_dir_all(&root)?;

    let flat = [
        json!({
            "type": "user.message",
            "timestamp": "2026-03-11T09:00:00Z",
            "data": { "content": "Inspect flat session" }
        })
        .to_string(),
        json!({
            "type": "assistant.message",
            "timestamp": "2026-03-11T09:00:05Z",
            "data": { "content": "Done inspecting." }
        })
        .to_string(),
        json!({
            "type": "session.shutdown",
            "timestamp": "2026-03-11T09:00:10Z",
            "data": {
                "currentModel": "gpt-5.4",
                "tokenDetails": { "inputTokens": 200, "outputTokens": 75 }
            }
        })
        .to_string(),
    ]
    .join("\n");
    fs::write(root.join("flat-sess.jsonl"), format!("{flat}\n"))?;

    let adapter = CopilotAdapter::new(root);
    let found = adapter.discover()?;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].native_id, "flat-sess");
    assert_eq!(found[0].updated_at, "2026-03-11T09:00:10Z");

    let sess = adapter.load_session("flat-sess")?;
    assert_eq!(sess.updated_at, found[0].updated_at);
    assert_eq!(sess.models, vec!["gpt-5.4".to_owned()]);
    assert_eq!(
        sess.events.iter().filter_map(|e| e.tokens).sum::<u64>(),
        275
    );
    Ok(())
}

#[test]
fn copilot_tool_status_never_synthesizes_zero_and_downgrades_contradictions_and_duplicates()
-> TestResult {
    let tmp = TempDir::new()?;
    let root = tmp.path().join("session-state");
    fs::create_dir_all(&root)?;

    let lines = vec![
        json!({
            "type": "user.message",
            "timestamp": "2026-03-12T08:00:00Z",
            "data": { "content": "Check tests" }
        })
        .to_string(),
        // 1. Boolean-only success: true -> ToolStatus, exit_code: None
        json!({
            "type": "tool.execution_start",
            "timestamp": "2026-03-12T08:00:01Z",
            "data": { "toolCallId": "c-bool", "toolName": "bash", "arguments": { "command": "cargo test" } }
        })
        .to_string(),
        json!({
            "type": "tool.execution_complete",
            "timestamp": "2026-03-12T08:00:02Z",
            "data": { "toolCallId": "c-bool", "success": true, "result": { "content": "ok" } }
        })
        .to_string(),
        // 2. Contradiction: success: false + exitCode: 0 -> Ambiguous, exit_code: None
        json!({
            "type": "tool.execution_start",
            "timestamp": "2026-03-12T08:00:03Z",
            "data": { "toolCallId": "c-contra", "toolName": "bash", "arguments": { "command": "cargo test" } }
        })
        .to_string(),
        json!({
            "type": "tool.execution_complete",
            "timestamp": "2026-03-12T08:00:04Z",
            "data": { "toolCallId": "c-contra", "success": false, "exitCode": 0, "result": { "content": "failed" } }
        })
        .to_string(),
        // 3. Duplicate JSON keys on tool.execution_complete -> Ambiguous, exit_code: None
        json!({
            "type": "tool.execution_start",
            "timestamp": "2026-03-12T08:00:05Z",
            "data": { "toolCallId": "c-dup", "toolName": "bash", "arguments": { "command": "cargo test" } }
        })
        .to_string(),
        r#"{"type":"tool.execution_complete","timestamp":"2026-03-12T08:00:06Z","data":{"toolCallId":"c-dup","success":true,"exitCode":1,"exitCode":0,"result":{"content":"ok"}}}"#.to_owned(),
    ];
    write_modern_session(&root, "evidence-edge", None, &lines)?;

    let adapter = CopilotAdapter::new(root);
    let sess = adapter.load_session("evidence-edge")?;

    let find_res = |parent: &str| {
        sess.events
            .iter()
            .find(|e| e.parent_span_id.as_deref() == Some(parent))
            .cloned()
    };

    let bool_res = find_res("copilot:tool:c-bool").ok_or("missing bool result")?;
    assert_eq!(bool_res.check_basis, CheckBasis::ToolStatus);
    assert_eq!(bool_res.exit_code, None);
    assert_eq!(bool_res.event_type, EventType::ToolResult);

    let contra_res = find_res("copilot:tool:c-contra").ok_or("missing contra result")?;
    assert_eq!(contra_res.check_basis, CheckBasis::Ambiguous);
    assert_eq!(contra_res.exit_code, None);
    assert_eq!(contra_res.event_type, EventType::Error);

    let dup_res = find_res("copilot:tool:c-dup").ok_or("missing dup result")?;
    assert_eq!(dup_res.check_basis, CheckBasis::Ambiguous);
    assert_eq!(dup_res.exit_code, None);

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
fn copilot_enforces_chunking_size_limits_and_path_traversal_rejection() -> TestResult {
    let tmp = TempDir::new()?;
    let root = tmp.path().join("session-state");
    fs::create_dir_all(&root)?;

    let lines = vec![
        json!({
            "type": "user.message",
            "timestamp": "2026-03-13T10:00:00Z",
            "data": { "content": "A".repeat(200) }
        })
        .to_string(),
        json!({
            "type": "assistant.message",
            "timestamp": "2026-03-13T10:00:05Z",
            "data": { "content": "B".repeat(200) }
        })
        .to_string(),
    ];
    write_modern_session(&root, "chunked-sess", None, &lines)?;

    // Chunked RawArtifactData
    let chunk_limits = RolloutLimits {
        single_object_bytes: 128,
        chunk_bytes: 100,
        ..RolloutLimits::default()
    };
    let chunked = CopilotAdapter::new(root.clone())
        .with_limits(chunk_limits)
        .load_session("chunked-sess")?;
    assert!(chunked.raw_artifact.raw_data.is_chunked());
    assert!(chunked.raw_artifact.chunks().len() >= 2);

    // Oversized line rejected
    let tight_line = RolloutLimits {
        max_line_bytes: 64,
        ..RolloutLimits::default()
    };
    let line_err = CopilotAdapter::new(root.clone())
        .with_limits(tight_line)
        .load_session("chunked-sess")
        .err()
        .ok_or("expected oversized line error")?;
    assert!(matches!(line_err, AdapterError::OversizedRecord(_)));

    // Oversized workspace.yaml (> 1 MiB) rejected
    let huge_yaml = format!("name: {}\n", "x".repeat(1024 * 1024 + 32));
    write_modern_session(&root, "huge-ws", Some(&huge_yaml), &lines)?;
    let ws_err = CopilotAdapter::new(root.clone())
        .load_session("huge-ws")
        .err()
        .ok_or("expected oversized workspace.yaml error")?;
    assert!(matches!(ws_err, AdapterError::OversizedRecord(_)));

    // Path traversal IDs rejected
    let adapter = CopilotAdapter::new(root);
    for bad_id in ["../outside", "a/b", "..", ".", "foo\\bar", ""] {
        let err = adapter
            .load_session(bad_id)
            .err()
            .ok_or("expected traversal rejection")?;
        assert!(matches!(err, AdapterError::NotFound(_)));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn copilot_rejects_symlinks_and_fifos() -> TestResult {
    use std::os::unix::fs::symlink;
    use std::process::Command;

    let tmp = TempDir::new()?;
    let root = tmp.path().join("session-state");
    fs::create_dir_all(&root)?;

    let outside = tmp.path().join("outside.jsonl");
    fs::write(
        &outside,
        "{\"type\":\"user.message\",\"timestamp\":\"2026-03-14T00:00:00Z\",\"data\":{\"content\":\"secret\"}}\n",
    )?;

    // Symlink root rejected
    let sym_root = tmp.path().join("sym-root");
    symlink(&root, &sym_root)?;
    assert!(matches!(
        CopilotAdapter::new(sym_root).discover(),
        Err(AdapterError::SourceIo(_))
    ));

    // Symlink legacy file skipped by discover, rejected by load_session
    symlink(&outside, root.join("sym-flat.jsonl"))?;
    let adapter = CopilotAdapter::new(root.clone());
    assert_eq!(adapter.discover()?.len(), 0);
    assert!(matches!(
        adapter.load_session("sym-flat"),
        Err(AdapterError::SourceIo(_))
    ));

    // Symlink events.jsonl inside modern dir rejected
    let sym_ev_dir = root.join("sym-modern");
    fs::create_dir_all(&sym_ev_dir)?;
    symlink(&outside, sym_ev_dir.join("events.jsonl"))?;
    assert!(matches!(
        adapter.load_session("sym-modern"),
        Err(AdapterError::SourceIo(_))
    ));

    // Symlink workspace.yaml rejected
    let sym_ws_dir = root.join("sym-ws");
    fs::create_dir_all(&sym_ws_dir)?;
    fs::write(
        sym_ws_dir.join("events.jsonl"),
        "{\"type\":\"user.message\",\"timestamp\":\"2026-03-14T00:00:00Z\",\"data\":{\"content\":\"hi\"}}\n",
    )?;
    let outside_ws = tmp.path().join("outside.yaml");
    fs::write(&outside_ws, "name: leaked\n")?;
    symlink(&outside_ws, sym_ws_dir.join("workspace.yaml"))?;
    assert!(matches!(
        adapter.load_session("sym-ws"),
        Err(AdapterError::SourceIo(_))
    ));

    // FIFO events.jsonl rejected without blocking
    let fifo_dir = root.join("fifo-sess");
    fs::create_dir_all(&fifo_dir)?;
    let fifo_path = fifo_dir.join("events.jsonl");
    let status = Command::new("mkfifo").arg(&fifo_path).status()?;
    assert!(status.success());
    assert!(matches!(
        adapter.load_session("fifo-sess"),
        Err(AdapterError::SourceIo(_))
    ));
    Ok(())
}
