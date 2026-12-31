use std::fs;
use std::path::Path;

use docket_adapters::{
    AcpAdapter, AdapterError, CheckObserver, GrokAdapter, RolloutLimits, SourceAdapter,
    SourceSession, StageOptions, StagedCase, hash::sha256_digest, link_sessions, stage_case,
};
use docket_redact::RedactionEngine;
use docket_spec::{
    Actor, CheckBasis, CheckResult, EventType, LinkConfidence, OutcomeOrigin, RevisionNumber,
};
use serde_json::{Value, json};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_jsonl(path: &Path, lines: &[Value]) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let body = lines
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(path, format!("{body}\n"))?;
    Ok(())
}

fn stage(session: SourceSession) -> Result<StagedCase, Box<dyn std::error::Error>> {
    let linked = link_sessions(session, vec![], LinkConfidence::Exact)?;
    let tmp = TempDir::new()?;
    Ok(stage_case(
        &linked,
        &RedactionEngine::default_engine()?,
        None,
        &StageOptions::new(tmp.path(), RevisionNumber::new(1)?),
    )?)
}

fn rpc_update(method: &str, session_id: &str, ts: &str, update: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": method,
        "timestamp": ts,
        "params": {
            "sessionId": session_id,
            "update": update
        }
    })
}

fn build_coalescing_fixture(b64_marker: &str) -> Vec<Value> {
    vec![
        // Unrelated JSON-RPC traffic is ignored cleanly.
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": 1}}),
        json!({"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": 1}}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "session/new", "params": {}}),
        // Consecutive user chunks coalesce into one message; inline image blob is stripped.
        rpc_update(
            "session/update",
            "sess-acp-1",
            "2026-04-01T10:00:00Z",
            &json!({"sessionUpdate": "user_message_chunk", "content": {"type": "text", "text": "Run "}}),
        ),
        rpc_update(
            "session/update",
            "sess-acp-1",
            "2026-04-01T10:00:01Z",
            &json!({"sessionUpdate": "user_message_chunk", "content": {"type": "image", "mimeType": "image/png", "data": b64_marker}}),
        ),
        rpc_update(
            "_x.ai/session/update",
            "sess-acp-1",
            "2026-04-01T10:00:02Z",
            &json!({"sessionUpdate": "user_message_chunk", "content": [{"type": "text", "text": "cargo test"}, {"type": "resource", "resource": {"blob": b64_marker, "text": ""}}]}),
        ),
        // Consecutive thought chunks + assistant text chunks coalesce into one assistant message.
        rpc_update(
            "_x.ai/session/update",
            "sess-acp-1",
            "2026-04-01T10:00:03Z",
            &json!({"sessionUpdate": "agent_thought_chunk", "content": {"type": "text", "text": "Plan: "}}),
        ),
        rpc_update(
            "session/update",
            "sess-acp-1",
            "2026-04-01T10:00:04Z",
            &json!({"sessionUpdate": "agent_thought_chunk", "content": {"type": "text", "text": "execute tests"}}),
        ),
        rpc_update(
            "session/update",
            "sess-acp-1",
            "2026-04-01T10:00:05Z",
            &json!({"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "Running "}}),
        ),
        rpc_update(
            "session/update",
            "sess-acp-1",
            "2026-04-01T10:00:06Z",
            &json!({"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "now."}}),
        ),
        // Tool call flushes assistant chunk first.
        rpc_update(
            "session/update",
            "sess-acp-1",
            "2026-04-01T10:00:07Z",
            &json!({
                "sessionUpdate": "tool_call",
                "toolCallId": "tc-1",
                "title": "Run cargo test",
                "kind": "execute",
                "rawInput": {"command": "cargo test", "image": {"type": "image", "data": b64_marker}},
                "locations": [{"path": "Cargo.toml"}]
            }),
        ),
        // Intermediate pending / in_progress updates are ignored.
        rpc_update(
            "session/update",
            "sess-acp-1",
            "2026-04-01T10:00:08Z",
            &json!({"sessionUpdate": "tool_call_update", "toolCallId": "tc-1", "status": "pending"}),
        ),
        rpc_update(
            "session/update",
            "sess-acp-1",
            "2026-04-01T10:00:09Z",
            &json!({"sessionUpdate": "tool_call_update", "toolCallId": "tc-1", "status": "in_progress"}),
        ),
        // Terminal tool_call_update links via parent_span_id = toolCallId.
        rpc_update(
            "_x.ai/session/update",
            "sess-acp-1",
            "2026-04-01T10:00:10Z",
            &json!({
                "sessionUpdate": "tool_call_update",
                "toolCallId": "tc-1",
                "status": "completed",
                "content": [{"type": "content", "content": {"type": "text", "text": "test result: ok."}}],
                "rawOutput": {"exitCode": 0}
            }),
        ),
        // Unknown sessionUpdate variant is tolerated gracefully.
        json!({"update": {"sessionUpdate": "future_experimental_hint", "note": "ignored"}}),
        // Direct update envelope with turn_completed records model + usage.
        json!({
            "sessionUpdate": "turn_completed",
            "timestamp": "2026-04-01T10:00:11Z",
            "model": "grok-code-synthetic",
            "usage": {"totalTokens": 321}
        }),
    ]
}

#[test]
fn acp_coalesces_chunks_pairs_tools_strips_images_and_tolerates_envelopes() -> TestResult {
    let tmp = TempDir::new()?;
    let b64_marker = "SYNTHETIC_IMAGE_BASE64_PAYLOAD_999999";
    write_jsonl(
        &tmp.path().join("sess-acp-1.jsonl"),
        &build_coalescing_fixture(b64_marker),
    )?;

    let adapter = AcpAdapter::new(tmp.path().to_path_buf());
    let discovered = adapter.discover()?;
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].source, "acp");
    assert_eq!(discovered[0].native_id, "sess-acp-1");
    assert_eq!(discovered[0].title, "Run cargo test");
    assert_eq!(discovered[0].updated_at, "2026-04-01T10:00:11Z");

    let session = adapter.load_session("sess-acp-1")?;
    assert_eq!(session.updated_at, discovered[0].updated_at);
    assert_eq!(session.created_at, "2026-04-01T10:00:00Z");
    assert_eq!(session.models, vec!["grok-code-synthetic"]);
    assert_eq!(session.first_user_text, "Run cargo test");
    assert_eq!(session.events.len(), 4);

    assert_eq!(session.events[0].actor, Actor::User);
    assert_eq!(session.events[0].raw_content, "Run cargo test");
    assert_eq!(session.events[1].actor, Actor::Assistant);
    assert_eq!(session.events[1].raw_content, "Running now.");
    assert_eq!(
        session.events[1].reasoning.as_deref(),
        Some("Plan: execute tests")
    );
    assert_eq!(session.events[1].tokens, Some(321));
    assert_eq!(session.events[2].event_type, EventType::ToolCall);
    assert_eq!(session.events[2].span_id, "tc-1");
    assert_eq!(session.events[2].tool_name.as_deref(), Some("shell"));
    assert!(session.events[2].raw_content.contains("Cargo.toml"));
    assert_eq!(session.events[3].actor, Actor::Tool);
    assert_eq!(session.events[3].parent_span_id.as_deref(), Some("tc-1"));
    assert_eq!(session.events[3].exit_code, Some(0));
    assert_eq!(session.events[3].check_basis, CheckBasis::ExitCode);
    assert_eq!(session.events[3].raw_content, "test result: ok.");

    for ev in &session.events {
        assert!(!ev.raw_content.contains(b64_marker));
        assert!(
            !ev.reasoning
                .as_deref()
                .is_some_and(|r| r.contains(b64_marker))
        );
    }

    let staged = stage(session)?;
    let checks = staged.card.evidence.ok_or("missing evidence")?.checks;
    assert_eq!((checks.attempts, checks.passed, checks.failed), (1, 1, 0));
    assert!(checks.tests_passed);
    Ok(())
}

fn write_tool_pair(root: &Path, id: &str, call_id: &str, result_update: &Value) -> TestResult {
    let lines = [
        rpc_update(
            "session/update",
            id,
            "2026-04-01T10:00:00Z",
            &json!({"sessionUpdate": "tool_call", "toolCallId": call_id, "kind": "execute", "rawInput": {"command": "cargo test"}}),
        ),
        rpc_update("session/update", id, "2026-04-01T10:00:01Z", result_update),
    ];
    write_jsonl(&root.join(format!("{id}.jsonl")), &lines)
}

#[test]
fn evidence_rejects_duplicate_keys_and_contradictory_statuses() -> TestResult {
    let tmp = TempDir::new()?;
    let dup_call = r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"dup","update":{"sessionUpdate":"tool_call","toolCallId":"c1","kind":"execute","rawInput":{"command":"cargo test"}}}}"#;
    let dup_res = r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"dup","update":{"sessionUpdate":"tool_call_update","toolCallId":"c1","status":"completed","rawOutput":{"exitCode":1,"ex\u0069tCode":0}}}}"#;
    fs::write(
        tmp.path().join("dup.jsonl"),
        format!("{dup_call}\n{dup_res}\n"),
    )?;

    write_tool_pair(
        tmp.path(),
        "contra-failed",
        "c2",
        &json!({"sessionUpdate": "tool_call_update", "toolCallId": "c2", "status": "failed", "rawOutput": {"exitCode": 0}}),
    )?;
    write_tool_pair(
        tmp.path(),
        "contra-err",
        "c3",
        &json!({"sessionUpdate": "tool_call_update", "toolCallId": "c3", "status": "completed", "isError": true, "rawOutput": {"exitCode": 0}}),
    )?;

    let adapter = AcpAdapter::new(tmp.path().to_path_buf());
    for id in ["dup", "contra-failed", "contra-err"] {
        let sess = adapter.load_session(id)?;
        assert_eq!(sess.events[1].check_basis, CheckBasis::Ambiguous, "{id}");
        assert_eq!(sess.events[1].exit_code, None, "{id}");
        let staged = stage(sess)?;
        let checks = staged.card.evidence.ok_or("evidence")?.checks;
        assert_eq!(
            (
                checks.attempts,
                checks.passed,
                checks.failed,
                checks.unknown
            ),
            (1, 0, 0, 1),
            "{id}"
        );
        assert!(!checks.tests_passed, "{id}");
    }
    Ok(())
}

#[test]
fn evidence_distinguishes_status_only_explicit_failure_and_legacy_acp_grok() -> TestResult {
    let tmp = TempDir::new()?;
    write_tool_pair(
        tmp.path(),
        "status-only",
        "c4",
        &json!({"sessionUpdate": "tool_call_update", "toolCallId": "c4", "status": "completed", "content": [{"type": "text", "text": "ok"}]}),
    )?;
    write_tool_pair(
        tmp.path(),
        "explicit-fail",
        "c5",
        &json!({"sessionUpdate": "tool_call_update", "toolCallId": "c5", "status": "failed", "rawOutput": {"exitCode": 2}}),
    )?;
    write_tool_pair(
        tmp.path(),
        "legacy-check",
        "c6",
        &json!({"sessionUpdate": "tool_call_update", "toolCallId": "c6", "status": "completed", "rawOutput": {"exitCode": 0}}),
    )?;

    let adapter = AcpAdapter::new(tmp.path().to_path_buf());

    let status_sess = adapter.load_session("status-only")?;
    assert_eq!(status_sess.events[1].check_basis, CheckBasis::ToolStatus);
    assert_eq!(status_sess.events[1].exit_code, None);
    let status_checks = stage(status_sess)?.card.evidence.ok_or("evidence")?.checks;
    assert_eq!((status_checks.passed, status_checks.unknown), (0, 1));
    assert!(!status_checks.tests_passed);

    let fail_sess = adapter.load_session("explicit-fail")?;
    assert_eq!(fail_sess.events[1].check_basis, CheckBasis::ExitCode);
    assert_eq!(fail_sess.events[1].exit_code, Some(2));
    assert_eq!(fail_sess.events[1].event_type, EventType::Error);
    let fail_checks = stage(fail_sess)?.card.evidence.ok_or("evidence")?.checks;
    assert_eq!(fail_checks.failed, 1);
    assert_eq!(fail_checks.last_result, Some(CheckResult::Failed));

    // observe_legacy maps both "acp" and "grok" to Unknown (never PluginExitCode).
    let mut staged_good = stage(adapter.load_session("legacy-check")?)?;
    for src in ["acp", "grok"] {
        let mut observer = CheckObserver::default();
        for ev in &mut staged_good.events {
            ev.source = src.to_owned();
            observer.observe_legacy(ev);
        }
        let legacy_checks = observer.finish(OutcomeOrigin::Unknown).checks;
        assert_eq!(
            (
                legacy_checks.attempts,
                legacy_checks.passed,
                legacy_checks.unknown
            ),
            (1, 0, 1),
            "{src}"
        );
        assert!(!legacy_checks.tests_passed, "{src}");
        assert_eq!(legacy_checks.recent[0].basis, CheckBasis::Unknown, "{src}");
    }
    Ok(())
}

#[test]
fn acp_supports_flat_nested_layouts_depth_cap_and_deterministic_collisions() -> TestResult {
    let tmp = TempDir::new()?;
    let msg = |sid: &str, text: &str| {
        vec![rpc_update(
            "session/update",
            sid,
            "2026-04-01T12:00:00Z",
            &json!({"sessionUpdate": "user_message_chunk", "content": {"type": "text", "text": text}}),
        )]
    };
    write_jsonl(&tmp.path().join("flat-1.jsonl"), &msg("flat-1", "Flat"))?;
    write_jsonl(
        &tmp.path().join("dir-1/updates.jsonl"),
        &msg("dir-1", "Nested 1"),
    )?;
    write_jsonl(
        &tmp.path().join("proj-a/shared/updates.jsonl"),
        &msg("dup-id", "First collision"),
    )?;
    write_jsonl(
        &tmp.path().join("proj-b/shared/updates.jsonl"),
        &msg("dup-id", "Second collision"),
    )?;
    write_jsonl(
        &tmp.path().join("a/b/too-deep/updates.jsonl"),
        &msg("too-deep", "Too deep"),
    )?;
    write_jsonl(
        &tmp.path().join("safe-fallback.jsonl"),
        &msg("../escape", "Fallback ID"),
    )?;

    let adapter = AcpAdapter::new(tmp.path().to_path_buf());
    let found = adapter.discover()?;
    let ids: Vec<&str> = found.iter().map(|s| s.native_id.as_str()).collect();
    assert_eq!(found.len(), 5, "{ids:?}");
    assert!(ids.contains(&"flat-1"));
    assert!(ids.contains(&"dir-1"));
    assert!(ids.contains(&"safe-fallback"));
    assert!(!ids.contains(&"too-deep"));
    assert!(!ids.iter().any(|id| id.contains("..")));

    let dup_ids: Vec<&str> = ids
        .iter()
        .copied()
        .filter(|id| id.starts_with("dup-id_"))
        .collect();
    assert_eq!(dup_ids.len(), 2, "{ids:?}");
    assert_ne!(dup_ids[0], dup_ids[1]);
    for id in dup_ids {
        assert_eq!(adapter.load_session(id)?.native_id, id);
    }
    Ok(())
}

fn write_grok_fixture(
    root: &Path,
    repo: &Path,
) -> Result<(Vec<u8>, Vec<u8>), Box<dyn std::error::Error>> {
    let sess_dir = root.join("sessions/work_demo_repo/grok-sess-1");
    fs::create_dir_all(&sess_dir)?;
    let summary_bytes = serde_json::to_vec_pretty(&json!({
        "info": {"id": "grok-sess-1", "cwd": repo.to_string_lossy()},
        "generated_title": "Refactor streaming parser",
        "session_summary": "Fallback summary",
        "created_at": "2026-04-02T09:00:00Z",
        "updated_at": "2026-04-02T09:10:00Z",
        "last_active_at": "2026-04-02T09:15:00Z",
        "current_model_id": "grok-code-fast-1",
        "git_root_dir": repo.to_string_lossy(),
        "head_commit": "abcdef1234567890",
        "head_branch": "feat/acp"
    }))?;
    let signals_bytes = serde_json::to_vec_pretty(&json!({
        "primaryModelId": "grok-4-synthetic",
        "modelsUsed": ["grok-4-synthetic", "grok-code-fast-1"]
    }))?;
    fs::write(sess_dir.join("summary.json"), &summary_bytes)?;
    fs::write(sess_dir.join("signals.json"), &signals_bytes)?;
    write_jsonl(
        &sess_dir.join("updates.jsonl"),
        &[
            rpc_update(
                "_x.ai/session/update",
                "grok-sess-1",
                "2026-04-02T09:01:00Z",
                &json!({"sessionUpdate": "user_message_chunk", "content": {"type": "text", "text": "Fix parser"}}),
            ),
            rpc_update(
                "_x.ai/session/update",
                "grok-sess-1",
                "2026-04-02T09:02:00Z",
                &json!({"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "Done."}}),
            ),
        ],
    )?;
    let mtime_dir = root.join("sessions/work_demo_repo/grok-mtime-only");
    write_jsonl(
        &mtime_dir.join("updates.jsonl"),
        &[
            json!({"sessionUpdate": "user_message_chunk", "content": {"type": "text", "text": "No summary"}}),
        ],
    )?;
    Ok((summary_bytes, signals_bytes))
}

#[test]
fn grok_loads_summary_signals_updates_artifacts_and_preserves_watermark_parity() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("work/demo-repo");
    fs::create_dir_all(&repo)?;
    let (summary_bytes, signals_bytes) = write_grok_fixture(tmp.path(), &repo)?;

    let adapter = GrokAdapter::new(tmp.path().join("sessions"));
    let discovered = adapter.discover()?;
    assert_eq!(discovered.len(), 2);

    let d1 = discovered
        .iter()
        .find(|s| s.native_id == "grok-sess-1")
        .ok_or("missing grok-sess-1")?;
    assert_eq!(d1.source, "grok");
    assert_eq!(d1.title, "Refactor streaming parser");
    assert_eq!(d1.cwd.as_deref(), Some(repo.as_path()));
    assert_eq!(d1.updated_at, "2026-04-02T09:15:00Z");

    let s1 = adapter.load_session("grok-sess-1")?;
    assert_eq!(s1.updated_at, d1.updated_at);
    assert_eq!(s1.created_at, "2026-04-02T09:00:00Z");
    assert_eq!(s1.branch.as_deref(), Some("feat/acp"));
    assert_eq!(s1.base_commit.as_deref(), Some("abcdef1234567890"));
    assert_eq!(s1.models, vec!["grok-4-synthetic", "grok-code-fast-1"]);
    assert_eq!(
        s1.raw_artifact.raw_filename.as_str(),
        "grok_grok-sess-1_updates.jsonl"
    );
    assert_eq!(s1.extra_raw_artifacts.len(), 2);
    assert_eq!(
        s1.extra_raw_artifacts[0].raw_sha256,
        sha256_digest(&summary_bytes)?
    );
    assert_eq!(
        s1.extra_raw_artifacts[1].raw_sha256,
        sha256_digest(&signals_bytes)?
    );

    let staged = stage(s1)?;
    assert_eq!(staged.manifest.artifacts().len(), 3);
    for expected in [
        "raw/grok_grok-sess-1_updates.jsonl",
        "raw/grok_grok-sess-1_summary.json",
        "raw/grok_grok-sess-1_signals.json",
    ] {
        assert!(staged.files_content.keys().any(|p| p.as_str() == expected));
    }

    let d2 = discovered
        .iter()
        .find(|s| s.native_id == "grok-mtime-only")
        .ok_or("missing grok-mtime-only")?;
    assert_ne!(d2.updated_at, "");
    let s2 = adapter.load_session("grok-mtime-only")?;
    assert_eq!(s2.updated_at, d2.updated_at);
    assert_eq!(s2.title, "No summary");
    assert_eq!(d2.title, "No summary");
    Ok(())
}

#[test]
fn rejects_path_traversal_native_ids_and_unsafe_cwds() -> TestResult {
    let tmp = TempDir::new()?;
    let acp = AcpAdapter::new(tmp.path().join("acp"));
    let grok = GrokAdapter::new(tmp.path().join("grok"));
    fs::create_dir_all(tmp.path().join("acp"))?;
    fs::create_dir_all(tmp.path().join("grok"))?;

    for bad_id in [
        "",
        ".",
        "..",
        "../secret",
        "foo/../bar",
        "foo/bar",
        "foo\\bar",
        "bad\0id",
        "bad\nid",
        "bad\tid",
    ] {
        assert!(
            matches!(
                acp.load_session(bad_id),
                Err(AdapterError::MalformedRecord(_))
            ),
            "acp should reject {bad_id:?}"
        );
        assert!(
            matches!(
                grok.load_session(bad_id),
                Err(AdapterError::MalformedRecord(_))
            ),
            "grok should reject {bad_id:?}"
        );
    }

    for (idx, bad_cwd) in [
        "/tmp/../etc",
        "//server/share/repo",
        "/tmp/repo%2f..%2fetc",
        "C:\\Users\\dev\\repo",
        "relative/path",
    ]
    .iter()
    .enumerate()
    {
        let sess_dir = tmp.path().join(format!("grok/proj/badcwd-{idx}"));
        fs::create_dir_all(&sess_dir)?;
        fs::write(
            sess_dir.join("summary.json"),
            serde_json::to_vec(&json!({
                "info": {"id": format!("badcwd-{idx}"), "cwd": bad_cwd},
                "updated_at": "2026-04-02T00:00:00Z"
            }))?,
        )?;
        write_jsonl(
            &sess_dir.join("updates.jsonl"),
            &[
                json!({"sessionUpdate": "user_message_chunk", "content": {"type": "text", "text": "Hi"}}),
            ],
        )?;
        let loaded = grok.load_session(&format!("badcwd-{idx}"))?;
        assert_eq!(loaded.cwd, None, "disallowed cwd accepted: {bad_cwd}");
        assert_eq!(
            loaded.repo_id, None,
            "disallowed repo_id accepted: {bad_cwd}"
        );
    }

    let evil_dir = tmp.path().join("grok/proj/evil-id");
    fs::create_dir_all(&evil_dir)?;
    fs::write(
        evil_dir.join("summary.json"),
        serde_json::to_vec(&json!({"info": {"id": "../evil"}}))?,
    )?;
    write_jsonl(
        &evil_dir.join("updates.jsonl"),
        &[
            json!({"sessionUpdate": "user_message_chunk", "content": {"type": "text", "text": "Hi"}}),
        ],
    )?;
    assert!(
        !grok
            .discover()?
            .iter()
            .any(|s| s.native_id.contains("evil"))
    );
    assert!(matches!(
        grok.load_session("evil-id"),
        Err(AdapterError::MalformedRecord(_))
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn rejects_symlinks_and_fifos_at_root_subdir_and_every_session_file() -> TestResult {
    use std::os::unix::fs::symlink;
    use std::process::Command;

    let tmp = TempDir::new()?;
    let outside = TempDir::new()?;
    let outside_file = outside.path().join("outside.jsonl");
    write_jsonl(
        &outside_file,
        &[
            json!({"sessionUpdate": "user_message_chunk", "content": {"type": "text", "text": "secret"}}),
        ],
    )?;
    let outside_json = outside.path().join("outside.json");
    fs::write(&outside_json, br#"{"generated_title":"outside"}"#)?;

    let link_root = tmp.path().join("link-root");
    symlink(outside.path(), &link_root)?;
    for path in [link_root.clone(), link_root.join("")] {
        assert!(matches!(
            AcpAdapter::new(path.clone()).discover(),
            Err(AdapterError::SourceIo(_))
        ));
        assert!(matches!(
            GrokAdapter::new(path).discover(),
            Err(AdapterError::SourceIo(_))
        ));
    }

    let acp_root = tmp.path().join("acp");
    fs::create_dir_all(&acp_root)?;
    symlink(outside.path(), acp_root.join("linked-sub"))?;
    symlink(&outside_file, acp_root.join("linked-flat.jsonl"))?;
    let acp_fifo = acp_root.join("fifo-sess.jsonl");
    assert!(Command::new("mkfifo").arg(&acp_fifo).status()?.success());
    let acp = AcpAdapter::new(acp_root);
    assert_eq!(acp.discover()?, vec![]);
    assert!(matches!(
        acp.load_session("linked-flat"),
        Err(AdapterError::SourceIo(_))
    ));
    assert!(matches!(
        acp.load_session("fifo-sess"),
        Err(AdapterError::SourceIo(_))
    ));

    let grok_root = tmp.path().join("grok");
    fs::create_dir_all(grok_root.join("proj"))?;
    symlink(outside.path(), grok_root.join("linked-cwd"))?;

    let mk_grok_dir = |name: &str| -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
        let dir = grok_root.join("proj").join(name);
        fs::create_dir_all(&dir)?;
        write_jsonl(
            &dir.join("updates.jsonl"),
            &[
                json!({"sessionUpdate": "user_message_chunk", "content": {"type": "text", "text": "ok"}}),
            ],
        )?;
        Ok(dir)
    };

    let d_upd_sym = grok_root.join("proj/upd-sym");
    fs::create_dir_all(&d_upd_sym)?;
    symlink(&outside_file, d_upd_sym.join("updates.jsonl"))?;

    let d_upd_fifo = grok_root.join("proj/upd-fifo");
    fs::create_dir_all(&d_upd_fifo)?;
    assert!(
        Command::new("mkfifo")
            .arg(d_upd_fifo.join("updates.jsonl"))
            .status()?
            .success()
    );

    let d_sum_sym = mk_grok_dir("sum-sym")?;
    symlink(&outside_json, d_sum_sym.join("summary.json"))?;

    let d_sum_fifo = mk_grok_dir("sum-fifo")?;
    assert!(
        Command::new("mkfifo")
            .arg(d_sum_fifo.join("summary.json"))
            .status()?
            .success()
    );

    let d_sig_sym = mk_grok_dir("sig-sym")?;
    symlink(&outside_json, d_sig_sym.join("signals.json"))?;

    let d_sig_fifo = mk_grok_dir("sig-fifo")?;
    assert!(
        Command::new("mkfifo")
            .arg(d_sig_fifo.join("signals.json"))
            .status()?
            .success()
    );

    let grok = GrokAdapter::new(grok_root);
    assert_eq!(grok.discover()?, vec![]);
    for id in [
        "upd-sym", "upd-fifo", "sum-sym", "sum-fifo", "sig-sym", "sig-fifo",
    ] {
        assert!(
            matches!(grok.load_session(id), Err(AdapterError::SourceIo(_))),
            "grok should reject non-regular {id}"
        );
    }
    Ok(())
}

#[test]
fn enforces_streaming_line_raw_stream_extracted_limits_and_chunked_capture() -> TestResult {
    let tmp = TempDir::new()?;
    let line_a = rpc_update(
        "session/update",
        "lim",
        "2026-04-01T00:00:00Z",
        &json!({"sessionUpdate": "user_message_chunk", "content": {"type": "text", "text": "alpha-payload"}}),
    );
    let line_b = rpc_update(
        "session/update",
        "lim",
        "2026-04-01T00:00:01Z",
        &json!({"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "beta-payload"}}),
    );
    let path = tmp.path().join("lim.jsonl");
    write_jsonl(&path, &[line_a, line_b])?;
    let body = fs::read(&path)?;

    let chunked = AcpAdapter::new(tmp.path().to_path_buf())
        .with_limits(RolloutLimits {
            single_object_bytes: 64,
            chunk_bytes: 50,
            max_raw_bytes: 4096,
            max_stream_bytes: 4096,
            max_line_bytes: 1024,
            max_extracted_events_bytes: 4096,
        })
        .load_session("lim")?;
    assert!(chunked.raw_artifact.raw_data.is_chunked());
    assert!(chunked.raw_artifact.chunks().len() >= 3);
    let reassembled: Vec<u8> = chunked
        .raw_artifact
        .chunks()
        .iter()
        .flat_map(|c| c.iter().copied())
        .collect();
    assert_eq!(reassembled, body);
    assert_eq!(chunked.raw_artifact.raw_sha256, sha256_digest(&body)?);

    assert!(matches!(
        AcpAdapter::new(tmp.path().to_path_buf())
            .with_limits(RolloutLimits {
                max_line_bytes: 32,
                ..RolloutLimits::default()
            })
            .load_session("lim"),
        Err(AdapterError::OversizedRecord(ref msg)) if msg.contains("line exceeds")
    ));

    assert!(matches!(
        AcpAdapter::new(tmp.path().to_path_buf())
            .with_limits(RolloutLimits {
                max_stream_bytes: 64,
                ..RolloutLimits::default()
            })
            .load_session("lim"),
        Err(AdapterError::OversizedRecord(ref msg)) if msg.contains("stream cap")
    ));

    assert!(matches!(
        AcpAdapter::new(tmp.path().to_path_buf())
            .with_limits(RolloutLimits {
                max_raw_bytes: 32,
                ..RolloutLimits::default()
            })
            .load_session("lim"),
        Err(AdapterError::OversizedRecord(ref msg)) if msg.contains("raw ACP stream exceeds")
    ));

    assert!(matches!(
        AcpAdapter::new(tmp.path().to_path_buf())
            .with_limits(RolloutLimits {
                max_extracted_events_bytes: 16,
                ..RolloutLimits::default()
            })
            .load_session("lim"),
        Err(AdapterError::OversizedRecord(ref msg)) if msg.contains("extracted events exceed")
    ));
    Ok(())
}
