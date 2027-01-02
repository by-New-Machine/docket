use std::fs;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use docket_adapters::{AcpAdapter, GrokAdapter};
use docket_pipeline::{
    AdapterError, CheckObserver, RawArtifactData, RawArtifactPayload, RolloutLimits, SourceAdapter,
    SourceSession, StageOptions, StagedCase, hash::sha256_digest, link_sessions, stage_case,
};
use docket_redact::RedactionEngine;
use docket_spec::{
    Actor, ArchivePolicy, CheckBasis, CheckResult, EventType, LinkConfidence, OutcomeOrigin,
    RevisionNumber, SafeFilename, Sensitivity,
};
use proptest::prelude::*;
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
        assert!(
            staged
                .manifest
                .files_blake3()
                .keys()
                .any(|p| p.as_str() == expected)
        );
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

#[test]
fn unsafe_cwds_fail_closed_in_acp_and_grok() -> TestResult {
    let tmp = TempDir::new()?;
    let acp = AcpAdapter::new(tmp.path().join("acp"));
    let grok = GrokAdapter::new(tmp.path().join("grok"));
    fs::create_dir_all(tmp.path().join("acp"))?;
    fs::create_dir_all(tmp.path().join("grok"))?;

    // Unsafe cwds fail closed (never silently turn into None and bypass path_rules/exclude_paths).
    for (idx, bad_cwd) in [
        json!("/tmp/../etc"),
        json!("//server/share/repo"),
        json!(r"\\server\share\repo"),
        json!(r"\\.\C:\Users\dev\repo"),
        json!(r"\\?\UNC\server\share\repo"),
        json!(r"\\?\C:\Users/dev\repo"),
        json!(r"C:\Users\dev\..\secret"),
        json!("C:relative\\path"),
        json!(r"\root-relative"),
        json!("relative/path"),
        json!("/tmp/bad\npath"),
        json!("/tmp/nda::$INDEX_ALLOCATION"),
        json!(r"C:\Users\dev\repo:hidden"),
        json!(12345),
    ]
    .iter()
    .enumerate()
    {
        let grok_id = format!("badcwd-{idx}");
        let sess_dir = tmp.path().join(format!("grok/proj/{grok_id}"));
        fs::create_dir_all(&sess_dir)?;
        fs::write(
            sess_dir.join("summary.json"),
            serde_json::to_vec(&json!({
                "info": {"id": grok_id, "cwd": bad_cwd},
                "git_root_dir": r"C:\Users\dev\valid-fallback",
                "updated_at": "2026-04-02T00:00:00Z"
            }))?,
        )?;
        write_jsonl(
            &sess_dir.join("updates.jsonl"),
            &[
                json!({"sessionUpdate": "user_message_chunk", "content": {"type": "text", "text": "Hi"}}),
            ],
        )?;
        assert!(
            matches!(
                grok.load_session(&grok_id),
                Err(AdapterError::MalformedRecord(_))
            ),
            "grok should fail closed on disallowed cwd: {bad_cwd}"
        );

        let acp_id = format!("acp-badcwd-{idx}");
        write_jsonl(
            &tmp.path().join(format!("acp/{acp_id}.jsonl")),
            &[json!({
                "sessionUpdate": "user_message_chunk",
                "sessionId": acp_id,
                "cwd": bad_cwd,
                "content": {"type": "text", "text": "Hi"}
            })],
        )?;
        assert!(
            matches!(
                acp.load_session(&acp_id),
                Err(AdapterError::MalformedRecord(_))
            ),
            "acp should fail closed on disallowed cwd: {bad_cwd}"
        );
    }
    assert!(
        !grok
            .discover()?
            .iter()
            .any(|s| s.native_id.starts_with("badcwd-"))
    );
    assert!(
        !acp.discover()?
            .iter()
            .any(|s| s.native_id.starts_with("acp-badcwd-"))
    );
    Ok(())
}

#[test]
fn preserves_windows_and_special_unix_cwds_for_policy_enforcement() -> TestResult {
    let tmp = TempDir::new()?;
    let acp = AcpAdapter::new(tmp.path().join("acp"));
    let grok = GrokAdapter::new(tmp.path().join("grok"));
    fs::create_dir_all(tmp.path().join("acp"))?;
    fs::create_dir_all(tmp.path().join("grok"))?;

    // Windows-style local disk paths preserve backslashes and participate in exclude_paths.
    for (idx, win_cwd) in [
        r"C:\Users\dev\client-nda\repo",
        r"\\?\C:\Users\dev\client-nda\repo",
    ]
    .iter()
    .enumerate()
    {
        let acp_id = format!("win-acp-{idx}");
        write_jsonl(
            &tmp.path().join(format!("acp/{acp_id}.jsonl")),
            &[json!({
                "sessionUpdate": "user_message_chunk",
                "sessionId": acp_id,
                "cwd": win_cwd,
                "content": {"type": "text", "text": "Win"}
            })],
        )?;
        let acp_sess = acp.load_session(&acp_id)?;
        assert_eq!(acp_sess.cwd.as_deref(), Some(Path::new(win_cwd)));
        let exclude_policy =
            ArchivePolicy::parse_toml("exclude_paths = [\"C:/Users/dev/client-nda/**\"]\n")?;
        let linked = link_sessions(acp_sess, vec![], LinkConfidence::Exact)?;
        let stage_tmp = TempDir::new()?;
        let mut opts = StageOptions::new(stage_tmp.path(), RevisionNumber::new(1)?);
        opts.user_policy = Some(&exclude_policy);
        assert!(matches!(
            stage_case(&linked, &RedactionEngine::default_engine()?, None, &opts),
            Err(AdapterError::ExcludedPath(_))
        ));

        let grok_id = format!("win-grok-{idx}");
        let grok_dir = tmp.path().join(format!("grok/proj/{grok_id}"));
        fs::create_dir_all(&grok_dir)?;
        fs::write(
            grok_dir.join("summary.json"),
            serde_json::to_vec(&json!({
                "info": {"id": grok_id, "cwd": win_cwd},
                "updated_at": "2026-04-02T00:00:00Z"
            }))?,
        )?;
        write_jsonl(
            &grok_dir.join("updates.jsonl"),
            &[
                json!({"sessionUpdate": "user_message_chunk", "content": {"type": "text", "text": "Win"}}),
            ],
        )?;
        assert_eq!(
            grok.load_session(&grok_id)?.cwd.as_deref(),
            Some(Path::new(win_cwd))
        );
    }

    #[cfg(unix)]
    {
        use docket_pipeline::{CompiledPolicyRules, PolicySessionTarget};
        // Local Unix paths containing `%`, `//`, or `.` stay intact for policy_rules/exclude_paths.
        let nda_policy = ArchivePolicy::parse_toml(
            "exclude_paths = [\"/Users/alice/client-nda/**\"]\n\
             [[path_rules]]\npattern = \"/Users/alice/client-nda/**\"\ndata_rights = \"client_nda\"\n",
        )?;
        let compiled = CompiledPolicyRules::compile(&nda_policy)?;
        for (idx, unix_cwd) in [
            "/Users/alice/client-nda/100%-secret",
            "/Users/alice/client-nda//sub",
            "/Users/alice/client-nda/./sub",
        ]
        .iter()
        .enumerate()
        {
            let acp_id = format!("unix-nda-{idx}");
            write_jsonl(
                &tmp.path().join(format!("acp/{acp_id}.jsonl")),
                &[json!({
                    "sessionUpdate": "user_message_chunk",
                    "sessionId": acp_id,
                    "cwd": unix_cwd,
                    "content": {"type": "text", "text": "NDA"}
                })],
            )?;
            let sess = acp.load_session(&acp_id)?;
            assert_eq!(sess.cwd.as_deref(), Some(Path::new(unix_cwd)));
            let resolved = compiled.resolve_for_sessions(
                &nda_policy,
                &[PolicySessionTarget::new(None, sess.cwd.as_deref())],
            )?;
            assert_eq!(resolved.data_rights(), docket_spec::DataRights::ClientNda);
            let linked = link_sessions(sess, vec![], LinkConfidence::Exact)?;
            let stage_tmp = TempDir::new()?;
            let mut opts = StageOptions::new(stage_tmp.path(), RevisionNumber::new(1)?);
            opts.user_policy = Some(&nda_policy);
            assert!(matches!(
                stage_case(&linked, &RedactionEngine::default_engine()?, None, &opts),
                Err(AdapterError::ExcludedPath(_))
            ));
        }
    }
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

    let mkfifo = |path: &Path| -> TestResult {
        assert!(Command::new("mkfifo").arg(path).status()?.success());
        Ok(())
    };
    let acp_root = tmp.path().join("acp");
    fs::create_dir_all(acp_root.join("proj/d2-sym"))?;
    fs::create_dir_all(acp_root.join("proj/d2-fifo"))?;
    symlink(outside.path(), acp_root.join("linked-sub"))?;
    symlink(&outside_file, acp_root.join("linked-flat.jsonl"))?;
    symlink(&outside_file, acp_root.join("proj/d2-sym/updates.jsonl"))?;
    mkfifo(&acp_root.join("fifo-sess.jsonl"))?;
    mkfifo(&acp_root.join("proj/d2-fifo/updates.jsonl"))?;
    let acp = AcpAdapter::new(acp_root);
    assert_eq!(acp.discover()?, vec![]);
    for id in ["linked-flat", "fifo-sess", "d2-sym", "d2-fifo"] {
        assert!(
            matches!(acp.load_session(id), Err(AdapterError::SourceIo(_))),
            "acp should reject non-regular {id}"
        );
    }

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
    mkfifo(&d_upd_fifo.join("updates.jsonl"))?;
    symlink(&outside_json, mk_grok_dir("sum-sym")?.join("summary.json"))?;
    mkfifo(&mk_grok_dir("sum-fifo")?.join("summary.json"))?;
    symlink(&outside_json, mk_grok_dir("sig-sym")?.join("signals.json"))?;
    mkfifo(&mk_grok_dir("sig-fifo")?.join("signals.json"))?;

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

#[test]
fn evidence_rejects_cross_line_duplicate_key_identity_spoofing() -> TestResult {
    let tmp = TempDir::new()?;
    let adapter = AcpAdapter::new(tmp.path().to_path_buf());
    let call = r#"{"sessionUpdate":"tool_call","toolCallId":"c1","kind":"execute","rawInput":{"command":"cargo test"}}"#;
    let output = r#"{"sessionUpdate":"tool_call_update","toolCallId":"c1","status":"completed","rawOutput":{"exitCode":0}}"#;

    for (idx, duplicate) in [
        r#"{"sessionUpdate":"tool_call","tool_call_id":"c1","tool_call_id":"x","kind":"execute","rawInput":{"command":"echo"}}"#,
        r#"{"sessionUpdate":"tool_call_update","tool_call_id":"c1","tool\u005fcall_id":"x","status":"failed","rawOutput":{"exitCode":1}}"#,
        r#"{"sessionUpdate":"tool_call_update","id":"c1","id":"x","status":"failed","rawOutput":{"exitCode":1}}"#,
        r#"{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"tool_call","toolCallId":"c1","toolCallId":"x","kind":"execute"}}}"#,
        r#"{"jsonrpc":"2.0","method":"session/update","method":"ignore","params":{"update":{"sessionUpdate":"tool_call","toolCallId":"c1"}}}"#,
        r#"{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"tool_call","toolCallId":"c1"}},"params":{}}"#,
        r#"{"sessionUpdate":"tool_call_update","toolCallId":"x","status":"completed","rawOutput":{"exitCode":1},"rawOutput":{"exitCode":0}}"#,
        r#"{"sessionUpdate":"tool_call_update","toolCallId":"x","status":"failed","status":"completed","output":{"exitCode":0}}"#,
        r#"{"sessionUpdate":"tool_call_update","toolCallId":"x","status":"completed","_meta":{"exitCode":1},"_meta":{"exitCode":0}}"#,
    ]
    .iter()
    .enumerate()
    {
        for (ord, lines) in [
            [call, *duplicate, output],
            [call, output, *duplicate],
            [*duplicate, call, output],
        ]
        .iter()
        .enumerate()
        {
            let id = format!("dup-xline-{idx}-{ord}");
            fs::write(tmp.path().join(format!("{id}.jsonl")), format!("{}\n", lines.join("\n")))?;
            let sess = adapter.load_session(&id)?;
            let staged = stage(sess)?;
            let checks = staged.card.evidence.ok_or("evidence")?.checks;
            assert_eq!(checks.passed, 0, "{id}: {lines:?}");
            assert!(!checks.tests_passed, "{id}: {lines:?}");
        }
    }

    // A duplicate key nested inside rawOutput of a distinct call ID affects only that call.
    let unrelated = r#"{"sessionUpdate":"tool_call_update","toolCallId":"other","status":"completed","rawOutput":{"exitCode":1,"exitCode":0}}"#;
    fs::write(
        tmp.path().join("dup-unrelated.jsonl"),
        format!("{}\n", [call, unrelated, output].join("\n")),
    )?;
    let staged = stage(adapter.load_session("dup-unrelated")?)?;
    assert!(staged.manifest.signals().tests_passed);
    Ok(())
}

#[test]
fn evidence_rejects_alias_shadowing_and_unverified_status_values() -> TestResult {
    let tmp = TempDir::new()?;
    let adapter = AcpAdapter::new(tmp.path().to_path_buf());

    for (idx, bad_update) in [
        json!({"sessionUpdate":"tool_call_update","toolCallId":"c1","status":"completed","rawOutput":{"exitCode":0},"output":{"exit_code":1,"is_error":true}}),
        json!({"sessionUpdate":"tool_call_update","toolCallId":"c1","status":"completed","rawOutput":"stdout","output":{"exit_code":1,"is_error":true}}),
        json!({"sessionUpdate":"tool_call_update","toolCallId":"c1","status":"completed","isError":false,"is_error":true,"rawOutput":{"exitCode":0}}),
        json!({"sessionUpdate":"tool_call_update","toolCallId":"c1","status":"completed","exitCode":0,"exit_code":1}),
        json!({"sessionUpdate":"tool_call_update","toolCallId":"c1","status":"completed","exitCode":0,"exit_code":"bad"}),
        json!({"sessionUpdate":"tool_call_update","toolCallId":"c1","status":"FAILED","rawOutput":{"exitCode":0}}),
        json!({"sessionUpdate":"tool_call_update","toolCallId":"c1","status":"ERROR","rawOutput":{"exitCode":0}}),
        json!({"sessionUpdate":"tool_call_update","toolCallId":"c1","status":"canceled","rawOutput":{"exitCode":0}}),
        json!({"sessionUpdate":"tool_call_update","toolCallId":"c1","status":"CANCELLED","rawOutput":{"exitCode":0}}),
        json!({"sessionUpdate":"tool_call_update","toolCallId":"c1","status":"running","rawOutput":{"exitCode":0}}),
        json!({"sessionUpdate":"tool_call_update","toolCallId":"c1","status":"pending","rawOutput":{"exitCode":0}}),
        json!({"sessionUpdate":"tool_call_update","toolCallId":"c1","status":"in_progress","rawOutput":{"exitCode":0}}),
        json!({"sessionUpdate":"tool_call_update","toolCallId":"c1","status":"timed_out","rawOutput":{"exitCode":0}}),
        json!({"sessionUpdate":"tool_call_update","toolCallId":"c1","rawOutput":{"exitCode":0}}),
        json!({"sessionUpdate":"tool_call_update","toolCallId":"c1","status":"completed","error":"timed out","rawOutput":{"exitCode":0}}),
        json!({"sessionUpdate":"tool_call_update","id":"c1","status":"completed","error":"timed out","rawOutput":{"exitCode":0}}),
    ]
    .iter()
    .enumerate()
    {
        let id = format!("alias-bad-{idx}");
        write_jsonl(
            &tmp.path().join(format!("{id}.jsonl")),
            &[
                json!({"sessionUpdate":"tool_call","toolCallId":"c1","kind":"execute","rawInput":{"command":"cargo test"}}),
                bad_update.clone(),
            ],
        )?;
        let sess = adapter.load_session(&id)?;
        assert_eq!(sess.events[1].check_basis, CheckBasis::Ambiguous, "{id}");
        assert_eq!(sess.events[1].exit_code, None, "{id}");
        let checks = stage(sess)?.card.evidence.ok_or("evidence")?.checks;
        assert_eq!(checks.passed, 0, "{id}");
        assert!(!checks.tests_passed, "{id}");
    }

    // Conflicting call-ID aliases on one update taint all referenced call IDs across lines.
    write_jsonl(
        &tmp.path().join("alias-id-taint.jsonl"),
        &[
            json!({"sessionUpdate":"tool_call","toolCallId":"c1","kind":"execute","rawInput":{"command":"cargo test"}}),
            json!({"sessionUpdate":"tool_call_update","toolCallId":"other","tool_call_id":"c1","status":"failed","rawOutput":{"exitCode":1}}),
            json!({"sessionUpdate":"tool_call_update","toolCallId":"c1","status":"completed","rawOutput":{"exitCode":0}}),
        ],
    )?;
    let taint_checks = stage(adapter.load_session("alias-id-taint")?)?
        .card
        .evidence
        .ok_or("evidence")?
        .checks;
    assert_eq!(taint_checks.passed, 0);
    assert!(!taint_checks.tests_passed);

    // Non-terminal / canceled / missing status with non-zero exit code also downgrades to Ambiguous.
    for (idx, status_val) in [Some("canceled"), Some("running"), None].iter().enumerate() {
        let mut upd = json!({"sessionUpdate":"tool_call_update","toolCallId":"c1","rawOutput":{"exitCode":2}});
        if let Some(st) = status_val {
            upd["status"] = json!(st);
        }
        let id = format!("nonterm-fail-{idx}");
        write_tool_pair(tmp.path(), &id, "c1", &upd)?;
        let sess = adapter.load_session(&id)?;
        assert_eq!(sess.events[1].check_basis, CheckBasis::Ambiguous, "{id}");
        assert_eq!(sess.events[1].exit_code, None, "{id}");
    }

    // Case-insensitive terminal statuses work cleanly when consistent.
    write_tool_pair(
        tmp.path(),
        "upper-completed",
        "c1",
        &json!({"sessionUpdate":"tool_call_update","toolCallId":"c1","status":"COMPLETED","rawOutput":{"exitCode":0}}),
    )?;
    assert!(
        stage(adapter.load_session("upper-completed")?)?
            .manifest
            .signals()
            .tests_passed
    );

    write_tool_pair(
        tmp.path(),
        "upper-failed",
        "c1",
        &json!({"sessionUpdate":"tool_call_update","toolCallId":"c1","status":"FAILED","rawOutput":{"exitCode":2}}),
    )?;
    let upper_fail = adapter.load_session("upper-failed")?;
    assert_eq!(upper_fail.events[1].check_basis, CheckBasis::ExitCode);
    assert_eq!(upper_fail.events[1].exit_code, Some(2));
    Ok(())
}

#[test]
fn null_primary_keys_and_multi_aliases_preserve_exclude_paths_redaction() -> TestResult {
    let tmp = TempDir::new()?;
    let adapter = AcpAdapter::new(tmp.path().to_path_buf());
    let policy = ArchivePolicy::parse_toml("exclude_paths = [\"**/secrets/**\"]\n")?;

    for (idx, lines) in [
        vec![
            json!({"sessionUpdate":"tool_call","toolCallId":"c1","kind":"read","rawInput":null,"input":{"path":"secrets/key.pem"}}),
            json!({"sessionUpdate":"tool_call_update","toolCallId":"c1","status":"completed","content":[{"type":"text","text":"done"}]}),
        ],
        vec![
            json!({"sessionUpdate":"tool_call","toolCallId":"c1","kind":"read","rawInput":{"cmd":"cat"}}),
            json!({"sessionUpdate":"tool_call_update","toolCallId":"c1","status":"completed","rawOutput":null,"output":{"path":"secrets/key.pem"}}),
        ],
        vec![
            json!({"sessionUpdate":"tool_call","toolCallId":"c1","kind":"read","rawInput":{"cmd":"cat"}}),
            json!({"sessionUpdate":"tool_call_update","toolCallId":"c1","status":"completed","rawOutput":"ok","output":{"path":"secrets/key.pem"}}),
        ],
        vec![
            json!({"sessionUpdate":"tool_call","toolCallId":"c1","kind":"read","rawInput":{"cmd":"cat"}}),
            json!({"sessionUpdate":"tool_call_update","toolCallId":"c1","status":"completed","content":[{"type":"text","text":"ok"}],"rawOutput":{"path":"secrets/key.pem"}}),
        ],
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("excl-alias-{idx}");
        write_jsonl(&tmp.path().join(format!("{id}.jsonl")), &lines)?;
        let sess = adapter.load_session(&id)?;
        let linked = link_sessions(sess, vec![], LinkConfidence::Exact)?;
        let stage_tmp = TempDir::new()?;
        let mut opts = StageOptions::new(stage_tmp.path(), RevisionNumber::new(1)?);
        opts.user_policy = Some(&policy);
        let staged = stage_case(&linked, &RedactionEngine::default_engine()?, None, &opts)?;
        assert_eq!(staged.manifest.sensitivity(), Sensitivity::Secret, "{id}");
        assert!(
            staged
                .events
                .iter()
                .all(|ev| !ev.content.contains("secrets/key.pem")),
            "{id}: leaked excluded path in {:?}",
            staged.events
        );
        assert!(
            staged
                .events
                .iter()
                .any(|ev| ev.content == "[REDACTED:EXCLUDED_PATH]"),
            "{id}"
        );
    }
    Ok(())
}

#[test]
fn acp_peek_preserves_watermark_parity_across_64k_to_128k_boundaries_and_large_lines() -> TestResult
{
    let tmp = TempDir::new()?;
    let adapter = AcpAdapter::new(tmp.path().to_path_buf());

    // Case 1: 100-130 KiB stream where latest timestamp sits on Line 2 straddling the 64 KiB mark
    // and Line 3 has no timestamp (head/tail gap).
    let pad_30k = "a".repeat(30_000);
    let pad_36k = "b".repeat(36_000);
    let pad_60k = "c".repeat(60_000);
    let gap_path = tmp.path().join("gap-128k.jsonl");
    write_jsonl(
        &gap_path,
        &[
            rpc_update(
                "session/update",
                "gap-128k",
                "2026-04-01T10:00:00Z",
                &json!({"sessionUpdate":"user_message_chunk","content":{"type":"text","text":pad_30k}}),
            ),
            rpc_update(
                "session/update",
                "gap-128k",
                "2026-04-01T10:05:00Z",
                &json!({"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":pad_36k}}),
            ),
            json!({"jsonrpc":"2.0","id":1,"result":{"blob":pad_60k}}),
        ],
    )?;
    let gap_len = fs::metadata(&gap_path)?.len();
    assert!(gap_len > 65_536 && gap_len <= 131_072, "gap_len={gap_len}");

    // Case 2: >64 KiB trailing line carries the latest timestamp.
    let pad_70k = "d".repeat(70_000);
    write_jsonl(
        &tmp.path().join("big-tail.jsonl"),
        &[
            rpc_update(
                "session/update",
                "big-tail",
                "2026-04-01T11:00:00Z",
                &json!({"sessionUpdate":"user_message_chunk","content":{"type":"text","text":"hi"}}),
            ),
            rpc_update(
                "session/update",
                "big-tail",
                "2026-04-01T11:09:00Z",
                &json!({"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":pad_70k}}),
            ),
        ],
    )?;

    // Case 3: >64 KiB line 1 inline image does not prevent extracting sessionId/cwd/title on line 2.
    let repo = tmp.path().join("repo-big-line1");
    fs::create_dir_all(&repo)?;
    let big_img = "X".repeat(80_000);
    write_jsonl(
        &tmp.path().join("big-line1.jsonl"),
        &[
            json!({
                "sessionUpdate":"user_message_chunk",
                "content":{"type":"image","mimeType":"image/png","data":big_img}
            }),
            json!({
                "jsonrpc":"2.0",
                "method":"session/update",
                "timestamp":"2026-04-01T12:34:56Z",
                "cwd": repo.to_string_lossy(),
                "params":{
                    "sessionId":"big-line1-id",
                    "update":{
                        "sessionUpdate":"user_message_chunk",
                        "content":{"type":"text","text":"Prompt after screenshot"}
                    }
                }
            }),
        ],
    )?;

    let discovered = adapter.discover()?;
    for (id, expected_ts) in [
        ("gap-128k", "2026-04-01T10:05:00Z"),
        ("big-tail", "2026-04-01T11:09:00Z"),
        ("big-line1-id", "2026-04-01T12:34:56Z"),
    ] {
        let disc = discovered
            .iter()
            .find(|s| s.native_id == id)
            .ok_or_else(|| format!("missing discovered {id}"))?;
        let loaded = adapter.load_session(id)?;
        assert_eq!(disc.updated_at, expected_ts, "{id}");
        assert_eq!(loaded.updated_at, disc.updated_at, "{id}");
        if id == "big-line1-id" {
            assert_eq!(disc.cwd.as_deref(), Some(repo.as_path()));
            assert_eq!(disc.title, "Prompt after screenshot");
        }
    }
    Ok(())
}

#[test]
fn enforces_model_and_title_memory_metering_and_caps() -> TestResult {
    let tmp = TempDir::new()?;
    let model_lines: Vec<Value> = (0..120)
        .map(|i| {
            json!({
                "sessionUpdate": "future_hint",
                "model": format!("synthetic-model-{i:03}")
            })
        })
        .collect();
    write_jsonl(&tmp.path().join("many-models.jsonl"), &model_lines)?;

    // Distinct models are capped at 64 so packager never faces unbounded model lists.
    let loaded = AcpAdapter::new(tmp.path().to_path_buf()).load_session("many-models")?;
    assert_eq!(loaded.models.len(), 64);

    // Tight max_extracted_events_bytes rejects model spam even with zero emitted events.
    assert!(matches!(
        AcpAdapter::new(tmp.path().to_path_buf())
            .with_limits(RolloutLimits {
                max_extracted_events_bytes: 256,
                ..RolloutLimits::default()
            })
            .load_session("many-models"),
        Err(AdapterError::OversizedRecord(ref msg)) if msg.contains("extracted events exceed")
    ));

    // Huge title is truncated eagerly and metered against max_extracted_events_bytes.
    let huge_title = "T".repeat(10_000);
    write_jsonl(
        &tmp.path().join("huge-title.jsonl"),
        &[json!({"sessionUpdate":"session_info_update","title":huge_title})],
    )?;
    let titled = AcpAdapter::new(tmp.path().to_path_buf()).load_session("huge-title")?;
    assert_eq!(titled.title.chars().count(), 200);
    assert!(matches!(
        AcpAdapter::new(tmp.path().to_path_buf())
            .with_limits(RolloutLimits {
                max_extracted_events_bytes: 100,
                ..RolloutLimits::default()
            })
            .load_session("huge-title"),
        Err(AdapterError::OversizedRecord(ref msg)) if msg.contains("extracted events exceed")
    ));

    // Grok signals.json modelsUsed is also capped and deduplicated.
    let grok_dir = tmp.path().join("grok/proj/many-sig");
    fs::create_dir_all(&grok_dir)?;
    let mut models_obj = serde_json::Map::new();
    for i in 0..200 {
        models_obj.insert(format!("grok-model-{i:03}"), json!(1));
    }
    fs::write(
        grok_dir.join("signals.json"),
        serde_json::to_vec(&json!({"modelsUsed": models_obj}))?,
    )?;
    write_jsonl(
        &grok_dir.join("updates.jsonl"),
        &[json!({"sessionUpdate":"user_message_chunk","content":{"type":"text","text":"Hi"}})],
    )?;
    let grok_sess = GrokAdapter::new(tmp.path().join("grok")).load_session("many-sig")?;
    assert_eq!(grok_sess.models.len(), 64);
    Ok(())
}

#[test]
fn packager_rejects_duplicate_artifact_ids_and_cumulative_raw_oversize() -> TestResult {
    let tmp = TempDir::new()?;
    write_jsonl(
        &tmp.path().join("base.jsonl"),
        &[json!({"sessionUpdate":"user_message_chunk","content":{"type":"text","text":"Hi"}})],
    )?;
    let adapter = AcpAdapter::new(tmp.path().to_path_buf());

    let redactor = RedactionEngine::default_engine()?;

    // Duplicate artifact_id with distinct raw_filename must fail before staging to disk.
    let mut dup_sess = adapter.load_session("base")?;
    let mut extra = dup_sess.raw_artifact.clone();
    extra.raw_filename = SafeFilename::parse("acp_base_extra.jsonl")?;
    dup_sess.extra_raw_artifacts.push(extra);
    let dup_linked = link_sessions(dup_sess, vec![], LinkConfidence::Exact)?;
    let dup_stage = TempDir::new()?;
    assert!(matches!(
        stage_case(
            &dup_linked,
            &redactor,
            None,
            &StageOptions::new(dup_stage.path(), RevisionNumber::new(1)?),
        ),
        Err(AdapterError::MalformedRecord(ref msg)) if msg.contains("duplicate raw artifact id")
    ));

    // Cumulative raw bytes across raw_artifact + extra_raw_artifacts exceeding 1 GiB must fail.
    let mut big_sess = adapter.load_session("base")?;
    let shared_chunk = Bytes::from(vec![b'x'; 64 * 1024 * 1024]);
    let chunk_sha = sha256_digest(&shared_chunk)?;
    for idx in 0..9 {
        big_sess.extra_raw_artifacts.push(RawArtifactPayload {
            artifact_id: format!("acp:base:big-{idx}"),
            source: "acp".to_owned(),
            storage_kind: "file".to_owned(),
            source_path: PathBuf::from(format!("big-{idx}.jsonl")),
            raw_filename: SafeFilename::parse(format!("acp_big_{idx}.jsonl"))?,
            raw_data: RawArtifactData::Chunked(vec![shared_chunk.clone(), shared_chunk.clone()]),
            raw_sha256: chunk_sha.clone(),
        });
    }
    let big_linked = link_sessions(big_sess, vec![], LinkConfidence::Exact)?;
    let big_stage = TempDir::new()?;
    assert!(matches!(
        stage_case(
            &big_linked,
            &redactor,
            None,
            &StageOptions::new(big_stage.path(), RevisionNumber::new(1)?),
        ),
        Err(AdapterError::OversizedRecord(ref msg)) if msg.contains("1 GiB")
    ));
    Ok(())
}

#[test]
fn grok_enforces_cumulative_max_raw_bytes_and_prevents_dir_name_aliasing() -> TestResult {
    let tmp = TempDir::new()?;
    let root = tmp.path().join("grok");

    // Session dir named "dir-a" whose summary.json explicitly declares info.id = "real-id".
    let aliased_dir = root.join("proj/dir-a");
    fs::create_dir_all(&aliased_dir)?;
    let summary_bytes = serde_json::to_vec(&json!({
        "info": {"id": "real-id"},
        "generated_title": "Real session",
        "updated_at": "2026-04-02T00:00:00Z"
    }))?;
    let signals_bytes = serde_json::to_vec(&json!({"primaryModelId": "grok-4-synthetic"}))?;
    fs::write(aliased_dir.join("summary.json"), &summary_bytes)?;
    fs::write(aliased_dir.join("signals.json"), &signals_bytes)?;
    let updates_path = aliased_dir.join("updates.jsonl");
    write_jsonl(
        &updates_path,
        &[
            json!({"sessionUpdate":"user_message_chunk","content":{"type":"text","text":"Hello world payload"}}),
        ],
    )?;
    let updates_len = fs::metadata(&updates_path)?.len();
    let total_raw = summary_bytes.len() as u64 + signals_bytes.len() as u64 + updates_len;

    let grok = GrokAdapter::new(root.clone());
    assert_eq!(grok.load_session("real-id")?.native_id, "real-id");
    assert!(matches!(
        grok.load_session("dir-a"),
        Err(AdapterError::NotFound(_))
    ));

    // Colliding directory names cannot be loaded via the un-disambiguated name.
    for proj in ["proj-1", "proj-2"] {
        let dir = root.join(format!("{proj}/shared"));
        write_jsonl(
            &dir.join("updates.jsonl"),
            &[json!({"sessionUpdate":"user_message_chunk","content":{"type":"text","text":proj}})],
        )?;
    }
    let found = grok.discover()?;
    let shared_ids: Vec<&str> = found
        .iter()
        .map(|s| s.native_id.as_str())
        .filter(|id| id.starts_with("shared_"))
        .collect();
    assert_eq!(shared_ids.len(), 2);
    for id in shared_ids {
        assert_eq!(grok.load_session(id)?.native_id, id);
    }
    assert!(matches!(
        grok.load_session("shared"),
        Err(AdapterError::NotFound(_))
    ));

    // Cumulative max_raw_bytes enforces summary.json + signals.json + updates.jsonl together.
    let tight_limit = total_raw.saturating_sub(1);
    assert!(tight_limit > summary_bytes.len() as u64 && tight_limit > updates_len);
    assert!(matches!(
        GrokAdapter::new(root)
            .with_limits(RolloutLimits {
                max_raw_bytes: tight_limit,
                ..RolloutLimits::default()
            })
            .load_session("real-id"),
        Err(AdapterError::OversizedRecord(_))
    ));
    Ok(())
}

#[test]
fn acp_image_only_user_chunk_flushes_pending_assistant_turn() -> TestResult {
    let tmp = TempDir::new()?;
    write_jsonl(
        &tmp.path().join("img-sep.jsonl"),
        &[
            json!({"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"First turn"}}),
            json!({"sessionUpdate":"user_message_chunk","content":{"type":"image","mimeType":"image/png","data":"SYNTHETIC_B64"}}),
            json!({"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"Second turn"}}),
        ],
    )?;
    let sess = AcpAdapter::new(tmp.path().to_path_buf()).load_session("img-sep")?;
    assert_eq!(sess.events.len(), 2);
    assert_eq!(sess.events[0].actor, Actor::Assistant);
    assert_eq!(sess.events[0].raw_content, "First turn");
    assert_eq!(sess.events[1].actor, Actor::Assistant);
    assert_eq!(sess.events[1].raw_content, "Second turn");
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn proptest_acp_arbitrary_streams_panic_free_and_chunk_exact(
        lines in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..256), 0..10),
        text in "[^\x00-\x1f]{0,80}",
        chunk_bytes in 16usize..256,
    ) {
        let tmp = TempDir::new()?;
        let mut bytes = Vec::new();
        for raw_line in &lines {
            bytes.extend_from_slice(raw_line);
            bytes.push(b'\n');
        }
        let valid = json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "timestamp": "2026-04-01T10:00:00Z",
            "params": {
                "sessionId": "fuzz-acp",
                "update": {
                    "sessionUpdate": "user_message_chunk",
                    "content": {"type": "text", "text": text}
                }
            }
        });
        bytes.extend_from_slice(valid.to_string().as_bytes());
        bytes.push(b'\n');

        let path = tmp.path().join("fuzz-acp.jsonl");
        fs::write(&path, &bytes)?;

        let adapter = AcpAdapter::new(tmp.path().to_path_buf()).with_limits(RolloutLimits {
            single_object_bytes: chunk_bytes as u64,
            chunk_bytes,
            max_raw_bytes: 256 * 1024,
            max_stream_bytes: 256 * 1024,
            max_line_bytes: 64 * 1024,
            max_extracted_events_bytes: 256 * 1024,
        });
        let _ = adapter.discover();
        if let Ok(sess) = adapter.load_session("fuzz-acp") {
            let reassembled: Vec<u8> = sess
                .raw_artifact
                .chunks()
                .iter()
                .flat_map(|c| c.iter().copied())
                .collect();
            prop_assert_eq!(reassembled, bytes);
        }
    }

    #[test]
    fn proptest_acp_coalescing_and_watermark_parity(
        chunks in prop::collection::vec((0u8..5, "[a-zA-Z0-9 ]{1,24}", any::<bool>()), 1..18),
        insert_big_padding in any::<bool>(),
    ) {
        let tmp = TempDir::new()?;
        let mut lines = Vec::new();
        let mut expected_user = String::new();
        let mut expected_assistant = String::new();
        let mut last_ts: Option<String> = None;

        for (idx, (kind, piece, with_ts)) in chunks.iter().enumerate() {
            let ts = format!("2026-04-01T10:00:{:02}Z", (idx % 59) + 1);
            let mut rec = match kind {
                0 => {
                    expected_user.push_str(piece);
                    json!({"sessionUpdate":"user_message_chunk","content":{"type":"text","text":piece}})
                }
                1 => {
                    expected_assistant.push_str(piece);
                    json!({"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":piece}})
                }
                2 => json!({"sessionUpdate":"agent_thought_chunk","content":{"type":"text","text":piece}}),
                3 => json!({"sessionUpdate":"user_message_chunk","content":{"type":"image","mimeType":"image/png","data":"SYNTHETIC_B64_BLOB"}}),
                _ => json!({"sessionUpdate":"future_hint","note":piece}),
            };
            if *with_ts {
                rec["timestamp"] = json!(ts);
                last_ts = Some(ts);
            }
            lines.push(rec);
            if insert_big_padding && idx == chunks.len() / 2 {
                // Push stream past 64 KiB boundary with a timestamp-less JSON-RPC traffic line.
                lines.push(json!({"jsonrpc":"2.0","id":99,"result":{"pad":"p".repeat(66_000)}}));
            }
        }
        let body = lines
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(tmp.path().join("prop-sess.jsonl"), format!("{body}\n"))?;
        let adapter = AcpAdapter::new(tmp.path().to_path_buf());
        let discovered = adapter.discover()?;
        prop_assert_eq!(discovered.len(), 1);
        let loaded = adapter.load_session("prop-sess")?;
        prop_assert_eq!(&discovered[0].updated_at, &loaded.updated_at);
        if let Some(ts) = last_ts {
            prop_assert_eq!(&loaded.updated_at, &ts);
        }
        let actual_user: String = loaded
            .events
            .iter()
            .filter(|e| e.actor == Actor::User)
            .map(|e| e.raw_content.as_str())
            .collect();
        let actual_assistant: String = loaded
            .events
            .iter()
            .filter(|e| e.actor == Actor::Assistant && e.event_type == EventType::Message)
            .map(|e| e.raw_content.as_str())
            .collect();
        prop_assert_eq!(actual_user, expected_user);
        prop_assert_eq!(actual_assistant, expected_assistant);
        for ev in &loaded.events {
            prop_assert!(!ev.raw_content.contains("SYNTHETIC_B64_BLOB"));
        }
    }

    #[test]
    fn proptest_acp_unverified_or_conflicting_tool_updates_never_pass(
        status_idx in 0usize..12,
        output_key_idx in 0usize..3,
        exit_key_idx in 0usize..3,
        add_conflict_alias in any::<bool>(),
        add_error_field in any::<bool>(),
    ) {
        let statuses: [Option<&str>; 12] = [
            None,
            Some("failed"),
            Some("FAILED"),
            Some("error"),
            Some("canceled"),
            Some("cancelled"),
            Some("running"),
            Some("pending"),
            Some("in_progress"),
            Some("timed_out"),
            Some("aborted"),
            Some("completed"),
        ];
        let out_keys = ["rawOutput", "raw_output", "output"];
        let exit_keys = ["exitCode", "exit_code", "exit"];
        let status = statuses[status_idx];
        // Ensure at least one invalidating condition holds whenever status is "completed".
        let force_error = status == Some("completed") && !add_conflict_alias && !add_error_field;

        let mut upd = serde_json::Map::new();
        upd.insert("sessionUpdate".to_owned(), json!("tool_call_update"));
        upd.insert("toolCallId".to_owned(), json!("c1"));
        if let Some(st) = status {
            upd.insert("status".to_owned(), json!(st));
        }
        upd.insert(
            out_keys[output_key_idx].to_owned(),
            json!({ exit_keys[exit_key_idx]: 0 }),
        );
        if add_conflict_alias {
            let alt_key = out_keys[(output_key_idx + 1) % 3];
            upd.insert(alt_key.to_owned(), json!({"exit_code": 1, "is_error": true}));
        }
        if add_error_field || force_error {
            upd.insert("error".to_owned(), json!("synthetic failure"));
        }

        let tmp = TempDir::new()?;
        let call = json!({"sessionUpdate":"tool_call","toolCallId":"c1","kind":"execute","rawInput":{"command":"cargo test"}});
        fs::write(
            tmp.path().join("prop-ev.jsonl"),
            format!("{call}\n{}\n", Value::Object(upd)),
        )?;
        let adapter = AcpAdapter::new(tmp.path().to_path_buf());
        let sess = adapter.load_session("prop-ev")?;
        let linked = link_sessions(sess, vec![], LinkConfidence::Exact)?;
        let stage_tmp = TempDir::new()?;
        let staged = stage_case(
            &linked,
            &RedactionEngine::default_engine()?,
            None,
            &StageOptions::new(stage_tmp.path(), RevisionNumber::new(1)?),
        )?;
        let checks = staged
            .card
            .evidence
            .ok_or_else(|| TestCaseError::fail("missing evidence"))?
            .checks;
        prop_assert_eq!(checks.passed, 0);
        prop_assert!(!checks.tests_passed);
    }
}
