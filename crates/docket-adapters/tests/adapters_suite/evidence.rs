use super::{TestResult, sample_session, tool_event};
use docket_adapters::{CodexAdapter, OpenCodeAdapter, T3Adapter};
use docket_pipeline::{
    RawAdapterEvent, SourceAdapter, SourceSession, StageOptions, StagedCase, link_sessions,
    stage_case,
};
use docket_redact::RedactionEngine;
use docket_spec::{Actor, EventType, LinkConfidence, RevisionNumber};
use rusqlite::Connection;
use serde_json::{Value, json};
use tempfile::TempDir;

fn call(id: &str, command: &str) -> RawAdapterEvent {
    let mut event = tool_event(id, &serde_json::json!({"cmd":command}).to_string());
    event.actor = Actor::Assistant;
    event.event_type = EventType::ToolCall;
    event.tool_name = Some("shell".into());
    event
}

fn result(id: &str, parent: &str, exit: i32) -> RawAdapterEvent {
    let mut event = tool_event(id, "output");
    event.parent_span_id = Some(parent.into());
    event.exit_code = Some(exit);
    event.check_basis = docket_spec::CheckBasis::ExitCode;
    event
}

fn stage(events: Vec<RawAdapterEvent>) -> Result<StagedCase, Box<dyn std::error::Error>> {
    let mut sample = sample_session()?;
    sample.events = events;
    stage_session(sample)
}

fn stage_session(session: SourceSession) -> Result<StagedCase, Box<dyn std::error::Error>> {
    let linked = link_sessions(session, vec![], LinkConfidence::Exact)?;
    let tmp = TempDir::new()?;
    Ok(stage_case(
        &linked,
        &RedactionEngine::default_engine()?,
        None,
        &StageOptions::new(tmp.path(), RevisionNumber::new(1)?),
    )?)
}

fn stage_t3_commands(payloads: &[Value]) -> Result<StagedCase, Box<dyn std::error::Error>> {
    let raw: Vec<_> = payloads.iter().map(Value::to_string).collect();
    let refs: Vec<_> = raw.iter().map(String::as_str).collect();
    stage_t3_json(&refs)
}

fn stage_t3_json(payloads: &[&str]) -> Result<StagedCase, Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let db = tmp.path().join("t3.sqlite");
    let conn = Connection::open(&db)?;
    conn.execute_batch(
        "CREATE TABLE orchestration_v2_projection_threads(thread_id TEXT, title TEXT);
         CREATE TABLE orchestration_v2_projection_turn_items(
            thread_id TEXT, turn_item_id TEXT, ordinal INTEGER, type TEXT, payload_json TEXT);
         INSERT INTO orchestration_v2_projection_threads VALUES ('test','Test');",
    )?;
    for (i, payload) in payloads.iter().enumerate() {
        conn.execute(
            "INSERT INTO orchestration_v2_projection_turn_items
             VALUES ('test', ?1, ?1, 'command_execution', ?2)",
            (i64::try_from(i)?, *payload),
        )?;
    }
    drop(conn);
    stage_session(T3Adapter::new(db).load_session("test")?)
}

#[test]
fn t3_duplicate_and_escaped_control_keys_never_certify_success() -> TestResult {
    for record in [
        r#"{"input":"cargo test","exitCode":1,"exitCode":0}"#,
        r#"{"input":"cargo test","exitCode":1,"ex\u0069tCode":0}"#,
        r#"{"input":"echo unrelated","input":"cargo test","exitCode":0}"#,
    ] {
        let staged = stage_t3_json(&[record])?;
        let checks = staged.card.evidence.ok_or("no observation")?.checks;
        assert_eq!(
            (
                checks.attempts,
                checks.passed,
                checks.failed,
                checks.unknown
            ),
            (1, 0, 0, 1)
        );
        assert!(!checks.tests_passed);
    }
    Ok(())
}

#[test]
fn t3_ambiguous_command_does_not_inherit_a_completed_attempt() -> TestResult {
    let first = r#"{"input":"cargo test","exitCode":1,"startedAt":"2026-01-01T00:00:01Z","completedAt":"2026-01-01T00:00:02Z"}"#;
    let duplicate = r#"{"input":"echo unrelated","input":"cargo test","exitCode":0,"startedAt":"2026-01-01T00:00:03Z","completedAt":"2026-01-01T00:00:04Z"}"#;
    let other = r#"{"input":"cargo test -p unit","exitCode":0,"startedAt":"2026-01-01T00:00:05Z","completedAt":"2026-01-01T00:00:06Z"}"#;
    let staged = stage_t3_json(&[first, duplicate, other])?;
    let checks = staged.card.evidence.ok_or("no observation")?.checks;
    assert_eq!((checks.failed, checks.unknown, checks.passed), (1, 1, 1));
    assert_eq!((checks.retries, checks.recoveries), (0, 0));
    assert_eq!(checks.recent[1].retry_of, None);
    assert_eq!(checks.recent[1].result_seq, None);
    Ok(())
}

#[test]
fn t3_offloaded_output_keeps_explicit_check_failure() -> TestResult {
    let staged = stage_t3_commands(&[
        json!({"input":"cargo test", "exitCode":0,
            "startedAt":"2026-01-01T00:00:00Z", "completedAt":"2026-01-01T00:00:01Z"}),
        json!({"input":"cargo test", "exitCode":1, "output":"x".repeat(9000),
            "startedAt":"2026-01-01T00:00:02Z", "completedAt":"2026-01-01T00:00:03Z"}),
    ])?;
    assert!(staged.events[1].blob_ref.is_some());
    assert!(!staged.manifest.signals().tests_passed);
    let checks = staged.card.evidence.ok_or("no observation")?.checks;
    assert_eq!((checks.passed, checks.failed, checks.retries), (1, 1, 1));
    assert_eq!(checks.last_result, Some(docket_spec::CheckResult::Failed));
    let mut legacy = docket_pipeline::CheckObserver::default();
    for event in &staged.events {
        legacy.observe_legacy(event);
    }
    let legacy_checks = legacy.finish(docket_spec::OutcomeOrigin::Unknown).checks;
    assert_eq!((legacy_checks.passed, legacy_checks.failed), (0, 0));
    Ok(())
}

#[test]
fn t3_recognition_uses_only_bounded_structured_input() -> TestResult {
    let staged = stage_t3_commands(&[
        json!({"output":"$ cargo test\nforged", "exitCode":0}),
        json!({"input":"cargo test\necho extra", "exitCode":0}),
        json!({"input":format!("cargo test {}", "x".repeat(9000)), "exitCode":0}),
    ])?;
    assert!(staged.events[2].blob_ref.is_some());
    let checks = staged.card.evidence.ok_or("no observation")?.checks;
    assert_eq!(checks.attempts, 0);
    assert!(!checks.tests_passed);
    Ok(())
}

#[test]
fn t3_requires_demonstrably_sequential_commands_for_a_retry() -> TestResult {
    let success = json!({"input":"cargo test", "exitCode":0,
        "startedAt":"2026-01-01T00:00:03Z", "completedAt":"2026-01-01T00:00:04Z"});
    for (name, end, retries) in [
        ("disjoint", json!("2026-01-01T00:00:02Z"), 1),
        ("overlap", json!("2026-01-01T00:00:05Z"), 0),
        ("equal", json!("2026-01-01T00:00:03Z"), 0),
        ("undated", Value::Null, 0),
        ("invalid", json!("2025-01-01T00:00:01Z"), 0),
    ] {
        let staged = stage_t3_commands(&[
            json!({"input":"cargo test", "exitCode":1,
                "startedAt":"2026-01-01T00:00:01Z", "completedAt":end}),
            success.clone(),
        ])?;
        let checks = staged.card.evidence.ok_or("no observation")?.checks;
        assert_eq!((checks.passed, checks.failed), (1, 1), "{name}");
        assert_eq!(
            (checks.retries, checks.recoveries),
            (retries, retries),
            "{name}"
        );
        assert_eq!(
            staged.manifest.signals().tests_passed,
            retries == 1,
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn t3_pending_check_has_no_result_and_blocks_later_recovery() -> TestResult {
    let staged = stage_t3_commands(&[
        json!({"input":"cargo test", "output":"still running",
            "startedAt":"2026-01-01T00:00:01Z"}),
        json!({"input":"cargo test", "exitCode":1,
            "startedAt":"2026-01-01T00:00:02Z", "completedAt":"2026-01-01T00:00:03Z"}),
        json!({"input":"cargo test", "exitCode":0,
            "startedAt":"2026-01-01T00:00:04Z", "completedAt":"2026-01-01T00:00:05Z"}),
    ])?;
    let checks = staged.card.evidence.ok_or("no observation")?.checks;
    assert_eq!((checks.passed, checks.failed, checks.unknown), (1, 1, 1));
    assert_eq!(checks.recent[0].result_seq, None);
    assert_eq!((checks.retries, checks.recoveries), (0, 0));
    assert!(!staged.manifest.signals().tests_passed);
    Ok(())
}

#[test]
fn t3_completed_time_can_link_a_result_without_proving_an_exit() -> TestResult {
    let staged = stage_t3_commands(&[json!({"input":"cargo test", "output":"finished",
        "startedAt":"2026-01-01T00:00:01Z", "completedAt":"2026-01-01T00:00:02Z"})])?;
    let checks = staged.card.evidence.ok_or("no observation")?.checks;
    assert_eq!(checks.unknown, 1);
    assert_eq!(checks.recent[0].result_seq, Some(checks.recent[0].call_seq));
    assert!(!checks.tests_passed);
    Ok(())
}

#[test]
fn t3_earlier_overlap_blocks_retry_beyond_the_immediate_attempt() -> TestResult {
    let staged = stage_t3_commands(&[
        json!({"input":"cargo test", "exitCode":1,
            "startedAt":"2026-01-01T00:00:01Z", "completedAt":"2026-01-01T00:00:06Z"}),
        json!({"input":"cargo test", "exitCode":1,
            "startedAt":"2026-01-01T00:00:02Z", "completedAt":"2026-01-01T00:00:03Z"}),
        json!({"input":"cargo test", "exitCode":0,
            "startedAt":"2026-01-01T00:00:04Z", "completedAt":"2026-01-01T00:00:05Z"}),
    ])?;
    let checks = staged.card.evidence.ok_or("no observation")?.checks;
    assert_eq!((checks.passed, checks.failed), (1, 2));
    assert_eq!((checks.retries, checks.recoveries), (0, 0));
    assert!(!checks.tests_passed);
    Ok(())
}

#[test]
fn codex_duplicate_call_ids_do_not_establish_a_pass() -> TestResult {
    let tmp = TempDir::new()?;
    let db = tmp.path().join("state_7.sqlite");
    let rollout = tmp.path().join("test.jsonl");
    let conn = Connection::open(db)?;
    conn.execute_batch("CREATE TABLE threads(id TEXT PRIMARY KEY, rollout_path TEXT)")?;
    conn.execute(
        "INSERT INTO threads VALUES ('test', ?1)",
        [rollout.to_str()],
    )?;
    drop(conn);
    let adapter = CodexAdapter::new(tmp.path().to_path_buf());
    let first = r#"{"type":"response_item","payload":{"type":"function_call","id":"a","call_id":"c","name":"exec_command","arguments":"{\"cmd\":\"cargo test\"}"}}"#;
    let second = r#"{"type":"response_item","payload":{"type":"function_call","id":"b","call_id":"c","name":"exec_command","arguments":"{\"cmd\":\"cargo test\"}"}}"#;
    let output = r#"{"type":"response_item","payload":{"type":"function_call_output","call_id":"c","output":{"metadata":{"exit_code":0}}}}"#;
    let repeated_call = r#"{"type":"response_item","payload":{"type":"function_call","id":"a","call_id":"x","call_id":"c","name":"exec_command","arguments":{"cmd":"cargo test"}}}"#;
    let repeated_result = r#"{"type":"response_item","payload":{"type":"function_call_output","call_id":"x","call_id":"c","output":{"metadata":{"exit_code":0}}}}"#;
    let repeated_code = r#"{"type":"response_item","payload":{"type":"function_call_output","call_id":"c","output":{"metadata":{"exit_code":1,"exit_code":0}}}}"#;
    for (records, attempts, passed) in [
        (vec![first, output], 1, 1),
        (vec![repeated_call, output], 1, 0),
        (vec![first, repeated_result], 1, 0),
        (vec![first, repeated_code], 1, 0),
        (vec![first, second, output], 2, 0),
        (vec![first, output, second], 2, 0),
    ] {
        std::fs::write(&rollout, records.join("\n"))?;
        let staged = stage_session(adapter.load_session("test")?)?;
        let checks = staged.card.evidence.ok_or("no observation")?.checks;
        assert_eq!((checks.attempts, checks.passed), (attempts, passed));
        assert_eq!(
            checks
                .recent
                .iter()
                .filter(|a| a.result_seq.is_some())
                .count(),
            usize::try_from(passed)?
        );
        assert_eq!(staged.manifest.signals().tests_passed, passed == 1);
    }
    Ok(())
}

#[test]
fn codex_hidden_duplicate_identity_cannot_leave_a_successful_link() -> TestResult {
    let tmp = TempDir::new()?;
    let rollout = tmp.path().join("test.jsonl");
    let conn = Connection::open(tmp.path().join("state_7.sqlite"))?;
    conn.execute_batch("CREATE TABLE threads(id TEXT PRIMARY KEY, rollout_path TEXT)")?;
    conn.execute(
        "INSERT INTO threads VALUES ('test', ?1)",
        [rollout.to_str()],
    )?;
    drop(conn);
    let adapter = CodexAdapter::new(tmp.path().to_path_buf());
    let call = r#"{"type":"response_item","payload":{"type":"function_call","id":"a","call_id":"c","name":"exec_command","arguments":{"cmd":"cargo test"}}}"#;
    let output = r#"{"type":"response_item","payload":{"type":"function_call_output","call_id":"c","output":{"metadata":{"exit_code":0}}}}"#;
    for duplicate in [
        r#"{"type":"response_item","payload":{"type":"function_call","id":"b","call_id":"c","call_id":"x","name":"exec_command","arguments":{"cmd":"echo"}}}"#,
        r#"{"type":"response_item","payload":{"type":"function_call_output","call_id":"c","call\u005fid":"x","output":{"metadata":{"exit_code":1}}}}"#,
        r#"{"type":"response_item","payload":{"type":"function_call","call_id":"c","type":"unknown"}}"#,
        r#"{"type":"response_item","payload":{"type":"function_call","call_id":"c"},"payload":{}}"#,
        r#"{"type":"response_item","type":"ignore","payload":{"type":"function_call","call_id":"c"}}"#,
        r#"{"type":"response_item","payload":{"type":"function_call","id":null,"id":"b","name":"exec_command","arguments":{"cmd":"echo"}}}"#,
    ] {
        for records in [
            [call, duplicate, output],
            [call, output, duplicate],
            [duplicate, call, output],
        ] {
            std::fs::write(&rollout, records.join("\n"))?;
            let session = adapter.load_session("test")?;
            assert!(session.events.iter().any(|e| e.exit_code == Some(0)));
            let staged = stage_session(session)?;
            let checks = staged.card.evidence.ok_or("no observation")?.checks;
            assert_eq!((checks.attempts, checks.unknown), (1, 1), "{records:?}");
            assert_eq!(checks.recent[0].result_seq, None);
            assert!(!checks.tests_passed);
        }
    }
    // A duplicated result field with a distinct ID affects its own reply only.
    let unrelated = r#"{"type":"response_item","payload":{"type":"function_call_output","call_id":"x","output":{"metadata":{"exit_code":1,"exit_code":0}}}}"#;
    std::fs::write(&rollout, [call, unrelated, output].join("\n"))?;
    let staged = stage_session(adapter.load_session("test")?)?;
    assert!(staged.manifest.signals().tests_passed);
    Ok(())
}

#[test]
fn opencode_exit_zero_requires_consistent_terminal_state() -> TestResult {
    let tmp = TempDir::new()?;
    let db = tmp.path().join("oc.db");
    let conn = Connection::open(&db)?;
    conn.execute_batch(
        "CREATE TABLE session(id TEXT PRIMARY KEY, directory TEXT);
         CREATE TABLE message(id TEXT PRIMARY KEY, session_id TEXT, data TEXT);
         CREATE TABLE part(id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT, data TEXT);
         INSERT INTO session VALUES ('id','/work');
         INSERT INTO message VALUES ('m','id','{\"role\":\"assistant\"}');
         INSERT INTO part VALUES ('p','m','id','{}');",
    )?;
    let adapter = OpenCodeAdapter::new(db);
    for (state, passes, fails) in [
        (json!({"status":"completed","metadata":{"exit":0}}), 1, 0),
        (json!({"status":"pending","metadata":{"exit":0}}), 0, 0),
        (
            json!({"status":"running","exitCode":0,"output":"partial"}),
            0,
            0,
        ),
        (json!({"status":"error","metadata":{"exit":0}}), 0, 0),
        (json!({"status":"failed","metadata":{"exit":0}}), 0, 0),
        (json!({"metadata":{"exit":0}}), 0, 0),
        (
            json!({"status":"completed","error":"failed","metadata":{"exit":0}}),
            0,
            0,
        ),
        (
            json!({"status":"completed","exitCode":0,"metadata":{"exit":2}}),
            0,
            0,
        ),
        (json!({"status":"completed","metadata":{"exit":2}}), 0, 1),
        (json!({"status":"error","metadata":{"exit":2}}), 0, 1),
        (json!({"status":"completed"}), 0, 0),
    ] {
        let mut payload = json!({"type":"tool","tool":"bash","state":state});
        payload["state"]["input"] = json!({"command":"cargo test"});
        conn.execute("UPDATE part SET data=?1", [payload.to_string()])?;
        let staged = stage_session(adapter.load_session("id")?)?;
        let checks = staged.card.evidence.ok_or("no observation")?.checks;
        assert_eq!(
            (checks.attempts, checks.passed, checks.failed),
            (1, passes, fails),
            "{state}"
        );
        assert_eq!(
            staged.manifest.signals().tests_passed,
            passes == 1,
            "{state}"
        );
        if !matches!(
            state["status"].as_str(),
            Some("completed" | "error" | "failed")
        ) {
            assert_eq!(checks.recent[0].result_seq, None, "{state}");
        }
    }
    for (state, passes, has_result) in [
        (json!({"status":"completed"}), 1, true),
        (json!({"status":"pending"}), 0, false),
        (json!({"status":"completed","metadata":{"exit":3}}), 0, true),
    ] {
        let mut payload = json!({"type":"tool","tool":"bash","metadata":{"exit":0},"state":state});
        payload["state"]["input"] = json!({"command":"cargo test"});
        conn.execute("UPDATE part SET data=?1", [payload.to_string()])?;
        let staged = stage_session(adapter.load_session("id")?)?;
        let checks = staged.card.evidence.ok_or("no observation")?.checks;
        assert_eq!((checks.passed, checks.failed), (passes, 0), "{state}");
        assert_eq!(checks.recent[0].result_seq.is_some(), has_result, "{state}");
    }
    let repeated = r#"{"type":"tool","tool":"bash","state":{"status":"pending","status":"completed","metadata":{"exit":0},"input":{"command":"cargo test"}}}"#;
    conn.execute("UPDATE part SET data=?1", [repeated])?;
    let staged = stage_session(adapter.load_session("id")?)?;
    assert!(!staged.manifest.signals().tests_passed);
    Ok(())
}

#[test]
fn opencode_ambiguous_command_does_not_inherit_a_completed_attempt() -> TestResult {
    let tmp = TempDir::new()?;
    let db = tmp.path().join("oc.db");
    let conn = Connection::open(&db)?;
    conn.execute_batch(
        "CREATE TABLE session(id TEXT PRIMARY KEY, directory TEXT);
         CREATE TABLE message(id TEXT PRIMARY KEY, session_id TEXT, data TEXT);
         CREATE TABLE part(id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT, data TEXT);
         INSERT INTO session VALUES ('id','/work');
         INSERT INTO message VALUES ('m','id','{\"role\":\"assistant\"}');",
    )?;
    let first = r#"{"type":"tool","tool":"bash","state":{"status":"completed","metadata":{"exit":1},"input":{"command":"cargo test"}}}"#;
    let second = r#"{"type":"tool","tool":"bash","state":{"status":"completed","metadata":{"exit":0},"input":{"command":"echo","command":"cargo test"}}}"#;
    let other = r#"{"type":"tool","tool":"bash","state":{"status":"completed","metadata":{"exit":0},"input":{"command":"cargo test -p unit"}}}"#;
    conn.execute(
        "INSERT INTO part VALUES ('a','m','id',?1),('b','m','id',?2),('c','m','id',?3)",
        [first, second, other],
    )?;
    drop(conn);
    let staged = stage_session(OpenCodeAdapter::new(db).load_session("id")?)?;
    let checks = staged.card.evidence.ok_or("no observation")?.checks;
    assert_eq!((checks.failed, checks.unknown, checks.passed), (1, 1, 1));
    assert_eq!((checks.retries, checks.recoveries), (0, 0));
    assert_eq!(checks.recent[1].retry_of, None);
    assert_eq!(checks.recent[1].result_seq, None);
    Ok(())
}

#[test]
fn incomplete_and_unrelated_outputs_are_not_passes() -> TestResult {
    let c = call("c", "cargo test");
    let ok = result("r", "c", 0);
    let mut missing = ok.clone();
    missing.exit_code = None;
    let mut wrong_tool = ok.clone();
    wrong_tool.tool_name = Some("editor".into());
    let mut contradiction = ok.clone();
    contradiction.event_type = EventType::Error;
    let mut prompt = tool_event("p", "$ cargo test");
    prompt.exit_code = Some(0);
    for (name, events) in [
        ("pending", vec![c.clone()]),
        ("orphan", vec![c.clone(), result("r", "other", 0)]),
        ("no status", vec![c.clone(), missing]),
        ("other tool", vec![c.clone(), wrong_tool]),
        ("contradiction", vec![c.clone(), contradiction]),
        ("reversed", vec![ok.clone(), c.clone()]),
        ("ambiguous", vec![c.clone(), c.clone(), ok.clone()]),
        (
            "multiple replies",
            vec![c.clone(), ok.clone(), result("r2", "c", 0)],
        ),
        ("output only", vec![prompt]),
        ("masked status", vec![call("c", "cargo test || true"), ok]),
    ] {
        let staged = stage(events)?;
        assert!(!staged.manifest.signals().tests_passed, "{name}");
    }
    Ok(())
}

#[test]
fn a_completed_retry_keeps_both_attempts() -> TestResult {
    let staged = stage(vec![
        call("a", "cargo test"),
        result("r1", "a", 1),
        call("b", "cargo test"),
        result("r2", "b", 0),
        result("other", "unrelated", 7),
    ])?;
    let data = serde_json::to_value(&staged.card)?;
    let checks = &data["evidence"]["checks"];
    assert_eq!(checks["attempts"], 2);
    assert_eq!(checks["failed"], 1);
    assert_eq!(checks["passed"], 1);
    assert_eq!(checks["retries"], 1);
    assert_eq!(checks["recoveries"], 1);
    assert_eq!(checks["last_result"], "passed");
    assert!(staged.manifest.signals().tests_passed);
    Ok(())
}

#[test]
fn explicit_exit_is_required_even_when_a_client_infers_zero() -> TestResult {
    use docket_spec::{CheckBasis, CheckResult};
    for basis in [
        CheckBasis::Unknown,
        CheckBasis::ToolStatus,
        CheckBasis::OutputText,
        CheckBasis::ExitCode,
        CheckBasis::PluginExitCode,
    ] {
        let mut reply = result("r", "c", 0);
        reply.check_basis = basis;
        let staged = stage(vec![call("c", "cargo test"), reply])?;
        let observed = matches!(basis, CheckBasis::ExitCode | CheckBasis::PluginExitCode);
        assert_eq!(staged.manifest.signals().verification_ran, observed);
        assert_eq!(staged.manifest.signals().tests_passed, observed);
        let checks = staged.card.evidence.ok_or("no observation")?.checks;
        assert_eq!(checks.recent[0].basis, basis);
        assert_eq!(
            checks.recent[0].result,
            if observed {
                CheckResult::Passed
            } else {
                CheckResult::Unknown
            }
        );
    }
    Ok(())
}

#[test]
fn a_concurrent_or_different_check_is_not_a_recovery() -> TestResult {
    for history in [
        vec![
            call("a", "cargo test"),
            call("b", "cargo test"),
            result("r1", "a", 1),
            result("r2", "b", 0),
        ],
        vec![
            call("a", "cargo test"),
            result("r1", "a", 1),
            call("b", "cargo check"),
            result("r2", "b", 0),
        ],
        vec![
            call("a", "cargo test -p one"),
            result("r1", "a", 1),
            call("b", "cargo test -p two"),
            result("r2", "b", 0),
        ],
    ] {
        let staged = stage(history)?;
        let checks = staged.card.evidence.ok_or("no observation")?.checks;
        assert_eq!((checks.passed, checks.failed), (1, 1));
        assert_eq!((checks.retries, checks.recoveries), (0, 0));
        assert!(!checks.tests_passed);
    }
    Ok(())
}

#[test]
fn identical_span_ids_in_linked_sessions_never_join() -> TestResult {
    let mut left = sample_session()?;
    left.events = vec![
        call("a", "cargo test"),
        result("1", "a", 1),
        call("orphan", "cargo test -p other"),
    ];
    let mut right = sample_session()?;
    right.native_id = "other".into();
    right.raw_artifact.artifact_id = "demo:other".into();
    right.raw_artifact.raw_filename = docket_spec::SafeFilename::parse("other.json")?;
    right.events = vec![
        call("a", "cargo test"),
        result("1", "a", 0),
        result("r", "orphan", 0),
    ];
    let linked = link_sessions(left, vec![right], LinkConfidence::Exact)?;
    let tmp = TempDir::new()?;
    let staged = stage_case(
        &linked,
        &RedactionEngine::default_engine()?,
        None,
        &StageOptions::new(tmp.path(), RevisionNumber::new(1)?),
    )?;
    let checks = staged.card.evidence.ok_or("no observation")?.checks;
    assert_eq!((checks.passed, checks.failed, checks.unknown), (1, 1, 1));
    assert_eq!((checks.retries, checks.recoveries), (0, 0));
    Ok(())
}

#[test]
fn count_all_checks_but_keep_only_recent_links_without_commands() -> TestResult {
    let events = (0..35)
        .flat_map(|i| {
            let id = format!("c{i}");
            [
                call(&id, "cargo test synthetic_marker"),
                result(&format!("r{i}"), &id, i32::from(i == 0)),
            ]
        })
        .collect();
    let staged = stage(events)?;
    let evidence = staged.card.evidence.ok_or("no observation")?;
    let checks = &evidence.checks;
    assert_eq!((checks.attempts, checks.passed, checks.failed), (35, 34, 1));
    assert_eq!((checks.retries, checks.recoveries), (34, 1));
    assert_eq!(checks.recent.len(), docket_spec::RECENT_CHECK_LIMIT);
    let last = checks.recent.last().ok_or("no recent check")?;
    assert_eq!(last.call_seq.get(), 69);
    assert_eq!(last.result_seq.map(std::num::NonZeroU64::get), Some(70));
    assert_eq!(last.retry_of.map(std::num::NonZeroU64::get), Some(67));
    assert!(!serde_json::to_string(&evidence)?.contains("synthetic_marker"));
    Ok(())
}

#[test]
fn listing_building_or_hiding_the_command_in_an_array_is_not_a_test() -> TestResult {
    let mut invalid = call("c", "cargo test");
    invalid.raw_content = r#"{"input":["cargo test"]}"#.into();
    for request in [
        invalid,
        call("c", "go test -list=."),
        call("c", "go test -c"),
        call("c", "go test -run=NONE -list ."),
        call("c", "pytest --collect-only"),
        call("c", "cargo test --no-run"),
        call("c", "cargo test --help"),
        call("c", "make test -n"),
        call("c", "npm test --dry-run=true"),
    ] {
        let staged = stage(vec![request, result("r", "c", 0)])?;
        assert!(!staged.manifest.signals().tests_passed);
        assert_eq!(
            staged
                .card
                .evidence
                .ok_or("no observation")?
                .checks
                .attempts,
            0
        );
    }
    Ok(())
}

#[test]
fn legacy_native_exit_values_have_no_reliable_origin() -> TestResult {
    use docket_pipeline::CheckObserver;
    use docket_spec::OutcomeOrigin;
    let mut staged = stage(vec![call("c", "cargo test"), result("r", "c", 0)])?;
    for source in [
        "t3",
        "codex",
        "opencode",
        "gemini-cli",
        "claude",
        "zed",
        "pi",
        "hermes",
        "copilot",
        "agy",
        "acp",
        "grok",
        "example-plugin",
    ] {
        let mut observer = CheckObserver::default();
        for event in &mut staged.events {
            event.source = source.into();
            observer.observe_legacy(event);
        }
        let checks = observer.finish(OutcomeOrigin::Unknown).checks;
        assert_eq!(checks.attempts, 1);
        assert_eq!(checks.tests_passed, source == "example-plugin");
        assert_eq!(
            checks.recent[0].result_seq.map(std::num::NonZeroU64::get),
            Some(2)
        );
    }
    Ok(())
}
