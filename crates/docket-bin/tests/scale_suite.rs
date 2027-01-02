use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::{SecondsFormat, Utc};
use docket_adapters::ClaudeAdapter;
use docket_index::{
    DistilledRevisionWrite, IndexedEventInput, MAX_INDEXED_EVENTS_PER_CASE, SqliteIndex,
    build_sanitized_excerpt,
};
use docket_pipeline::hash::sha256_digest;
use docket_pipeline::{
    RawArtifactData, RolloutLimits, SourceAdapter, StageOptions, link_sessions, stage_case,
};
use docket_redact::RedactionEngine;
use docket_spec::{DataRights, LinkConfidence, RevisionNumber, Sensitivity};
use rusqlite::Connection;
use serde_json::{Value, json};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type TestValue<T> = Result<T, Box<dyn std::error::Error>>;

struct ScaleFixture(TempDir);

impl ScaleFixture {
    fn new() -> TestValue<Self> {
        Ok(Self(TempDir::new()?))
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.path().join(rel)
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_docket"));
        command
            .current_dir(self.0.path())
            .env("HOME", self.0.path())
            .env("USERPROFILE", self.0.path())
            .env("LOCALAPPDATA", self.0.path().join("AppData").join("Local"))
            .env_remove("XDG_DATA_HOME")
            .env_remove("DOCKET_HOME")
            .env_remove("DOCKET_VAULT_DIR")
            .env_remove("TRACEVAULT_HOME")
            .env_remove("CASE_VAULT_HOME")
            .env_remove("PI_CODING_AGENT_SESSION_DIR")
            .env_remove("PI_CODING_AGENT_DIR")
            .env_remove("HERMES_HOME")
            .env_remove("DOCKET_COPILOT_DIR")
            .env_remove("DOCKET_AGY_DIR")
            .env_remove("DOCKET_ACP_DIR")
            .env_remove("DOCKET_GROK_DIR")
            .env("PATH", self.0.path())
            .args(["--vault-home", "home"]);
        command
    }

    fn run(&self, args: &[&str], expected_code: i32) -> TestValue<String> {
        let out = self.command().args(args).output()?;
        let stderr = String::from_utf8(out.stderr)?;
        assert_eq!(out.status.code(), Some(expected_code), "{args:?} {stderr}");
        if expected_code != 0 {
            return Ok(stderr);
        }
        Ok(String::from_utf8(out.stdout)?)
    }

    fn json(&self, args: &[&str]) -> TestValue<Value> {
        let mut full = Vec::with_capacity(args.len() + 1);
        full.push("--json");
        full.extend_from_slice(args);
        let text = self.run(&full, 0)?;
        Ok(serde_json::from_str(&text)?)
    }
}

fn write_claude_session(
    dir: &Path,
    name: &str,
    cwd: &Path,
    timestamp: &str,
    body: &str,
) -> TestResult {
    let rec = json!({
        "type": "user",
        "uuid": format!("u-{name}"),
        "cwd": cwd.display().to_string(),
        "timestamp": timestamp,
        "message": {
            "role": "user",
            "content": body
        }
    });
    fs::write(dir.join(format!("{name}.jsonl")), format!("{rec}\n"))?;
    Ok(())
}

#[test]
fn batched_index_rebuild_multi_batch_preserves_vault_only_orphans_and_sync_idempotency()
-> TestResult {
    // 270 > REBUILD_BATCH_SIZE (256), exercising multi-batch rebuild, 32-case improve batching,
    // and vault_only purges while staying well within Windows CI FlushFileBuffers budgets.
    const OPEN_COUNT: usize = 220;
    const NDA_COUNT: usize = 50;
    const TOTAL_CASES: usize = OPEN_COUNT + NDA_COUNT;

    let fx = ScaleFixture::new()?;
    fx.run(&["init"], 0)?;

    let open_cwd = fx.path("repos/open-work");
    let nda_cwd = fx.path("repos/client-nda-work");
    fs::create_dir_all(&open_cwd)?;
    fs::create_dir_all(&nda_cwd)?;
    fs::write(
        fx.path("home/policy.toml"),
        r#"schema_version = "0.2"
data_rights = "own_open"

[[path_rules]]
pattern = "~/repos/client-nda-work/**"
data_rights = "client_nda"
"#,
    )?;

    let claude_open = fx.path("claude/open-proj");
    let claude_nda = fx.path("claude/nda-proj");
    fs::create_dir_all(&claude_open)?;
    fs::create_dir_all(&claude_nda)?;

    for idx in 0..OPEN_COUNT {
        let ts = format!("2026-12-03T10:{:02}:{:02}Z", idx / 60, idx % 60);
        write_claude_session(
            &claude_open,
            &format!("open-{idx:04}"),
            &open_cwd,
            &ts,
            &format!("scale open task {idx}"),
        )?;
    }
    for idx in 0..NDA_COUNT {
        let ts = format!("2026-12-03T18:{:02}:{:02}Z", idx / 60, idx % 60);
        write_claude_session(
            &claude_nda,
            &format!("nda-{idx:04}"),
            &nda_cwd,
            &ts,
            &format!("NDA_SCALE_MARKER_500 secret {idx}"),
        )?;
    }

    // Single sync pass exercises Claude prepare_batch(), keyset watermarks, and bounded-concurrency backup.
    let synced = fx.json(&[
        "sync",
        "--source",
        "claude",
        "--claude-dir",
        "claude",
        "--upload",
        "--purge-staging",
    ])?;
    assert_eq!(synced["discovered"], TOTAL_CASES);
    assert_eq!(synced["collected"], TOTAL_CASES);
    assert_eq!(synced["uploaded"], TOTAL_CASES);
    assert_eq!(synced["purged"], TOTAL_CASES);

    // Grab one indexed open case ID and one vault_only case ID for cache & orphan checks.
    let listed = fx.json(&["list", "--limit", "300"])?;
    let rows = listed.as_array().ok_or("expected list array")?;
    assert_eq!(rows.len(), TOTAL_CASES);
    let open_case_id = rows
        .iter()
        .find(|row| row["data_rights"] == "own_open")
        .and_then(|row| row["case_id"].as_str())
        .ok_or("missing own_open case")?
        .to_owned();
    let nda_case_id = rows
        .iter()
        .find(|row| row["data_rights"] == "client_nda")
        .and_then(|row| row["case_id"].as_str())
        .ok_or("missing client_nda case")?
        .to_owned();

    // Verify O(staging) orphan detection on the multi-batch archive without leaking private case IDs.
    let unknown_orphan = "2026-12-03_claude_deadbeef";
    let unknown_orphan_dir = fx.path(&format!("home/staging/cases/{unknown_orphan}/rev-1"));
    let unindexed_rev_dir = fx.path(&format!("home/staging/cases/{open_case_id}/rev-99"));
    fs::create_dir_all(&unknown_orphan_dir)?;
    fs::create_dir_all(&unindexed_rev_dir)?;

    let doctor_fail = fx.command().args(["--json", "doctor"]).output()?;
    assert_eq!(doctor_fail.status.code(), Some(1));
    let doctor_stdout = String::from_utf8(doctor_fail.stdout)?;
    assert!(!doctor_stdout.contains(unknown_orphan));
    let doctor_json: Value = serde_json::from_str(&doctor_stdout)?;
    let orphan_check = doctor_json["checks"]
        .as_array()
        .and_then(|arr| arr.iter().find(|c| c["name"] == "staging_orphans"))
        .ok_or("missing staging_orphans check")?;
    assert_eq!(orphan_check["status"], "fail");
    assert!(
        orphan_check["detail"]
            .as_str()
            .is_some_and(|d| d.starts_with("2 orphaned")),
        "{orphan_check}"
    );

    fs::remove_dir_all(fx.path(&format!("home/staging/cases/{unknown_orphan}")))?;
    fs::remove_dir_all(fx.path(&format!("home/staging/cases/{open_case_id}")))?;
    let doctor_ok = fx.json(&["doctor"])?;
    assert_eq!(doctor_ok["healthy"], true, "{doctor_ok}");

    // Seed a cache entry for a vault_only case to verify post-publish SecureCache purge.
    let nda_cache_dir = fx.path(&format!("home/cache/{nda_case_id}/rev-1/distilled"));
    fs::create_dir_all(&nda_cache_dir)?;
    fs::write(nda_cache_dir.join("card.json"), b"{}")?;

    // Destroy index.sqlite and move raw.agekey offline, then rebuild across multiple 256-case batches.
    for name in [
        "home/index.sqlite",
        "home/index.sqlite-wal",
        "home/index.sqlite-shm",
    ] {
        let p = fx.path(name);
        if p.exists() {
            fs::remove_file(p)?;
        }
    }
    fs::rename(
        fx.path("home/keys/raw.agekey"),
        fx.path("offline-raw.agekey"),
    )?;

    let rebuilt = fx.json(&["index", "rebuild", "--apply"])?;
    assert_eq!(rebuilt["applied"], true);
    assert_eq!(rebuilt["cases"], TOTAL_CASES);
    assert_eq!(rebuilt["revisions"], TOTAL_CASES);
    assert_eq!(rebuilt["verified_revisions"], TOTAL_CASES);
    assert_eq!(rebuilt["unverified_revisions"], 0);
    assert_eq!(rebuilt["vault_only_cases"], NDA_COUNT);

    // Post-publish keyset purge must have removed the vault_only cache directory.
    assert!(!fx.path(&format!("home/cache/{nda_case_id}")).exists());

    // Rebuilt standalone SQLite file must never contain vault_only text.
    let db_bytes = fs::read(fx.path("home/index.sqlite"))?;
    let marker = b"NDA_SCALE_MARKER_500";
    assert!(
        !db_bytes.windows(marker.len()).any(|w| w == marker),
        "rebuilt index leaked vault_only text"
    );

    // Re-running incremental sync after rebuild must remain completely idempotent.
    fs::rename(
        fx.path("offline-raw.agekey"),
        fx.path("home/keys/raw.agekey"),
    )?;
    let resync = fx.json(&["sync", "--source", "claude", "--claude-dir", "claude"])?;
    assert_eq!(resync["discovered"], TOTAL_CASES);
    assert_eq!(resync["collected"], 0);
    assert_eq!(resync["skipped"], TOTAL_CASES);

    // Streaming improve waste and skill-coverage must authorize all 220 open cases cleanly.
    let waste = fx.json(&["improve", "waste"])?;
    assert_eq!(waste["total_cases"], OPEN_COUNT);
    assert_eq!(waste["analyzed_cases"], OPEN_COUNT);
    let skills = fx.json(&["improve", "skill-coverage"])?;
    assert_eq!(skills["total_cases"], OPEN_COUNT);
    assert_eq!(skills["analyzed_cases"], OPEN_COUNT);

    Ok(())
}

fn stage_spooled_claude_case(fx: &ScaleFixture) -> TestValue<(String, PathBuf, usize)> {
    let claude_proj = fx.path("claude/spooled-proj");
    fs::create_dir_all(&claude_proj)?;
    let session_file = claude_proj.join("spooled-big.jsonl");
    let mut writer = fs::File::create(&session_file)?;
    for idx in 0..48usize {
        let role = if idx % 2 == 0 { "user" } else { "assistant" };
        let rec = json!({
            "uuid": format!("u-{idx}"),
            "cwd": "/tmp/spooled-repo",
            "gitBranch": "main",
            "timestamp": format!("2026-12-03T12:{:02}:{:02}Z", idx / 60, idx % 60),
            "message": {
                "role": role,
                "model": "claude-sonnet-4",
                "content": format!("chunked-event-{idx}-{}", "a".repeat(1_800))
            }
        });
        writeln!(writer, "{rec}")?;
    }
    writer.flush()?;

    // Use tight RolloutLimits so the adapter genuinely spools multi-chunk raw parts to disk.
    let limits = RolloutLimits {
        single_object_bytes: 32 * 1024,
        chunk_bytes: 16 * 1024,
        max_raw_bytes: 1024 * 1024,
        max_stream_bytes: 1024 * 1024,
        max_line_bytes: 64 * 1024,
        max_extracted_events_bytes: 2 * 1024 * 1024,
    };
    let adapter = ClaudeAdapter::new(fx.path("claude")).with_rollout_limits(limits);
    let session = adapter.load_session("spooled-big")?;
    assert!(session.raw_artifact.raw_data.is_chunked());
    let chunk_count = session.raw_artifact.chunk_count();
    assert!(chunk_count >= 4, "expected >= 4 chunks, got {chunk_count}");
    assert!(matches!(
        session.raw_artifact.raw_data,
        RawArtifactData::Spool(_)
    ));

    let linked = link_sessions(session, vec![], LinkConfidence::Exact)?;
    let case_id = linked.case_id.clone();
    let redactor = RedactionEngine::new(&[])?;
    let staging_root = fx.path("home/staging");
    let mut options = StageOptions::new(&staging_root, RevisionNumber::new(1)?);
    options.cli_data_rights = Some(DataRights::OwnOpen);
    options.cli_sensitivity = Some(Sensitivity::Normal);
    let staged = stage_case(&linked, &redactor, None, &options)?;
    assert!(
        staged
            .manifest
            .files_blake3()
            .keys()
            .filter(|rel| rel.as_str().contains(".part-"))
            .count()
            >= 4
    );

    let now = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let manifest_bytes = fs::read(staged.stage_dir.join("manifest.json"))?;
    let manifest_sha256 = sha256_digest(&manifest_bytes)?;
    let indexed_events: Vec<IndexedEventInput> = staged
        .events
        .iter()
        .take(MAX_INDEXED_EVENTS_PER_CASE)
        .map(IndexedEventInput::from)
        .collect();
    let index = SqliteIndex::open(&fx.path("home/index.sqlite"))?;
    index.record_distilled_revision_with_events(
        &DistilledRevisionWrite {
            manifest: staged.manifest.clone(),
            manifest_sha256,
            card: staged.card.clone(),
            sanitized_excerpt: build_sanitized_excerpt(&staged.events),
            created_at: now.clone(),
            updated_at: now,
        },
        &indexed_events,
    )?;
    Ok((case_id.as_str().to_owned(), staged.stage_dir, chunk_count))
}

#[test]
fn multi_chunk_spooled_session_end_to_end() -> TestResult {
    let fx = ScaleFixture::new()?;
    fx.run(&["init"], 0)?;
    let (case_id, stage_dir, chunk_count) = stage_spooled_claude_case(&fx)?;

    // 1. Upload-and-verify all multi-chunk raw parts + sanitized objects + purge staging.
    let uploaded = fx.json(&["upload-and-verify", &case_id, "--purge-staging"])?;
    assert!(
        uploaded["verified_objects"].as_u64().unwrap_or(0) >= (chunk_count as u64) + 2,
        "{uploaded}"
    );
    assert!(!stage_dir.exists());

    // 2. Scrub both key domains against the multi-chunk manifest.
    let scrubbed = fx.json(&["scrub", &case_id])?;
    assert_eq!(scrubbed["ok"], true);
    assert!(scrubbed["verified_objects"].as_u64().unwrap_or(0) >= (chunk_count as u64) + 2);

    // 3. Replicate all encrypted chunks, refs, and proofs to a secondary vault.
    let replica = fx.path("replica-vault");
    let replicated = fx.json(&[
        "replicate",
        &case_id,
        "--secondary-dir",
        &replica.to_string_lossy(),
    ])?;
    assert_eq!(replicated["state"], "replicated_secondary");

    // 4. Rebuild index.sqlite from CAS with raw.agekey offline.
    fs::rename(
        fx.path("home/keys/raw.agekey"),
        fx.path("offline-raw.agekey"),
    )?;
    for name in [
        "home/index.sqlite",
        "home/index.sqlite-wal",
        "home/index.sqlite-shm",
    ] {
        let p = fx.path(name);
        if p.exists() {
            fs::remove_file(p)?;
        }
    }
    let rebuilt = fx.json(&["index", "rebuild", "--apply"])?;
    assert_eq!(rebuilt["cases"], 1);
    assert_eq!(rebuilt["verified_revisions"], 1);
    assert_eq!(rebuilt["unverified_revisions"], 0);

    // 5. Export the rebuilt multi-chunk case cleanly.
    let export_out = fx.path("spooled-export.jsonl");
    let exported = fx.json(&[
        "export",
        "--format",
        "atif-v2-jsonl",
        "--case-id",
        &case_id,
        "--allow-rights",
        "own-open",
        "--allow-export",
        "--output",
        &export_out.to_string_lossy(),
    ])?;
    assert_eq!(exported["exported_cases"], 1);
    assert_eq!(exported["skipped_cases"], 0);
    let export_text = fs::read_to_string(&export_out)?;
    assert!(export_text.contains(&case_id));
    Ok(())
}

#[test]
fn sync_batch_sqlite_snapshot_and_explicit_missing_vault_dir_status_error() -> TestResult {
    let fx = ScaleFixture::new()?;
    fx.run(&["init"], 0)?;

    // Build an OpenCode SQLite database with multiple sessions to exercise prepare_batch().
    let oc_db = fx.path("opencode.db");
    let conn = Connection::open(&oc_db)?;
    conn.execute_batch(
        "CREATE TABLE session (id TEXT PRIMARY KEY, project_id TEXT, directory TEXT, title TEXT, model TEXT, time_created INTEGER, time_updated INTEGER);
         CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, data TEXT);
         CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT, time_created INTEGER, data TEXT);",
    )?;
    for idx in 0..12i64 {
        let sid = format!("oc-batch-{idx:02}");
        let ts = 1_764_756_000 + idx * 60;
        conn.execute(
            "INSERT INTO session VALUES (?1, 'proj', '/tmp/proj', ?2, 'm1', ?3, ?4)",
            rusqlite::params![sid, format!("Batch session {idx}"), ts, ts + 5],
        )?;
        conn.execute(
            "INSERT INTO message VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![
                format!("m-{idx}"),
                sid,
                ts + 1,
                r#"{"role":"user","modelID":"m1"}"#
            ],
        )?;
        conn.execute(
            "INSERT INTO part VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                format!("p-{idx}"),
                format!("m-{idx}"),
                sid,
                ts + 2,
                format!(r#"{{"type":"text","text":"batch payload {idx}"}}"#)
            ],
        )?;
    }
    drop(conn);

    let oc_arg = oc_db.to_string_lossy().into_owned();
    let first = fx.json(&[
        "sync",
        "--source",
        "opencode",
        "--opencode-db",
        &oc_arg,
        "--upload",
        "--purge-staging",
    ])?;
    assert_eq!(first["discovered"], 12);
    assert_eq!(first["collected"], 12);
    assert_eq!(first["uploaded"], 12);
    assert_eq!(first["purged"], 12);

    let second = fx.json(&["sync", "--source", "opencode", "--opencode-db", &oc_arg])?;
    assert_eq!(second["discovered"], 12);
    assert_eq!(second["collected"], 0);
    assert_eq!(second["skipped"], 12);

    // Explicit missing --vault-dir must fail `status --json` instead of returning vault_meta: null.
    let missing_dir = fx.path("does-not-exist-vault");
    let err_flag = fx.run(
        &[
            "--vault-dir",
            &missing_dir.to_string_lossy(),
            "--json",
            "status",
        ],
        1,
    )?;
    assert_ne!(err_flag, "");

    // Explicit missing DOCKET_VAULT_DIR env must also fail `status --json`.
    let env_out = fx
        .command()
        .env("DOCKET_VAULT_DIR", &missing_dir)
        .args(["--json", "status"])
        .output()?;
    assert_eq!(env_out.status.code(), Some(1));

    // Meanwhile, an uninitialized default home (no explicit --vault-dir, no vault dir) still returns null.
    let uninit = ScaleFixture::new()?;
    SqliteIndex::open(&uninit.path("home/index.sqlite"))?;
    let status = uninit.json(&["status"])?;
    assert!(status["vault_meta"].is_null());

    Ok(())
}

#[test]
fn export_streams_training_reviews_larger_than_4_mib() -> TestResult {
    let fx = ScaleFixture::new()?;
    fx.run(&["init"], 0)?;
    fs::write(
        fx.path("home/policy.toml"),
        "schema_version = \"0.2\"\ndata_rights = \"own_open\"\nallow_export = true\n",
    )?;

    let claude_dir = fx.path("claude/proj");
    fs::create_dir_all(&claude_dir)?;
    write_claude_session(
        &claude_dir,
        "stream-reviews",
        &fx.path("repo"),
        "2026-12-03T10:00:00Z",
        "streaming training review export test",
    )?;
    let synced = fx.json(&[
        "sync",
        "--source",
        "claude",
        "--claude-dir",
        "claude",
        "--upload",
        "--purge-staging",
    ])?;
    assert_eq!(synced["uploaded"], 1);

    let listed = fx.json(&["list", "--limit", "10"])?;
    let case_id = listed
        .as_array()
        .and_then(|rows| rows.first())
        .and_then(|row| row["case_id"].as_str())
        .ok_or("missing synced case")?
        .to_owned();
    let conn = Connection::open(fx.path("home/index.sqlite"))?;
    let manifest_sha: String = conn.query_row(
        "SELECT manifest_sha256 FROM revisions WHERE case_id = ?1 AND revision = 1",
        [case_id.as_str()],
        |row| row.get(0),
    )?;
    drop(conn);

    // Write > 4 MiB (~22,000 lines) of private 0600 training-review JSONL, placing the matching
    // record at the very end to prove full streaming parse + streaming BLAKE3 re-hash.
    let reviews_path = fx.path("large-training-reviews.jsonl");
    let mut opts = fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut writer = std::io::BufWriter::new(opts.open(&reviews_path)?);
    let dummy_sha = "a".repeat(64);
    for idx in 0..22_000_u32 {
        writeln!(
            writer,
            r#"{{"case_id":"2026-12-03_t3_{idx:08x}","revision":1,"manifest_sha256":"{dummy_sha}","training_eligibility":"approved","provider":"openai","terms_reference":"tos/enterprise-2026:v1"}}"#
        )?;
    }
    writeln!(
        writer,
        r#"{{"case_id":"{case_id}","revision":1,"manifest_sha256":"{manifest_sha}","training_eligibility":"approved","provider":"openai","terms_reference":"tos/enterprise-2026:v1"}}"#
    )?;
    writer.flush()?;
    drop(writer);

    let reviews_len = fs::metadata(&reviews_path)?.len();
    assert!(
        reviews_len > 4 * 1024 * 1024,
        "expected > 4 MiB reviews file, got {reviews_len}"
    );

    let export_out = fx.path("sft-reviewed.jsonl");
    let exported = fx.json(&[
        "export",
        "--format",
        "sft",
        "--output",
        &export_out.to_string_lossy(),
        "--allow-rights",
        "own-open",
        "--case-id",
        &case_id,
        "--training-reviews",
        &reviews_path.to_string_lossy(),
    ])?;
    assert_eq!(exported["exported_cases"], 1);
    assert_eq!(exported["skipped_unapproved"], 0);
    let row: Value = serde_json::from_slice(&fs::read(&export_out)?)?;
    assert_eq!(row["provenance"]["training_eligibility"], "approved");
    assert_eq!(row["provenance"]["provider"], "openai");
    Ok(())
}
