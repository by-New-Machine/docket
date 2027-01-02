use std::fs;
use std::io::Write;
use std::path::PathBuf;

use docket_pipeline::hash::{blake3_digest, sha256_digest};
use docket_pipeline::{
    AdapterError, DEFAULT_MAX_DECOMPRESSED_BYTES, DEFAULT_MAX_RAW_ARTIFACT_BYTES,
    DEFAULT_MAX_ROLLOUT_STREAM_BYTES, RawAdapterEvent, RawArtifactPayload, RolloutLimits,
    SharedSqliteSnapshot, SourceSession, SpoolArtifact, SpoolWriter, StageOptions, link_sessions,
    stage_case,
};
use docket_redact::RedactionEngine;
use docket_spec::{
    Actor, CheckBasis, EventType, LinkConfidence, OutcomeOrigin, RevisionNumber, SafeFilename,
    SafeRelPath,
};
use rusqlite::Connection;
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn scale_constants_allow_64_gib_raw_while_keeping_128_mib_single_object() {
    assert_eq!(DEFAULT_MAX_DECOMPRESSED_BYTES, 128 * 1024 * 1024);
    assert_eq!(DEFAULT_MAX_RAW_ARTIFACT_BYTES, 64 * 1024 * 1024 * 1024);
    assert_eq!(DEFAULT_MAX_ROLLOUT_STREAM_BYTES, 64 * 1024 * 1024 * 1024);
}

fn assert_private_spool(spool: &SpoolArtifact) -> TestResult {
    let spool_dir = spool.dir_path();
    let dir_meta = fs::metadata(spool_dir)?;
    assert!(dir_meta.is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(dir_meta.permissions().mode() & 0o777, 0o700);
    }
    for idx in 0..spool.len() {
        let chunk_meta = fs::metadata(spool.chunk_path(idx))?;
        assert!(chunk_meta.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(chunk_meta.permissions().mode() & 0o777, 0o600);
        }
    }
    Ok(())
}

fn make_test_session(raw_artifact: RawArtifactPayload) -> SourceSession {
    SourceSession {
        source: "claude".to_owned(),
        native_id: "spool-test".to_owned(),
        title: "Spool test".to_owned(),
        cwd: None,
        repo_id: None,
        branch: None,
        base_commit: None,
        final_commit: None,
        created_at: "2026-06-01T00:00:00Z".to_owned(),
        updated_at: "2026-06-01T00:01:00Z".to_owned(),
        models: vec!["model-x".to_owned()],
        linked_native_ids: Vec::new(),
        parent_session_id: None,
        first_user_text: "hello".to_owned(),
        outcome: "success".to_owned(),
        outcome_origin: OutcomeOrigin::AdapterInferred,
        raw_artifact,
        extra_raw_artifacts: Vec::new(),
        events: vec![RawAdapterEvent {
            span_id: "ev-1".to_owned(),
            parent_span_id: None,
            ts: "2026-06-01T00:00:01Z".to_owned(),
            source: "claude".to_owned(),
            actor: Actor::User,
            event_type: EventType::Message,
            tool_name: None,
            exit_code: None,
            check_basis: CheckBasis::Unknown,
            tokens: None,
            duration_ms: None,
            raw_content: "hello spool".to_owned(),
            reasoning: None,
        }],
    }
}

#[test]
fn spool_writer_creates_private_chunks_stages_with_verified_hashes_and_cleans_up_on_drop()
-> TestResult {
    let limits = RolloutLimits {
        single_object_bytes: 64 * 1024,
        chunk_bytes: 32 * 1024,
        max_raw_bytes: 1024 * 1024,
        max_stream_bytes: 1024 * 1024,
        max_line_bytes: 64 * 1024,
        max_extracted_events_bytes: 1024 * 1024,
    };
    let mut payload = Vec::with_capacity(140 * 1024);
    for i in 0..(140 * 1024usize) {
        payload.push(u8::try_from(i % 251)?);
    }
    let mut writer = SpoolWriter::new(0, limits);
    for slice in payload.chunks(7_777) {
        writer.write_all(slice)?;
    }
    let (raw_data, whole_sha256) = writer.finish()?;
    assert_eq!(whole_sha256, sha256_digest(&payload)?);
    assert!(raw_data.is_chunked());
    assert_eq!(raw_data.chunk_count(), 5);
    assert_eq!(raw_data.total_bytes(), payload.len() as u64);

    let spool = raw_data
        .as_spool()
        .ok_or("expected RawArtifactData::Spool")?
        .clone();
    let spool_dir = spool.dir_path().to_path_buf();
    assert_private_spool(&spool)?;

    let raw_artifact = RawArtifactPayload {
        artifact_id: "spool:test".to_owned(),
        source: "claude".to_owned(),
        storage_kind: "file".to_owned(),
        source_path: PathBuf::from("/tmp/spool-test.jsonl"),
        raw_filename: SafeFilename::parse("spool_test.jsonl")?,
        raw_data: raw_data.clone(),
        raw_sha256: whole_sha256.clone(),
    };
    let entries = raw_artifact.staged_entries()?;
    assert_eq!(entries.len(), 5);
    let reassembled: Vec<u8> = entries
        .iter()
        .flat_map(|(_, b)| b.iter().copied())
        .collect();
    assert_eq!(reassembled, payload);

    let linked = link_sessions(
        make_test_session(raw_artifact),
        vec![],
        LinkConfidence::Exact,
    )?;
    let stage_root = TempDir::new()?;
    let staged = stage_case(
        &linked,
        &RedactionEngine::default_engine()?,
        None,
        &StageOptions::new(stage_root.path(), RevisionNumber::new(1)?),
    )?;
    assert_eq!(staged.manifest.artifacts()[0].raw_sha256, whole_sha256);

    let mut staged_joined = Vec::new();
    for idx in 0..5 {
        let rel = SafeRelPath::parse(format!("raw/spool_test.jsonl.part-{:04}", idx + 1))?;
        let chunk_bytes = fs::read(staged.stage_dir.join(rel.as_str()))?;
        assert_eq!(
            staged.manifest.files_sha256().get(&rel),
            Some(&sha256_digest(&chunk_bytes)?)
        );
        assert_eq!(
            staged.manifest.files_blake3().get(&rel),
            Some(&blake3_digest(&chunk_bytes)?)
        );
        assert_eq!(
            staged.manifest.files_sha256().get(&rel),
            Some(&spool.chunks_meta()[idx].sha256)
        );
        assert_eq!(
            staged.manifest.files_blake3().get(&rel),
            Some(&spool.chunks_meta()[idx].blake3)
        );
        staged_joined.extend_from_slice(&chunk_bytes);
    }
    assert_eq!(staged_joined, payload);

    drop((staged, linked, raw_data, spool));
    assert!(
        !spool_dir.exists(),
        "spool temp dir must be deleted on drop"
    );
    Ok(())
}

#[test]
fn spool_staging_detects_corrupted_chunk_file() -> TestResult {
    let limits = RolloutLimits {
        single_object_bytes: 64,
        chunk_bytes: 32,
        ..RolloutLimits::default()
    };
    let data = vec![b'a'; 100];
    let mut writer = SpoolWriter::new(data.len() as u64, limits);
    writer.write_all(&data)?;
    let (raw_data, raw_sha256) = writer.finish()?;
    let spool = raw_data.as_spool().ok_or("expected spool")?.clone();

    // Tamper with part-0001 on disk after spooling completed.
    let mut tampered = fs::read(spool.chunk_path(0))?;
    tampered[0] = b'z';
    fs::write(spool.chunk_path(0), &tampered)?;

    let session = SourceSession {
        source: "claude".to_owned(),
        native_id: "tampered".to_owned(),
        title: "tampered".to_owned(),
        cwd: None,
        repo_id: None,
        branch: None,
        base_commit: None,
        final_commit: None,
        created_at: String::new(),
        updated_at: String::new(),
        models: Vec::new(),
        linked_native_ids: Vec::new(),
        parent_session_id: None,
        first_user_text: String::new(),
        outcome: "success".to_owned(),
        outcome_origin: OutcomeOrigin::AdapterInferred,
        raw_artifact: RawArtifactPayload {
            artifact_id: "spool:tampered".to_owned(),
            source: "claude".to_owned(),
            storage_kind: "file".to_owned(),
            source_path: PathBuf::from("/tmp/tampered.jsonl"),
            raw_filename: SafeFilename::parse("tampered.jsonl")?,
            raw_data,
            raw_sha256,
        },
        extra_raw_artifacts: Vec::new(),
        events: Vec::new(),
    };
    let linked = link_sessions(session, vec![], LinkConfidence::Exact)?;
    let stage_root = TempDir::new()?;
    let err = stage_case(
        &linked,
        &RedactionEngine::default_engine()?,
        None,
        &StageOptions::new(stage_root.path(), RevisionNumber::new(1)?),
    )
    .err()
    .ok_or("expected integrity mismatch error")?;
    assert!(matches!(err, AdapterError::SourceIo(ref msg) if msg.contains("integrity mismatch")));
    Ok(())
}

#[test]
fn shared_sqlite_snapshot_isolates_from_subsequent_writes_and_checks_large_idle_stamp() -> TestResult
{
    let dir = TempDir::new()?;
    let db_path = dir.path().join("state.sqlite");
    let conn = Connection::open(&db_path)?;
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)", [])?;
    conn.execute("INSERT INTO items VALUES (1, 'before')", [])?;
    drop(conn);

    // Normal temp snapshot path stays pinned to initial snapshot after live mutations.
    let snap = SharedSqliteSnapshot::open(&db_path, 1024 * 1024)?;
    let live = Connection::open(&db_path)?;
    live.execute("UPDATE items SET val = 'after' WHERE id = 1", [])?;
    live.execute("INSERT INTO items VALUES (2, 'new')", [])?;
    drop(live);

    let count: i64 =
        snap.with_conn(|c| Ok(c.query_row("SELECT COUNT(*) FROM items", [], |r| r.get(0))?))?;
    let val: String = snap
        .with_conn(|c| Ok(c.query_row("SELECT val FROM items WHERE id = 1", [], |r| r.get(0))?))?;
    assert_eq!(count, 1);
    assert_eq!(val, "before");
    drop(snap);

    // Large IdleClean path detects live file mutation and refuses torn read.
    let large_snap = SharedSqliteSnapshot::open(&db_path, 1)?;
    let count_ok: i64 = large_snap
        .with_conn(|c| Ok(c.query_row("SELECT COUNT(*) FROM items", [], |r| r.get(0))?))?;
    assert_eq!(count_ok, 2);
    let live2 = Connection::open(&db_path)?;
    live2.execute("INSERT INTO items VALUES (3, 'mutated')", [])?;
    drop(live2);
    let err = large_snap
        .with_conn(|c| Ok(c.query_row("SELECT COUNT(*) FROM items", [], |r| r.get::<_, i64>(0))?))
        .err()
        .ok_or("expected torn snapshot detection")?;
    assert!(matches!(err, AdapterError::SourceIo(ref msg) if msg.contains("torn snapshot")));
    Ok(())
}

#[test]
fn spool_writer_spools_on_first_write_when_hint_exceeds_limit() -> TestResult {
    let limits = RolloutLimits {
        single_object_bytes: 64,
        chunk_bytes: 32,
        max_raw_bytes: 1024,
        ..RolloutLimits::default()
    };
    let mut writer = SpoolWriter::new(128, limits);
    writer.write_all(b"small-first-write")?;
    let (raw_data, _) = writer.finish()?;
    assert!(
        raw_data.is_chunked(),
        "hint > single_object_bytes must spool on first write without buffering in RAM"
    );
    assert_eq!(raw_data.read_all_bytes()?, b"small-first-write");
    Ok(())
}
