use docket_index::{EvidenceRevision, IndexError, SqliteIndex};
use docket_spec::{ArtifactState, Blake3Digest, CaseId, HexDigest64, RevisionNumber};
use rusqlite::{Connection, params};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn object_map() -> String {
    serde_json::json!({
        "distilled/card.json": "b".repeat(64),
        "sanitized/events.jsonl": "c".repeat(64),
        "sanitized/blobs/synthetic.txt": "d".repeat(64)
    })
    .to_string()
}

fn synthetic_index(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(docket_index::schema::SCHEMA_SQL)?;
    db.pragma_update(None, "user_version", 3)
}

fn case(db: &Connection, id: &str, latest: u32) -> rusqlite::Result<()> {
    db.execute(
        "INSERT INTO cases (case_id, latest_revision, data_rights, sensitivity, allow_export,
            repo_id, link_confidence, outcome, title, created_at, updated_at, card_json,
            error_tags_json, sanitized_excerpt)
         VALUES (?1, ?2, 'own_open', 'normal', 0, 'synthetic/current', 'exact', 'success',
            'Synthetic', '1', '1', '{}', '[]', '')",
        params![id, latest],
    )?;
    Ok(())
}

fn revision(
    db: &Connection,
    id: &str,
    number: u32,
    state: ArtifactState,
    objects: &str,
) -> rusqlite::Result<()> {
    db.execute(
        "INSERT INTO revisions (case_id, revision, data_rights, sensitivity, allow_export,
            link_confidence, state, manifest_sha256, sanitized_objects_json, created_at, verified_at)
         VALUES (?1, ?2, 'own_open', 'normal', 0, 'exact', ?3, ?4, ?5, '1', '2')",
        params![id, number, state.as_str(), "a".repeat(64), objects],
    )?;
    Ok(())
}

#[test]
fn restored_state_without_a_verification_timestamp_does_not_authorize_a_read() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let db = Connection::open(&path)?;
    synthetic_index(&db)?;
    case(&db, "missing", 2)?;
    for rev in 1..=2 {
        revision(&db, "missing", rev, ArtifactState::RestoredVerified, "!")?;
    }
    db.execute_batch("UPDATE revisions SET verified_at = CASE WHEN revision = 2 THEN '' END")?;
    let reader = SqliteIndex::open_readonly(&path)?;
    assert_eq!(reader.evidence_revisions()?, (2, Vec::new()));
    db.execute_batch("UPDATE revisions SET verified_at = char(9,10,13,32)")?;
    assert_eq!(reader.evidence_revisions()?, (2, Vec::new()));
    Ok(())
}

fn expected(id: &str, number: u32) -> Result<EvidenceRevision, Box<dyn std::error::Error>> {
    Ok(EvidenceRevision {
        case_id: CaseId::parse(id)?,
        revision: RevisionNumber::new(number)?,
        manifest_sha256: HexDigest64::parse("sha256", "a".repeat(64))?,
        card: Blake3Digest::parse("b".repeat(64))?,
        events: Blake3Digest::parse("c".repeat(64))?,
        repo_id: Some("synthetic/current".into()),
    })
}

#[test]
fn all_verified_readable_versions_are_sorted_and_export_flags_do_not_gate_reads() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let db = Connection::open(&path)?;
    synthetic_index(&db)?;
    case(&db, "zulu", 1)?;
    revision(
        &db,
        "zulu",
        1,
        ArtifactState::RestoredVerified,
        &object_map(),
    )?;
    case(&db, "alpha", 11)?;
    for (number, state) in (1..11).zip(ArtifactState::ALL).rev() {
        let objects = if state.is_verified() {
            object_map()
        } else {
            "!".into()
        };
        revision(&db, "alpha", number, state, &objects)?;
    }
    revision(&db, "alpha", 11, ArtifactState::UploadedPrimary, "!")?;
    db.execute_batch("UPDATE cases SET data_rights = 'own_private' WHERE case_id = 'alpha'")?;
    let reader = SqliteIndex::open_readonly(&path)?;
    let (total, eligible) = reader.evidence_revisions()?;
    let wanted = (6..=10)
        .map(|number| expected("alpha", number))
        .chain(std::iter::once(expected("zulu", 1)))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!((total, eligible), (12, wanted));
    Ok(())
}

#[test]
fn restrictions_veto_the_whole_history_before_loading_objects() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let db = Connection::open(&path)?;
    synthetic_index(&db)?;
    for id in [
        "case-nda",
        "case-secret",
        "original-nda",
        "original-secret",
        "later",
        "earlier",
    ] {
        case(&db, id, 2)?;
        revision(&db, id, 1, ArtifactState::RestoredVerified, "!")?;
        revision(&db, id, 2, ArtifactState::ReplicatedSecondary, "!")?;
    }
    db.execute_batch(
        "UPDATE cases SET data_rights = 'client_nda', sensitivity = 'secret'
             WHERE case_id = 'case-nda';
         UPDATE cases SET sensitivity = 'secret' WHERE case_id = 'case-secret';
         UPDATE revisions SET original_data_rights = 'client_nda'
             WHERE case_id = 'original-nda' AND revision = 2;
         UPDATE revisions SET original_sensitivity = 'secret'
             WHERE case_id = 'original-secret' AND revision = 1;
         UPDATE revisions SET sensitivity = 'secret', state = 'distilled'
             WHERE case_id = 'later' AND revision = 2;
         UPDATE revisions SET data_rights = 'client_nda', sensitivity = 'secret', state = 'distilled'
             WHERE case_id = 'earlier' AND revision = 1;",
    )?;
    case(&db, "readable", 1)?;
    revision(&db, "readable", 1, ArtifactState::Cleaned, &object_map())?;
    let reader = SqliteIndex::open_readonly(&path)?;
    assert_eq!(
        reader.evidence_revisions()?,
        (13, vec![expected("readable", 1)?])
    );
    db.execute_batch("UPDATE cases SET sensitivity = 'secret' WHERE case_id = 'readable'")?;
    assert_eq!(reader.evidence_revisions()?, (13, vec![]));
    Ok(())
}

#[test]
fn missing_or_corrupt_required_objects_abort_the_batch_without_echoing_input() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let db = Connection::open(&path)?;
    synthetic_index(&db)?;
    for id in ["alpha", "zulu"] {
        case(&db, id, 1)?;
        revision(&db, id, 1, ArtifactState::RestoredVerified, &object_map())?;
    }
    let reader = SqliteIndex::open_readonly(&path)?;
    for json in [
        "{}".into(),
        format!("[\"{}\",\"{}\"]", "b".repeat(64), "c".repeat(64)),
        object_map().replace("sanitized/events.jsonl", "raw/events.jsonl"),
        object_map().replace("distilled/card.json", "raw/card.json"),
        object_map().replace(&"b".repeat(64), "synthetic-private-marker"),
        object_map().replace(
            "\"distilled/card.json\":",
            &format!(
                "\"distilled/card.json\":\"{}\",\"distilled/card.json\":",
                "e".repeat(64)
            ),
        ),
    ] {
        db.execute(
            "UPDATE revisions SET sanitized_objects_json = ?1 WHERE case_id = 'zulu'",
            [&json],
        )?;
        assert!(matches!(
            reader.evidence_revisions(),
            Err(IndexError::Storage(message)) if !message.contains("synthetic-private-marker")
        ));
    }
    Ok(())
}

#[test]
fn legacy_v2_evidence_reads_leave_the_database_unchanged() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let db = Connection::open(&path)?;
    synthetic_index(&db)?;
    db.execute_batch("DROP TABLE events_fts; DROP TABLE event_fts_map; PRAGMA user_version = 2;")?;
    case(&db, "legacy", 2)?;
    revision(&db, "legacy", 1, ArtifactState::Quarantined, &object_map())?;
    revision(&db, "legacy", 2, ArtifactState::Distilled, "!")?;
    drop(db);

    let before = std::fs::read(&path)?;
    let reader = SqliteIndex::open_readonly(&path)?;
    assert_eq!(
        reader.evidence_revisions()?,
        (2, vec![expected("legacy", 1)?])
    );
    drop(reader);
    assert_eq!(std::fs::read(&path)?, before);
    assert_eq!(std::fs::read_dir(dir.path())?.count(), 1);
    Ok(())
}

#[test]
fn large_revision_counts_beyond_100k_stream_without_truncation() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let db = Connection::open(&path)?;
    synthetic_index(&db)?;
    let reader = SqliteIndex::open_readonly(&path)?;
    assert_eq!(reader.evidence_revisions()?, (0, vec![]));
    case(&db, "alpha", 100_000)?;
    db.execute_batch(
        "WITH RECURSIVE numbers(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM numbers WHERE n < 100000)
         INSERT INTO revisions (case_id, revision, data_rights, sensitivity,
            link_confidence, state, manifest_sha256, created_at)
         SELECT 'alpha', n, 'own_open', 'normal', 'exact', 'distilled', 'unused', '1'
         FROM numbers",
    )?;
    assert_eq!(reader.evidence_revisions()?, (100_000, vec![]));
    case(&db, "delta", 1)?;
    revision(
        &db,
        "delta",
        1,
        ArtifactState::RestoredVerified,
        &object_map(),
    )?;
    let (total, eligible) = reader.evidence_revisions()?;
    assert_eq!(total, 100_001);
    assert_eq!(eligible, vec![expected("delta", 1)?]);

    let mut streamed = Vec::new();
    let streamed_total = reader.for_each_evidence_revision(|rev| {
        streamed.push(rev);
        Ok(())
    })?;
    assert_eq!(streamed_total, 100_001);
    assert_eq!(streamed, eligible);
    Ok(())
}

#[cfg(unix)]
#[test]
fn publication_lock_retries_brief_contention_and_try_acquire_fails_immediately() -> TestResult {
    use docket_index::PublicationLock;
    use std::time::{Duration, Instant};

    let dir = TempDir::new()?;
    let holder = PublicationLock::acquire(dir.path())?;
    assert!(PublicationLock::try_acquire(dir.path()).is_err());

    let start = Instant::now();
    std::thread::scope(|scope| -> TestResult {
        let dir_path = dir.path();
        let waiter = scope.spawn(move || PublicationLock::acquire(dir_path));
        std::thread::sleep(Duration::from_millis(45));
        drop(holder);
        let acquired = waiter.join().map_err(|_| "lock waiter panicked")??;
        drop(acquired);
        Ok(())
    })?;
    assert!(start.elapsed() < Duration::from_secs(2));
    Ok(())
}

#[cfg(unix)]
#[test]
fn an_exclusive_publication_blocks_writers_until_release() -> TestResult {
    use docket_index::IndexWriter;
    use docket_spec::{Classification, DataRights, Sensitivity};
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let writer = SqliteIndex::open(&path)?;
    let conn = Connection::open(&path)?;
    case(&conn, "locked", 1)?;
    revision(
        &conn,
        "locked",
        1,
        ArtifactState::RestoredVerified,
        &object_map(),
    )?;
    let guard = std::fs::File::open(dir.path())?;
    guard.try_lock()?;
    let update = || {
        writer.ratchet_classification(
            &CaseId::parse("locked")?,
            Classification::new(DataRights::OwnOpen, Sensitivity::Secret),
        )
    };
    assert!(update().is_err());
    let state: String = conn.query_row("SELECT sensitivity FROM cases", [], |row| row.get(0))?;
    assert_eq!(state, "normal");
    drop(guard);
    update()?;
    Ok(())
}
