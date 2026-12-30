use std::collections::BTreeMap;
use std::fs;
use std::num::NonZeroU64;

use docket_index::{
    EventSearchQuery, IndexError, IndexReader, IndexWriter, IndexedEventInput,
    MAX_INDEXED_EVENT_BYTES_PER_CASE, MAX_INDEXED_EVENT_CHARS, MAX_INDEXED_EVENTS_PER_CASE,
    MigrationState, SqliteIndex,
};
use docket_spec::{
    Actor, ArtifactState, Blake3Digest, CaseId, CaseManifest, CaseManifestInit, Classification,
    DataRights, EventType, LinkConfidence, ManifestArtifactEntry, RestoreProof, RevisionNumber,
    SafeRelPath, SecondaryReplicationProof, Sensitivity, SnapshotId, TransitionGuards,
};
use rusqlite::Connection;
use tempfile::TempDir;

use super::{TestResult, sample_write};

const GUARDS: TransitionGuards = TransitionGuards {
    link_confidence: LinkConfidence::Exact,
    restore_verified: true,
    replicated_secondary: true,
    native_delete_supported: true,
};

fn insert(index: &SqliteIndex, id: &CaseId, rev: u32) -> TestResult {
    let mut write = sample_write(
        id.as_str(),
        rev,
        DataRights::OwnPrivate,
        Sensitivity::Normal,
        "verification",
        &[],
    )?;
    let mut init: CaseManifestInit =
        serde_json::from_value(serde_json::to_value(&write.manifest)?)?;
    init.artifacts.push(ManifestArtifactEntry {
        artifact_id: "artifact".into(),
        source: "t3".into(),
        storage_kind: "file".into(),
        source_path: "file.json".into(),
        raw_sha256: write.manifest_sha256.clone(),
        size_bytes: 123,
    });
    write.manifest = CaseManifest::new(init)?;
    index.record_distilled_revision(&write)?;
    Ok(())
}

#[test]
fn verification_commits_objects_both_transitions_artifacts_and_metadata_together() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let writer = SqliteIndex::open(&path)?;
    let reader = SqliteIndex::open_readonly(&path)?;
    let id = CaseId::parse("atomic")?;
    let rev = RevisionNumber::new(1)?;
    insert(&writer, &id, rev.get())?;
    let db = Connection::open(&path)?;
    db.execute_batch(
        "CREATE TABLE history(state TEXT);
         CREATE TRIGGER history AFTER UPDATE OF state ON revisions
         BEGIN INSERT INTO history VALUES(NEW.state); END;
         CREATE TRIGGER fault BEFORE UPDATE OF snapshot_id ON revisions
         BEGIN SELECT RAISE(ABORT, 'metadata fault'); END;",
    )?;
    let snapshot = SnapshotId::parse("1234abcd")?;
    let when = "2026-12-20T12:00:00Z";
    let objects = BTreeMap::from([(
        SafeRelPath::parse("sanitized/events")?,
        Blake3Digest::parse("a".repeat(64))?,
    )]);
    let proof = RestoreProof::new(id.clone(), rev, snapshot.clone(), 1)?;
    let complete =
        |index: &SqliteIndex| index.complete_primary_verification(&id, rev, &objects, &proof, when);
    let initial = reader.get_revision(&id, None)?.ok_or("missing revision")?;
    let artifacts = reader.list_artifacts(&id, rev)?;
    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0].state, ArtifactState::Distilled);
    assert!(
        matches!(complete(&writer), Err(IndexError::Storage(message)) if message.contains("metadata fault"))
    );
    assert_eq!(reader.get_revision(&id, None)?.as_ref(), Some(&initial));
    assert_eq!(reader.list_artifacts(&id, rev)?, artifacts);
    assert_eq!(
        reader
            .get_case(&id)?
            .ok_or("missing case")?
            .latest_verified_revision,
        None
    );
    db.execute_batch("DROP TRIGGER fault")?;
    complete(&writer)?;
    complete(&writer)?;
    let states = db
        .prepare("SELECT state FROM history ORDER BY rowid")?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(states, ["uploaded_primary", "restored_verified"]);
    let record = reader.get_revision(&id, None)?.ok_or("missing revision")?;
    assert_eq!(record.state, ArtifactState::RestoredVerified);
    assert_eq!(record.sanitized_objects, objects);
    assert_eq!(record.verified_at.as_deref(), Some(when));
    assert_eq!(record.snapshot_id, Some(snapshot));
    let case = reader.get_case(&id)?.ok_or("missing case")?;
    assert_eq!(case.state, record.state);
    assert_eq!(case.latest_verified_revision, Some(1));
    assert_eq!(reader.list_artifacts(&id, rev)?[0].state, record.state);
    assert_eq!(reader.stats()?.verified_revisions, 1);
    Ok(())
}

#[test]
fn older_verification_does_not_replace_newer_verified_or_latest_distilled_revision() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let index = SqliteIndex::open(&path)?;
    let id = CaseId::parse("latest")?;
    let first = RevisionNumber::new(1)?;
    let second = RevisionNumber::new(2)?;
    for rev in 1..=2 {
        insert(&index, &id, rev)?;
    }
    let snapshot = SnapshotId::parse("0123abcd")?;
    let objects = BTreeMap::new();
    let complete = |rev| -> Result<(), IndexError> {
        let proof = RestoreProof::new(id.clone(), rev, snapshot.clone(), 1)?;
        index.complete_primary_verification(&id, rev, &objects, &proof, "verified")
    };
    let current = || {
        index
            .get_case(&id)?
            .ok_or_else(|| IndexError::NotFound(id.to_string()))
    };
    index.transition_revision_state(&id, second, ArtifactState::UploadedPrimary, GUARDS)?;
    assert_eq!(current()?.latest_verified_revision, None);
    assert!(matches!(
        index.transition_revision_state(&id, second, ArtifactState::RestoredVerified, GUARDS),
        Err(IndexError::Spec(
            docket_spec::SpecError::MissingProof { .. }
        ))
    ));
    complete(second)?;
    assert_eq!(current()?.latest_verified_revision, Some(2));
    assert!(matches!(
        index.transition_revision_state(&id, second, ArtifactState::ReplicatedSecondary, GUARDS),
        Err(IndexError::Spec(
            docket_spec::SpecError::MissingProof { .. }
        ))
    ));
    let sec_proof = SecondaryReplicationProof::new(id.clone(), second, "primary", "secondary", 1)?;
    index.complete_secondary_replication(&id, second, &sec_proof)?;
    complete(second)?;
    assert_eq!(current()?.state, ArtifactState::ReplicatedSecondary);
    insert(&index, &id, 3)?;
    index.transition_revision_state(&id, first, ArtifactState::UploadedPrimary, GUARDS)?;
    complete(first)?;
    assert_eq!(current()?.latest_verified_revision, Some(2));
    assert_eq!(current()?.state, ArtifactState::Distilled);
    assert_eq!(current()?.latest_revision.get(), 3);
    assert_eq!(
        index
            .get_revision(&id, Some(first))?
            .ok_or("missing first")?
            .state,
        ArtifactState::RestoredVerified
    );
    index.transition_revision_state(&id, second, ArtifactState::CleanupEligible, GUARDS)?;
    assert!(matches!(complete(second), Err(IndexError::Spec(_))));
    assert_eq!(
        index.get_revision_state(&id, second)?,
        Some(ArtifactState::CleanupEligible)
    );
    assert!(matches!(
        complete(RevisionNumber::new(4)?),
        Err(IndexError::NotFound(_))
    ));
    Ok(())
}

#[test]
fn verification_cannot_publish_raw_object_paths() -> TestResult {
    let dir = TempDir::new()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let id = CaseId::parse("paths")?;
    let rev = RevisionNumber::new(1)?;
    insert(&index, &id, 1)?;
    let initial = index.get_revision(&id, None)?;
    let objects = BTreeMap::from([(
        SafeRelPath::parse("raw/archive")?,
        Blake3Digest::parse("0".repeat(64))?,
    )]);
    let snapshot = SnapshotId::parse("1234abcd")?;
    let proof = RestoreProof::new(id.clone(), rev, snapshot, 1)?;
    assert!(
        index
            .complete_primary_verification(&id, rev, &objects, &proof, "verified")
            .is_err()
    );
    assert!(index.update_sanitized_objects(&id, rev, &objects).is_err());
    assert_eq!(index.get_revision(&id, None)?, initial);
    Ok(())
}

#[test]
fn migration_state_detects_all_schema_phases_and_rejects_corrupt_readonly() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let raw = Connection::open(&path)?;
    assert_eq!(MigrationState::detect(&raw)?, MigrationState::Fresh);
    raw.pragma_update(None, "user_version", 2)?;
    assert_eq!(
        MigrationState::detect(&raw)?,
        MigrationState::InterruptedMigration
    );
    raw.pragma_update(None, "user_version", 0)?;
    raw.execute_batch("CREATE TABLE cases(case_id TEXT PRIMARY KEY);")?;
    assert_eq!(MigrationState::detect(&raw)?, MigrationState::LegacyV0);
    raw.execute_batch("DROP TABLE cases;")?;
    drop(raw);

    let _index = SqliteIndex::open(&path)?;
    let raw = Connection::open(&path)?;
    assert_eq!(MigrationState::detect(&raw)?, MigrationState::CurrentV3);
    raw.pragma_update(None, "user_version", 0)?;
    assert_eq!(
        MigrationState::detect(&raw)?,
        MigrationState::InterruptedMigration
    );
    raw.pragma_update(None, "user_version", 1)?;
    assert_eq!(MigrationState::detect(&raw)?, MigrationState::LegacyV1);
    raw.pragma_update(None, "user_version", 2)?;
    assert_eq!(MigrationState::detect(&raw)?, MigrationState::LegacyV2);
    raw.pragma_update(None, "user_version", 99)?;
    assert_eq!(
        MigrationState::detect(&raw)?,
        MigrationState::Unsupported(99)
    );
    raw.pragma_update(None, "user_version", 3)?;
    drop(raw);

    let corrupt_path = dir.path().join("corrupt.sqlite");
    let corrupt_db = Connection::open(&corrupt_path)?;
    corrupt_db.pragma_update(None, "user_version", 3)?;
    corrupt_db.execute_batch("CREATE TABLE cases(case_id TEXT PRIMARY KEY);")?;
    drop(corrupt_db);
    assert!(SqliteIndex::open_readonly(&corrupt_path).is_err());
    Ok(())
}

fn event_input(
    seq: u64,
    actor: Actor,
    event_type: EventType,
    tool_name: Option<&str>,
    content: impl Into<String>,
) -> IndexedEventInput {
    IndexedEventInput {
        seq: NonZeroU64::new(seq).unwrap_or(NonZeroU64::MIN),
        actor,
        event_type,
        tool_name: tool_name.map(str::to_owned),
        content: content.into(),
    }
}

#[test]
fn event_fts_filters_excludes_nda_and_securely_purges_on_ratchet() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let index = SqliteIndex::open(&path)?;

    let ok_id = CaseId::parse("case-events-open")?;
    let nda_id = CaseId::parse("case-events-nda")?;
    let ok_write = sample_write(
        ok_id.as_str(),
        1,
        DataRights::OwnOpen,
        Sensitivity::Normal,
        "events open",
        &[],
    )?;
    let nda_write = sample_write(
        nda_id.as_str(),
        1,
        DataRights::ClientNda,
        Sensitivity::Secret,
        "events nda",
        &[],
    )?;

    let canary = "EventCanaryTokenXYZ987";
    let nda_canary = "NdaEventSecretToken555";
    let events = vec![
        event_input(1, Actor::User, EventType::Message, None, "first prompt"),
        event_input(
            2,
            Actor::Tool,
            EventType::ToolResult,
            Some("cargo_test"),
            format!("deep failure {canary} in module alpha"),
        ),
    ];
    let nda_events = vec![event_input(
        1,
        Actor::Assistant,
        EventType::Message,
        None,
        format!("classified {nda_canary}"),
    )];

    index.record_distilled_revision_with_events(&ok_write, &events)?;
    index.record_distilled_revision_with_events(&nda_write, &nda_events)?;

    let hits = index.search_events(&EventSearchQuery {
        query: canary.into(),
        tool_name: Some("cargo_test".into()),
        actor: Some(Actor::Tool),
        event_type: Some(EventType::ToolResult),
        ..EventSearchQuery::default()
    })?;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].case_id, ok_id);
    assert_eq!(hits[0].seq.get(), 2);
    assert!(hits[0].snippet.contains(canary));

    assert_eq!(
        index
            .search_events(&EventSearchQuery {
                query: nda_canary.into(),
                ..EventSearchQuery::default()
            })?
            .len(),
        0
    );
    assert_eq!(index.replace_case_events(&nda_id, &nda_events)?, 0);

    // Ratcheting ok_id to ClientNda/Secret must securely wipe canary bytes from SQLite and WAL.
    index.ratchet_classification(
        &ok_id,
        Classification::new(DataRights::ClientNda, Sensitivity::Secret),
    )?;
    assert_eq!(
        index
            .search_events(&EventSearchQuery {
                query: canary.into(),
                ..EventSearchQuery::default()
            })?
            .len(),
        0
    );
    drop(index);
    for file in [&path, &path.with_extension("sqlite-wal")] {
        if file.try_exists()? {
            let raw_bytes = fs::read(file)?;
            assert!(
                !raw_bytes
                    .windows(canary.len())
                    .any(|w| w == canary.as_bytes()),
                "canary survived in {file:?} after ratchet"
            );
            assert!(
                !raw_bytes
                    .windows(nda_canary.len())
                    .any(|w| w == nda_canary.as_bytes()),
                "nda canary persisted in {file:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn event_fts_enforces_per_case_bounds_and_watermarks_join_latest_artifacts() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let index = SqliteIndex::open(&path)?;

    let many_id = CaseId::parse("case-events-bounded")?;
    insert(&index, &many_id, 1)?;
    insert(&index, &many_id, 2)?;
    let watermarks = index.list_latest_artifact_watermarks()?;
    assert_eq!(watermarks.len(), 1);
    assert_eq!(watermarks[0].case_id, many_id);
    assert_eq!(watermarks[0].artifact_id, "artifact");

    let oversized_body = "x".repeat(MAX_INDEXED_EVENT_CHARS + 500);
    let many_events: Vec<IndexedEventInput> = (1..=(MAX_INDEXED_EVENTS_PER_CASE as u64 + 25))
        .map(|seq| IndexedEventInput {
            seq: NonZeroU64::new(seq).unwrap_or(NonZeroU64::MIN),
            actor: Actor::Assistant,
            event_type: EventType::Message,
            tool_name: None,
            content: oversized_body.clone(),
        })
        .collect();
    let indexed_count = index.replace_case_events(&many_id, &many_events)?;
    assert!(indexed_count <= MAX_INDEXED_EVENTS_PER_CASE);
    assert!(
        indexed_count <= MAX_INDEXED_EVENT_BYTES_PER_CASE / MAX_INDEXED_EVENT_CHARS + 1,
        "byte cap must stop indexing before exhausting per-case budget: {indexed_count}"
    );
    Ok(())
}

#[test]
fn event_fts_bounds_utf8_tool_names_snippets_and_query_limits() -> TestResult {
    let dir = TempDir::new()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let id = CaseId::parse("case-events-edge")?;
    insert(&index, &id, 1)?;

    // Multi-byte UTF-8 body + oversized tool_name are truncated safely and charged to byte budget.
    let huge_tool = "t".repeat(docket_index::MAX_INDEXED_TOOL_NAME_CHARS + 200);
    let utf8_body = "🦀".repeat(MAX_INDEXED_EVENT_CHARS + 100);
    let events = vec![
        event_input(1, Actor::Tool, EventType::ToolCall, Some(&huge_tool), ""),
        event_input(
            2,
            Actor::Tool,
            EventType::ToolCall,
            Some("unique_tool_xyz"),
            "",
        ),
        event_input(3, Actor::Assistant, EventType::Message, None, utf8_body),
    ];
    let count = index.replace_case_events(&id, &events)?;
    assert_eq!(count, 3);

    // Tool-name-only match returns a non-empty highlighted snippet (snippet col = -1).
    let tool_hits = index.search_events(&EventSearchQuery {
        query: "unique_tool_xyz".into(),
        ..EventSearchQuery::default()
    })?;
    assert_eq!(tool_hits.len(), 1);
    assert!(tool_hits[0].snippet.contains("unique_tool_xyz"));

    // Oversized tool_name was truncated to MAX_INDEXED_TOOL_NAME_CHARS.
    let oversized_hits = index.search_events(&EventSearchQuery {
        case_id: Some(id.clone()),
        ..EventSearchQuery::default()
    })?;
    assert_eq!(
        oversized_hits[0].tool_name.as_deref().map(str::len),
        Some(docket_index::MAX_INDEXED_TOOL_NAME_CHARS)
    );

    // Query byte length and term count limits fail closed.
    assert!(
        index
            .search_events(&EventSearchQuery {
                query: "a".repeat(docket_index::MAX_FTS_QUERY_BYTES + 1),
                ..EventSearchQuery::default()
            })
            .is_err()
    );
    let many_terms = (0..=docket_index::MAX_FTS_QUERY_TERMS)
        .map(|i| format!("t{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        index
            .search_events(&EventSearchQuery {
                query: many_terms,
                ..EventSearchQuery::default()
            })
            .is_err()
    );
    Ok(())
}

#[test]
fn proof_bound_verification_and_replication_enforce_binding_and_immutability() -> TestResult {
    let dir = TempDir::new()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let id = CaseId::parse("replicated")?;
    let other_id = CaseId::parse("other-case")?;
    let rev = RevisionNumber::new(1)?;
    let rev2 = RevisionNumber::new(2)?;
    insert(&index, &id, 1)?;
    let wrong_restore = RestoreProof::new(other_id, rev, SnapshotId::parse("deadbeef")?, 1)?;
    assert!(matches!(
        index.complete_primary_verification(
            &id,
            rev,
            &BTreeMap::new(),
            &wrong_restore,
            "2026-12-25T00:00:00Z"
        ),
        Err(IndexError::Spec(docket_spec::SpecError::ProofMismatch(_)))
    ));
    let sec = SecondaryReplicationProof::new(id.clone(), rev, "primary", "secondary", 1)?;
    let wrong_sec = SecondaryReplicationProof::new(id.clone(), rev2, "primary", "secondary", 1)?;
    assert!(matches!(
        index.complete_secondary_replication(&id, rev, &wrong_sec),
        Err(IndexError::Spec(docket_spec::SpecError::ProofMismatch(_)))
    ));
    assert!(matches!(
        index.complete_secondary_replication(&id, rev, &sec),
        Err(IndexError::Spec(_))
    ));
    let objects = BTreeMap::from([(
        SafeRelPath::parse("sanitized/events.jsonl")?,
        Blake3Digest::parse("a".repeat(64))?,
    )]);
    let other_objects = BTreeMap::from([(
        SafeRelPath::parse("sanitized/events.jsonl")?,
        Blake3Digest::parse("b".repeat(64))?,
    )]);
    let restore = RestoreProof::new(id.clone(), rev, SnapshotId::parse("deadbeef")?, 1)?;
    let other_snap_restore = RestoreProof::new(id.clone(), rev, SnapshotId::parse("cafebabe")?, 1)?;
    index.complete_primary_verification(&id, rev, &objects, &restore, "2026-12-25T00:00:00Z")?;
    assert!(matches!(
        index.complete_primary_verification(
            &id,
            rev,
            &other_objects,
            &restore,
            "2026-12-25T00:00:01Z"
        ),
        Err(IndexError::ImmutableRevision(_))
    ));
    assert!(matches!(
        index.complete_primary_verification(
            &id,
            rev,
            &objects,
            &other_snap_restore,
            "2026-12-25T00:00:01Z"
        ),
        Err(IndexError::ImmutableRevision(_))
    ));
    index.complete_secondary_replication(&id, rev, &sec)?;
    index.complete_secondary_replication(&id, rev, &sec)?;
    assert_eq!(
        index.get_revision_state(&id, rev)?,
        Some(ArtifactState::ReplicatedSecondary)
    );
    Ok(())
}
