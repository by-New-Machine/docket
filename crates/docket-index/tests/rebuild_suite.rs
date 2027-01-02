use std::collections::BTreeMap;
use std::fs;
use std::num::NonZeroU64;

use docket_index::{
    DistilledRevisionWrite, EventSearchQuery, IndexReader, IndexWriter, IndexedEventInput,
    RebuiltCasePolicy, RebuiltRevisionInput, RebuiltVerification, SearchQuery, SqliteIndex,
    build_sanitized_excerpt,
};
use docket_spec::{
    Actor, ArtifactState, Blake3Digest, CaseCard, CaseId, CaseManifest, CaseManifestInit,
    CaseMetrics, CaseSignals, Classification, DataRights, EventSpan, EventType, HexDigest64,
    LinkConfidence, ManifestArtifactEntry, OTF_SCHEMA_VERSION, ProjectMetadata, ProvenanceMetadata,
    RevisionNumber, SafeRelPath, Sensitivity, SnapshotId,
};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sample_card(case_id: &CaseId, title: &str, goal: &str) -> CaseCard {
    CaseCard {
        case_id: case_id.clone(),
        title: title.to_owned(),
        repo_id: Some("github.com/org/repo".to_owned()),
        parent_session_id: Some("parent-01".to_owned()),
        stack: vec!["rust".to_owned()],
        goal: goal.to_owned(),
        outcome: "success".to_owned(),
        what_worked: vec!["checked".to_owned()],
        dead_ends: Vec::new(),
        error_tags: vec!["rebuild_tag".to_owned()],
        verification_commands: vec!["cargo test".to_owned()],
        metrics: CaseMetrics {
            duration_sec: 12,
            event_count: 2,
            tool_calls: 1,
            models: vec!["gpt-5".to_owned()],
            total_tokens: Some(100),
            canonical_models: Vec::new(),
            estimated_cost_micros: None,
        },
        evidence: None,
    }
}

fn sample_manifest(
    case_id: &CaseId,
    revision: u32,
    rights: DataRights,
    sensitivity: Sensitivity,
    allow_export: bool,
) -> Result<CaseManifest, Box<dyn std::error::Error>> {
    let sha = HexDigest64::parse("sha256", "a".repeat(64))?;
    let b3 = Blake3Digest::parse("b".repeat(64))?;
    let card_rel = SafeRelPath::parse("distilled/card.json")?;
    let raw_rel = SafeRelPath::parse("raw/session.jsonl")?;
    let manifest = CaseManifest::new(CaseManifestInit {
        schema_version: OTF_SCHEMA_VERSION.to_owned(),
        case_id: case_id.clone(),
        revision: RevisionNumber::new(revision)?,
        data_rights: rights,
        sensitivity,
        allow_export,
        link_confidence: LinkConfidence::Exact,
        project: ProjectMetadata {
            repo_id: Some("github.com/org/repo".to_owned()),
            cwd_hash: None,
            branch: Some("main".to_owned()),
            base_commit: None,
            final_commit: None,
        },
        provenance: ProvenanceMetadata {
            clients: vec!["codex".to_owned()],
            models: Some(vec!["gpt-5".to_owned()]),
            home_rules_sha: None,
            dotfiles_sha: None,
            parent_session_id: Some("parent-01".to_owned()),
        },
        signals: CaseSignals {
            outcome: "success".to_owned(),
            verification_ran: true,
            tests_passed: true,
            human_corrections: 0,
            benchmark_candidate: true,
        },
        artifacts: vec![ManifestArtifactEntry {
            artifact_id: format!("art-{case_id}-{revision}"),
            source: "codex".to_owned(),
            storage_kind: "jsonl".to_owned(),
            source_path: "/tmp/session.jsonl".to_owned(),
            raw_sha256: sha.clone(),
            size_bytes: 512,
        }],
        files_sha256: BTreeMap::from([(card_rel.clone(), sha.clone()), (raw_rel.clone(), sha)]),
        files_blake3: BTreeMap::from([(card_rel, b3.clone()), (raw_rel, b3)]),
    })?;
    Ok(manifest)
}

fn rebuilt_rev(
    case_id: &CaseId,
    revision: u32,
    rights: DataRights,
    sensitivity: Sensitivity,
    title: &str,
    verified: Option<RebuiltVerification>,
    events: Vec<IndexedEventInput>,
) -> Result<RebuiltRevisionInput, Box<dyn std::error::Error>> {
    let manifest_sha = HexDigest64::parse("sha256", "c".repeat(64))?;
    let allow_export = !Classification::new(rights, sensitivity).is_vault_only();
    Ok(RebuiltRevisionInput {
        write: DistilledRevisionWrite {
            manifest: sample_manifest(case_id, revision, rights, sensitivity, allow_export)?,
            manifest_sha256: manifest_sha,
            card: sample_card(case_id, title, title),
            sanitized_excerpt: title.to_owned(),
            created_at: format!("2026-12-04T0{revision}:00:00Z"),
            updated_at: format!("2026-12-04T0{revision}:05:00Z"),
        },
        verified,
        events,
    })
}

#[test]
fn rebuilt_searchable_case_preserves_verification_fts_and_standalone_mode() -> TestResult {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("rebuilt.sqlite");
    let index = SqliteIndex::open(&db_path)?;

    let case_id = CaseId::parse("2026-12-04_codex_11111111")?;
    let span = EventSpan {
        case_id: case_id.clone(),
        seq: NonZeroU64::new(1).ok_or("non-zero")?,
        span_id: "s1".to_owned(),
        parent_span_id: None,
        ts: "2026-12-04T10:00:00Z".to_owned(),
        source: "codex".to_owned(),
        actor: Actor::Assistant,
        event_type: EventType::Message,
        tool_name: None,
        exit_code: None,
        tokens: Some(42),
        duration_ms: Some(10),
        content: "searchable_rebuild_needle body".to_owned(),
        reasoning: None,
        blob_ref: None,
    };

    let rev1 = rebuilt_rev(
        &case_id,
        1,
        DataRights::OwnOpen,
        Sensitivity::Normal,
        "Searchable rev1",
        Some(RebuiltVerification {
            snapshot_id: SnapshotId::parse("1234567890abcdef")?,
            verified_at: "2026-12-04T01:10:00Z".to_owned(),
        }),
        Vec::new(),
    )?;
    let mut rev2 = rebuilt_rev(
        &case_id,
        2,
        DataRights::OwnOpen,
        Sensitivity::Normal,
        "Searchable rev2",
        None,
        vec![IndexedEventInput::from(&span)],
    )?;
    rev2.write.sanitized_excerpt = build_sanitized_excerpt(std::slice::from_ref(&span));

    let class = index.record_rebuilt_case(&[rev1, rev2], None)?;
    assert_eq!(
        class,
        Classification::new(DataRights::OwnOpen, Sensitivity::Normal)
    );
    index.finalize_standalone()?;

    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = db_path.as_os_str().to_owned();
        sidecar.push(suffix);
        assert!(!std::path::PathBuf::from(sidecar).exists());
    }

    let ro = SqliteIndex::open_readonly(&db_path)?;
    let summary = ro.get_case(&case_id)?.ok_or("missing case")?;
    assert_eq!(summary.latest_revision.get(), 2);
    assert_eq!(summary.latest_verified_revision, Some(1));
    assert_eq!(summary.title, "Searchable rev2");
    assert_eq!(
        ro.get_revision(&case_id, Some(RevisionNumber::new(1)?))?
            .ok_or("missing rev1")?
            .state,
        ArtifactState::RestoredVerified
    );
    assert_eq!(
        ro.get_revision(&case_id, Some(RevisionNumber::new(2)?))?
            .ok_or("missing rev2")?
            .state,
        ArtifactState::UploadedPrimary
    );
    let hits = ro.search_fts(&SearchQuery {
        query: "searchable_rebuild_needle".to_owned(),
        ..SearchQuery::default()
    })?;
    assert_eq!(hits.len(), 1);
    let event_hits = ro.search_events(&EventSearchQuery {
        query: "searchable_rebuild_needle".to_owned(),
        ..EventSearchQuery::default()
    })?;
    assert_eq!(event_hits.len(), 1);
    Ok(())
}

#[test]
fn rebuilt_vault_only_ratchet_never_writes_plaintext_bytes_to_sqlite() -> TestResult {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("ratchet.sqlite");
    let index = SqliteIndex::open(&db_path)?;

    let ratcheted_id = CaseId::parse("2026-12-04_codex_22222222")?;
    let local_floor_id = CaseId::parse("2026-12-04_codex_33333333")?;
    let nda_needle = "never-on-disk-ratchet-needle";
    let floor_needle = "local-floor-vault-only-needle";

    let nda_rev1 = rebuilt_rev(
        &ratcheted_id,
        1,
        DataRights::OwnOpen,
        Sensitivity::Normal,
        nda_needle,
        Some(RebuiltVerification {
            snapshot_id: SnapshotId::parse("fedcba0987654321")?,
            verified_at: "2026-12-04T01:10:00Z".to_owned(),
        }),
        vec![IndexedEventInput {
            seq: NonZeroU64::new(1).ok_or("non-zero")?,
            actor: Actor::User,
            event_type: EventType::Message,
            tool_name: None,
            content: nda_needle.to_owned(),
        }],
    )?;
    let nda_rev2 = rebuilt_rev(
        &ratcheted_id,
        2,
        DataRights::ClientNda,
        Sensitivity::Secret,
        nda_needle,
        None,
        Vec::new(),
    )?;
    assert!(
        index
            .record_rebuilt_case(&[nda_rev1, nda_rev2], None)?
            .is_vault_only()
    );

    let floor_rev1 = rebuilt_rev(
        &local_floor_id,
        1,
        DataRights::OwnOpen,
        Sensitivity::Normal,
        floor_needle,
        None,
        Vec::new(),
    )?;
    let floor = RebuiltCasePolicy::new(
        Classification::new(DataRights::ClientNda, Sensitivity::Secret),
        false,
    );
    assert!(
        index
            .record_rebuilt_case(&[floor_rev1], Some(floor))?
            .is_vault_only()
    );
    index.finalize_standalone()?;

    let raw_bytes = fs::read(&db_path)?;
    assert!(
        !raw_bytes
            .windows(nda_needle.len())
            .any(|w| w == nda_needle.as_bytes())
    );
    assert!(
        !raw_bytes
            .windows(floor_needle.len())
            .any(|w| w == floor_needle.as_bytes())
    );

    let ro = SqliteIndex::open_readonly(&db_path)?;
    let c2 = ro.get_case(&ratcheted_id)?.ok_or("missing case 2")?;
    assert_eq!(c2.title, "[vault_only]");
    assert!(!c2.allow_export);
    let c2_rev1 = ro
        .get_revision(&ratcheted_id, Some(RevisionNumber::new(1)?))?
        .ok_or("missing c2 rev1")?;
    assert!(c2_rev1.classification.is_vault_only());
    assert_eq!(
        c2_rev1.original_classification,
        Classification::new(DataRights::OwnOpen, Sensitivity::Normal)
    );

    let policies = ro.list_case_policies()?;
    assert!(policies[&ratcheted_id].classification.is_vault_only());
    assert!(policies[&local_floor_id].classification.is_vault_only());

    drop(ro);
    let rw = SqliteIndex::open(&db_path)?;
    rw.ratchet_classification(
        &local_floor_id,
        Classification::new(DataRights::ClientNda, Sensitivity::Secret),
    )?;
    assert!(
        rw.list_case_policies()?[&local_floor_id]
            .classification
            .is_vault_only()
    );
    Ok(())
}

#[test]
fn record_rebuilt_cases_batch_handles_2000_cases_with_ratchet_fts_and_integrity() -> TestResult {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("batch.sqlite");
    let index = SqliteIndex::open(&db_path)?;

    let nda_secret_marker = "batch-nda-never-on-disk-sentinel";
    let mut all_cases: Vec<(Vec<RebuiltRevisionInput>, Option<RebuiltCasePolicy>)> =
        Vec::with_capacity(2_048);

    for i in 0..2_048_u32 {
        let case_id = CaseId::parse(format!("2026-12-04_codex_{i:08x}"))?;
        if i % 100 == 0 {
            let rev1 = rebuilt_rev(
                &case_id,
                1,
                DataRights::OwnOpen,
                Sensitivity::Normal,
                nda_secret_marker,
                None,
                Vec::new(),
            )?;
            let rev2 = rebuilt_rev(
                &case_id,
                2,
                DataRights::ClientNda,
                Sensitivity::Secret,
                nda_secret_marker,
                None,
                Vec::new(),
            )?;
            all_cases.push((vec![rev1, rev2], None));
        } else {
            let rev1 = rebuilt_rev(
                &case_id,
                1,
                DataRights::OwnOpen,
                Sensitivity::Normal,
                &format!("batch_case_{i}"),
                Some(RebuiltVerification {
                    snapshot_id: SnapshotId::parse("1234567890abcdef")?,
                    verified_at: "2026-12-04T01:10:00Z".to_owned(),
                }),
                Vec::new(),
            )?;
            let floor = if i == 1 {
                Some(RebuiltCasePolicy::new(
                    Classification::new(DataRights::OwnPrivate, Sensitivity::Secret),
                    false,
                ))
            } else {
                None
            };
            all_cases.push((vec![rev1], floor));
        }
    }

    for chunk in all_cases.chunks(256) {
        let refs: Vec<(&[RebuiltRevisionInput], Option<RebuiltCasePolicy>)> = chunk
            .iter()
            .map(|(revs, floor)| (revs.as_slice(), *floor))
            .collect();
        let policies = index.record_rebuilt_cases_batch(&refs)?;
        assert_eq!(policies.len(), chunk.len());
    }

    index.finalize_standalone()?;

    let raw_bytes = fs::read(&db_path)?;
    assert!(
        !raw_bytes
            .windows(nda_secret_marker.len())
            .any(|w| w == nda_secret_marker.as_bytes())
    );

    let ro = SqliteIndex::open_readonly(&db_path)?;
    assert!(ro.integrity_check()?);
    let stats = ro.stats()?;
    assert_eq!(stats.total_cases, 2_048);
    // 21 NDA cases (0, 100, ..., 2000) + 1 local-floor secret case (i == 1) = 22 vault_only
    assert_eq!(stats.vault_only_cases, 22);
    assert_eq!(stats.searchable_cases, 2_048 - 22);
    let hits = ro.search_fts(&SearchQuery {
        query: "batch_case_2047".to_owned(),
        ..SearchQuery::default()
    })?;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].case_id.as_str(), "2026-12-04_codex_000007ff");
    Ok(())
}
