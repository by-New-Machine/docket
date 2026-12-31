use super::{LoadCaseError, SourcePaths, T3Adapter, load_linked_case, merge_repo_policies};
use docket_spec::{ArchivePolicy, DataRights, Sensitivity};

fn linked_fixture() -> Result<docket_adapters::LinkedCase, String> {
    let inputs = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/t3-codex-basic/inputs");
    let source = T3Adapter::new(inputs.join("t3/statev2.sqlite"));
    load_linked_case(
        &source,
        "t3:fixture-0001",
        &SourcePaths {
            codex_dir: Some(inputs.join("codex")),
            ..SourcePaths::default()
        },
        false,
        false,
    )
    .map_err(LoadCaseError::into_message)
}

#[test]
fn omissions_are_neutral_and_explicit_vetoes_win_in_either_order()
-> Result<(), Box<dyn std::error::Error>> {
    let empty = ArchivePolicy::parse_toml("exclude_paths = ['.env']")?;
    let open = ArchivePolicy::parse_toml("data_rights = 'own_open'")?;
    let allow = ArchivePolicy::parse_toml("allow_export = true")?;
    let veto = ArchivePolicy::parse_toml("allow_export = false")?;
    let secret = ArchivePolicy::parse_toml("default_sensitivity = 'secret'")?;
    for flip in [false, true] {
        let merge = |mut items: Vec<ArchivePolicy>| {
            if flip {
                items.reverse();
            }
            merge_repo_policies(&items)?.ok_or_else(|| "missing policy".to_string())
        };
        let merged = merge(vec![open.clone(), empty.clone()])?;
        assert_eq!(merged.explicit_data_rights(), Some(DataRights::OwnOpen));
        assert_eq!(merged.explicit_sensitivity(), None);
        assert_eq!(merged.explicit_allow_export(), None);
        assert_eq!(merged.exclude_paths(), [".env"]);
        let granted = merge(vec![allow.clone(), empty.clone()])?;
        assert_eq!(granted.explicit_data_rights(), None);
        assert_eq!(granted.explicit_allow_export(), Some(true));
        let denied = merge(vec![veto.clone(), allow.clone()])?;
        assert_eq!(denied.explicit_allow_export(), Some(false));
        let restricted = merge(vec![secret.clone(), allow.clone()])?;
        assert_eq!(restricted.explicit_sensitivity(), Some(Sensitivity::Secret));
        assert!(!restricted.allow_export());
    }
    Ok(())
}

#[tokio::test]
async fn index_write_failure_leaves_the_same_revision_available_for_retry()
-> Result<(), Box<dyn std::error::Error>> {
    use super::{CollectError, collect_linked};
    use crate::paths::{VaultPaths, ensure_vault_initialized};
    use docket_index::SqliteIndex;
    let temp = tempfile::TempDir::new()?;
    let paths = VaultPaths::resolve(Some(temp.path()), None);
    ensure_vault_initialized(&paths).await?;
    let linked = linked_fixture()?;
    let dir = paths
        .staging_dir
        .join("cases")
        .join(linked.case_id.as_str())
        .join("rev-1");
    let conn = rusqlite::Connection::open(&paths.index_db)?;
    conn.execute_batch(
        "CREATE TRIGGER block_case_insert BEFORE INSERT ON cases
         BEGIN SELECT RAISE(ABORT, 'simulated read-only index failure'); END;",
    )?;
    drop(conn);
    let writable = SqliteIndex::open(&paths.index_db)?;
    let (_, reason) = collect_linked(&paths, &writable, &linked, None, None)
        .err()
        .map(CollectError::into_command)
        .ok_or("write unexpectedly succeeded")?;
    assert!(reason.contains("simulated read-only"), "{reason}");
    assert!(!dir.exists());
    let conn = rusqlite::Connection::open(&paths.index_db)?;
    conn.execute_batch("DROP TRIGGER block_case_insert;")?;
    drop(conn);
    let (staged, _) =
        collect_linked(&paths, &writable, &linked, None, None).map_err(|e| e.into_command().1)?;
    assert_eq!(staged.manifest.revision().get(), 1);
    super::staging::rollback(&paths, &writable, &staged).map_err(|(_, msg)| msg)?;
    assert!(dir.join("manifest.json").is_file());
    Ok(())
}

// Read the tables directly because the public search APIs also filter at read time.
fn indexed_rows(index: &std::path::Path, id: &str) -> rusqlite::Result<(u32, u32)> {
    let db =
        rusqlite::Connection::open_with_flags(index, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.query_row(
        "SELECT (SELECT COUNT(*) FROM cases_fts WHERE case_id = ?1),
                (SELECT COUNT(*) FROM events_fts WHERE case_id = ?1)",
        [id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
}

fn atif_export_args(
    id: &str,
    output: std::path::PathBuf,
) -> crate::commands::export_cmd::ExportArgs {
    use crate::commands::{
        CliDataRights,
        export_cmd::{CliExportFormat, ExportArgs},
    };

    ExportArgs {
        split: None,
        eval_ratio: None,
        split_seed: None,
        assessments: None,
        with_provenance: false,
        training_reviews: None,
        format: CliExportFormat::Atif,
        output,
        allow_rights: vec![CliDataRights::OwnOpen],
        case_id: vec![id.to_owned()],
        repo: None,
        outcome: None,
        limit: None,
        allow_export: true,
    }
}

#[tokio::test]
async fn ratchet_between_collection_staging_and_publication_preserves_vault_only()
-> Result<(), Box<dyn std::error::Error>> {
    use super::{record_staged, stage_case};
    use crate::commands::{export_cmd, revision::cmd_upload_and_verify};
    use crate::paths::{VaultPaths, ensure_vault_initialized};
    use docket_adapters::StageOptions;
    use docket_export::ExportError;
    use docket_index::{EventSearchQuery, IndexReader, IndexWriter, SearchQuery, SqliteIndex};
    use docket_spec::{Classification, RevisionNumber};

    let temp = tempfile::TempDir::new()?;
    let paths = VaultPaths::resolve(Some(temp.path()), Some(&temp.path().join("vault")));
    ensure_vault_initialized(&paths).await?;
    let linked = linked_fixture()?;
    let id = &linked.case_id;
    let collector = SqliteIndex::open(&paths.index_db)?;
    let policy_writer = SqliteIndex::open(&paths.index_db)?;
    let redactor = crate::commands::redactor(None, None).map_err(|(_, message)| message)?;
    let open = Classification::new(DataRights::OwnOpen, Sensitivity::Normal);
    let restricted = Classification::new(DataRights::OwnOpen, Sensitivity::Secret);
    let first = StageOptions {
        cli_data_rights: Some(DataRights::OwnOpen),
        ..StageOptions::new(&paths.staging_dir, RevisionNumber::new(1)?)
    };
    let staged = stage_case(&linked, &redactor, None, &first)?;
    assert_eq!(
        record_staged(&collector, &linked, &staged).map_err(|e| e.1)?,
        open
    );

    let case_query = SearchQuery {
        query: "provenance".into(),
        ..SearchQuery::default()
    };
    let event_query = EventSearchQuery {
        query: case_query.query.clone(),
        case_id: Some(id.clone()),
        ..EventSearchQuery::default()
    };
    let hits = collector.search_fts(&case_query)?;
    assert_eq!(hits.len(), 1);
    assert_eq!(&hits[0].case_id, id);
    let events = collector.search_events(&event_query)?;
    assert!(events.iter().any(|event| &event.case_id == id));
    assert!(matches!(
        indexed_rows(&paths.index_db, id.as_str())?,
        (1, 1..)
    ));

    let export_args = |name| atif_export_args(id.as_str(), temp.path().join(name));
    cmd_upload_and_verify(&paths, id.as_str(), Some(1), false, false)
        .await
        .map_err(|e| e.1)?;
    let baseline = export_args("open.json");
    let baseline_path = baseline.output.clone();
    export_cmd::run(&paths, baseline, false)
        .await
        .map_err(|e| e.1)?;
    assert!(baseline_path.is_file());

    let before = collector.get_case(id)?.ok_or("missing open case")?;
    let next = StageOptions {
        existing_classification: Some(before.classification),
        existing_allow_export: Some(before.allow_export),
        ..StageOptions::new(&paths.staging_dir, RevisionNumber::new(2)?)
    };
    let pending = stage_case(&linked, &redactor, None, &next)?;
    assert_eq!(pending.manifest.classification(), open);
    assert!(pending.manifest.allow_export());

    // Commit the policy change while the collector still holds the permissive stage.
    assert_eq!(
        policy_writer.ratchet_classification(id, restricted)?,
        restricted
    );
    let effective = record_staged(&collector, &linked, &pending).map_err(|e| e.1)?;
    assert_eq!(effective, restricted);
    drop((collector, policy_writer));

    let reopened = SqliteIndex::open_readonly(&paths.index_db)?;
    let case = reopened.get_case(id)?.ok_or("missing restricted case")?;
    assert_eq!(case.latest_revision, pending.manifest.revision());
    assert_eq!(case.classification, restricted);
    assert!(!case.allow_export);
    assert_eq!(reopened.search_fts(&case_query)?.len(), 0);
    assert_eq!(reopened.search_events(&event_query)?.len(), 0);
    assert_eq!(
        indexed_rows(&paths.index_db, id.as_str())?,
        (0, 0),
        "vault-only publication restored FTS entries"
    );

    let denied = export_args("denied.json");
    let denied_path = denied.output.clone();
    assert_eq!(
        export_cmd::run(&paths, denied, false).await,
        Err((2, ExportError::RightsViolation.to_string()))
    );
    assert!(!denied_path.try_exists()?);
    Ok(())
}

#[test]
fn load_and_collect_excluded_path_exit_codes_match() {
    use super::{CollectError, LoadCaseError};
    assert_eq!(LoadCaseError::ExcludedPath.into_collect_command().0, 1);
    assert_eq!(CollectError::ExcludedPath.into_command().0, 1);
    assert_eq!(
        LoadCaseError::Skippable("malformed source record")
            .into_collect_command()
            .0,
        2
    );
    assert_eq!(
        CollectError::Skippable("malformed source record")
            .into_command()
            .0,
        1
    );
}

#[test]
fn pseudonymization_survives_resolution_escalation_and_either_merge_order()
-> Result<(), Box<dyn std::error::Error>> {
    let enabled = ArchivePolicy::parse_toml("pseudonymize = true")?;
    let disabled = ArchivePolicy::parse_toml("pseudonymize = false")?;
    assert_eq!(disabled, ArchivePolicy::default());
    assert!(
        serde_json::to_value(&disabled)?
            .get("pseudonymize")
            .is_none()
    );
    assert!(
        ArchivePolicy::parse_toml("[[repo_rules]]\npattern = 'x'\npseudonymize = true").is_err()
    );
    for policy in [
        enabled.materialize_resolution(&[], false)?,
        enabled.escalate_client_nda()?,
        merge_repo_policies(&[enabled.clone(), disabled.clone()])?.ok_or("missing policy")?,
        merge_repo_policies(&[disabled, enabled])?.ok_or("missing policy")?,
    ] {
        assert_eq!(serde_json::to_value(policy)?["pseudonymize"], true);
    }
    Ok(())
}

#[test]
fn load_linked_case_handles_agy_unknown_and_malformed_links()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::TempDir::new()?;
    let agy_root = tmp.path().join("agy");
    let logs = agy_root.join("brain/agy-bad/.system_generated/logs");
    std::fs::create_dir_all(&logs)?;
    std::fs::write(logs.join("transcript.jsonl"), "{ malformed json\n")?;

    let t3_db = tmp.path().join("t3.sqlite");
    let conn = rusqlite::Connection::open(&t3_db)?;
    conn.execute_batch(
        "CREATE TABLE projection_projects (project_id TEXT PRIMARY KEY, title TEXT, workspace_root TEXT);
         CREATE TABLE orchestration_v2_projection_threads (
             thread_id TEXT PRIMARY KEY, project_id TEXT, title TEXT, default_provider TEXT,
             runtime_mode TEXT, interaction_mode TEXT, active_provider_thread_id TEXT,
             created_at TEXT, updated_at TEXT, archived_at TEXT, deleted_at TEXT, payload_json TEXT
         );
         CREATE TABLE orchestration_v2_projection_provider_threads (
             thread_id TEXT, provider_thread_id TEXT, provider TEXT, status TEXT, first_run_ordinal INTEGER, payload_json TEXT
         );
         CREATE TABLE orchestration_v2_projection_runs (
             thread_id TEXT, run_id TEXT, ordinal INTEGER, provider TEXT, provider_thread_id TEXT,
             status TEXT, requested_at TEXT, completed_at TEXT, payload_json TEXT
         );
         CREATE TABLE orchestration_v2_projection_messages (
             thread_id TEXT, message_id TEXT, run_id TEXT, role TEXT, created_at TEXT, updated_at TEXT, payload_json TEXT
         );
         CREATE TABLE orchestration_v2_projection_turn_items (
             thread_id TEXT, turn_item_id TEXT, run_id TEXT, parent_item_id TEXT,
             ordinal INTEGER, type TEXT, payload_json TEXT
         );
         INSERT INTO projection_projects VALUES ('p1', 'demo', '/workspace/demo');
         INSERT INTO orchestration_v2_projection_threads VALUES (
             't3-bad-agy', 'p1', 'Bad Agy Link', 'antigravity', 'auto', 'default', 'pt-1',
             '2026-04-10T10:00:00Z', '2026-04-10T10:01:00Z', NULL, NULL, '{}'
         );
         INSERT INTO orchestration_v2_projection_provider_threads VALUES
             ('t3-bad-agy', 'pt-1', 'antigravity', 'active', 1, '{\"nativeThreadRef\":{\"strength\":\"strong\",\"nativeId\":\"agy-bad\"}}'),
             ('t3-bad-agy', 'pt-2', 'unknown-provider', 'active', 2, '{\"nativeThreadRef\":{\"strength\":\"strong\",\"nativeId\":\"x\"}}');",
    )?;
    drop(conn);

    let source = T3Adapter::new(t3_db);
    let inputs = SourcePaths {
        agy_dir: Some(agy_root),
        ..SourcePaths::default()
    };
    let strict_err = load_linked_case(&source, "t3-bad-agy", &inputs, false, false)
        .err()
        .map(LoadCaseError::into_message)
        .ok_or("expected malformed linked agy failure")?;
    assert!(
        strict_err.contains("malformed source record"),
        "{strict_err}"
    );

    let lenient = load_linked_case(&source, "t3-bad-agy", &inputs, false, true)
        .map_err(LoadCaseError::into_message)?;
    assert_eq!(lenient.sessions.len(), 1);
    assert_eq!(lenient.sessions[0].source, "t3");
    Ok(())
}
