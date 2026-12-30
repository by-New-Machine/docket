use super::{CASE, CliFixture, TestResult, TestValue};
use docket_vault::SanitizedKeyRing;
use rusqlite::Connection;
use serde_json::{Value, json};
use std::fs;
use std::io::Write;

#[test]
fn archive_verification_cannot_award_a_training_reward() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let report = cli.json(&[
        "export",
        "--format",
        "rlvr",
        "--output",
        "training",
        "--allow-rights",
        "own-open",
        "--allow-export",
        "--case-id",
        CASE,
    ])?;
    assert_eq!(report["exported_cases"], 0);
    assert_eq!(report["skipped_cases"], 1);
    assert_eq!(report["skipped_unassessed"], 1);
    assert_eq!(fs::metadata(cli.path("training"))?.len(), 0);
    Ok(())
}

#[test]
fn migration_reuses_sanitized_data_and_never_edits_the_archive() -> TestResult {
    let cli = CliFixture::uploaded()?;
    fs::rename(cli.path("home/keys/raw.agekey"), cli.path("offline-key"))?;
    let index = cli.path("home/index.sqlite");
    // The deployed v2 index has no event search tables. Opening it for writes upgrades it.
    Connection::open(&index)?
        .execute_batch("DROP TABLE events_fts; DROP TABLE event_fts_map; PRAGMA user_version=2;")?;
    let before = fs::read(&index)?;
    let sidecars = ["home/index.sqlite-wal", "home/index.sqlite-shm"];
    assert!(sidecars.iter().all(|p| !cli.path(p).exists()));
    let file = cli.path("home/evidence-v1.age");
    let dry = cli.json(&["evidence", "migrate"])?;
    assert!(sidecars.iter().all(|p| !cli.path(p).exists()));
    assert_eq!(dry["eligible"], 1);
    assert!(!file.exists());
    let applied = cli.json(&["evidence", "migrate", "--apply"])?;
    assert_eq!(applied["eligible"], 1);
    assert_eq!(applied["changed"], true);
    let encrypted = fs::read(&file)?;
    assert!(!encrypted.windows(CASE.len()).any(|x| x == CASE.as_bytes()));
    let keys =
        docket_vault::AgeSanitizedKeyRing::load_file(&cli.path("home/keys/sanitized.agekey"))?;
    let data: Value =
        serde_json::from_slice(&keys.decrypt_sanitized_zstd(&encrypted, 1024 * 1024)?)?;
    let record = data["records"][0].as_object().ok_or("no observation")?;
    assert_eq!(record.len(), 6);
    for key in [
        "case_id",
        "revision",
        "manifest_sha256",
        "card",
        "events",
        "evidence",
    ] {
        assert!(record.contains_key(key));
    }
    assert!(!data.to_string().contains("demo-repo"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::metadata(&file)?;
        assert_eq!(meta.mode() & 0o777, 0o600);
        assert_eq!(meta.nlink(), 1);
    }
    assert_eq!(
        cli.json(&["evidence", "migrate", "--apply"])?["changed"],
        false
    );
    assert_eq!(fs::read(&file)?, encrypted);
    assert_eq!(fs::read(index)?, before);
    assert!(sidecars.iter().all(|p| !cli.path(p).exists()));
    assert!(!cli.path("home/index.sqlite.v2.bak").exists());
    let shown = cli.json(&["evidence", "show", CASE])?;
    assert_eq!(shown["assessment"]["verification"], "unknown");
    assert_eq!(shown["assessment"]["acceptance"], "unknown");
    Ok(())
}

pub(super) fn assessment(cli: &CliFixture) -> TestValue<Value> {
    let conn = Connection::open(cli.path("home/index.sqlite"))?;
    let manifest: String = conn.query_row(
        "SELECT manifest_sha256 FROM revisions WHERE case_id=?1 AND revision=1",
        [CASE],
        |r| r.get(0),
    )?;
    Ok(json!({"case_id":CASE,"revision":1,"manifest_sha256":manifest,"verification":"passed"}))
}

pub(super) fn write_private(cli: &CliFixture, name: &str, data: &[u8]) -> TestResult {
    let mut opts = fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(cli.path(name))?.write_all(data)?;
    Ok(())
}

const EXPORT: &[&str] = &[
    "export",
    "--format",
    "rlvr",
    "--output",
    "examples",
    "--case-id",
    CASE,
    "--allow-export",
    "--allow-rights",
    "own-open",
    "--assessments",
    "assertions",
];

#[test]
fn exact_verification_controls_rewards_independently_of_acceptance() -> TestResult {
    for (verification, acceptance, reward) in [
        ("unknown", "accepted", None),
        ("passed", "rejected", Some(1.0)),
        ("failed", "accepted", Some(0.0)),
    ] {
        let cli = CliFixture::uploaded()?;
        let mut assertion = assessment(&cli)?;
        assertion["acceptance"] = json!(acceptance);
        assertion["verification"] = json!(verification);
        assertion["human_corrections"] = json!(2);
        write_private(&cli, "assertions", &serde_json::to_vec(&assertion)?)?;
        let detail = cli.json(&["evidence", "show", CASE, "--assessments", "assertions"])?;
        assert_eq!(detail["assessment"], assertion);
        assert_eq!(detail["evidence"]["outcome_origin"], "session_status");
        assert_eq!(
            cli.json(&["evidence", "show", CASE])?["assessment"]["verification"],
            "unknown"
        );
        let report = cli.json(EXPORT)?;
        assert_eq!(report["skipped_unassessed"], usize::from(reward.is_none()));
        let bytes = fs::read(cli.path("examples"))?;
        if let Some(expected) = reward {
            assert_eq!(serde_json::from_slice::<Value>(&bytes)?["reward"], expected);
        } else {
            assert_eq!(bytes.len(), 0);
        }
        let _ = cli.run(EXPORT, 1)?;
        assert_eq!(fs::read(cli.path("examples"))?, bytes);
    }
    Ok(())
}

#[test]
fn invalid_or_unsafe_records_cannot_publish_or_echo_content() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let _ = cli.run(EXPORT, 2)?;
    write_private(
        &cli,
        "assertions",
        br#"{"case_id":"private-fixture-marker"}"#,
    )?;
    for args in [
        EXPORT,
        &["evidence", "show", CASE, "--assessments", "assertions"],
    ] {
        assert!(!cli.run(args, 2)?.contains("private-fixture-marker"));
    }
    let valid = serde_json::to_vec(&assessment(&cli)?)?;
    fs::write(cli.path("assertions"), &valid)?;
    let _ = cli.run(
        &[
            "export",
            "--format",
            "sft",
            "--output",
            "examples",
            "--allow-rights",
            "own-open",
            "--allow-export",
            "--assessments",
            "assertions",
        ],
        2,
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        fs::set_permissions(cli.path("assertions"), fs::Permissions::from_mode(0o644))?;
        let _ = cli.run(EXPORT, 2)?;
        fs::set_permissions(cli.path("assertions"), fs::Permissions::from_mode(0o600))?;
        fs::rename(cli.path("assertions"), cli.path("original"))?;
        symlink("original", cli.path("assertions"))?;
        let _ = cli.run(EXPORT, 2)?;
        fs::rename(cli.path("assertions"), cli.path("symlink"))?;
        fs::hard_link(cli.path("original"), cli.path("assertions"))?;
        let _ = cli.run(EXPORT, 2)?;
    }
    assert!(!cli.path("examples").exists());
    Ok(())
}

#[test]
fn no_network_backend_for_evidence_commands() -> TestResult {
    let cli = CliFixture::uploaded()?;
    fs::write(
        cli.path("home/config.toml"),
        "backend='http'\nurl='http://127.0.0.1:1'\ntoken_env='TV_UNUSED_EXAMPLE'\n",
    )?;
    for args in [
        &["evidence", "migrate"][..],
        &["evidence", "migrate", "--apply"],
        &["evidence", "summary"],
        &["evidence", "show", CASE],
    ] {
        assert!(cli.run(args, 2)?.contains("local"));
    }
    assert!(!cli.path("home/evidence-v1.age").exists());
    Ok(())
}

#[test]
fn revoked_historical_repository_is_invisible_to_summary_show_and_migration() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let assertion = assessment(&cli)?;
    write_private(&cli, "assertions", &serde_json::to_vec(&assertion)?)?;
    cli.json(&["evidence", "migrate", "--apply"])?;
    let args = ["evidence", "summary", "--assessments", "assertions"];
    let before = cli.json(&args)?;
    assert_eq!(before["eligible"], 1);
    assert_eq!(before["verified_passed"], 1);
    assert_eq!(before["acceptance_unknown"], 1);
    assert_eq!(cli.json(&["evidence", "summary"])?["unassessed"], 1);
    Connection::open(cli.path("home/index.sqlite"))?.execute(
        "UPDATE cases SET repo_id='example.invalid/new/repo' WHERE case_id=?1",
        [CASE],
    )?;
    fs::write(
        cli.path("home/policy.toml"),
        "schema_version = \"0.2\"\n[[repo_rules]]\npattern = \"github.com/acme/*\"\ndata_rights = \"client_nda\"\n",
    )?;
    let summary = cli.json(&args)?;
    assert_eq!(summary["eligible"], 0);
    assert_eq!(summary["verified_passed"], 0);
    assert_eq!(summary["skipped"], 1);
    assert!(!summary.to_string().contains(CASE));
    assert!(!cli.run(&["evidence", "show", CASE], 1)?.contains(CASE));
    let after = cli.json(&["evidence", "migrate", "--apply"])?;
    assert_eq!(after["eligible"], 0);
    assert_eq!(after["changed"], true);
    assert_eq!(
        cli.json(&["evidence", "migrate", "--apply"])?["changed"],
        false
    );
    Ok(())
}

#[test]
fn changed_manifest_invalidates_both_saved_observations_and_human_decisions() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let mut assertion = assessment(&cli)?;
    assertion["acceptance"] = json!("accepted");
    write_private(&cli, "assertions", &serde_json::to_vec(&assertion)?)?;
    cli.json(&["evidence", "migrate", "--apply"])?;
    Connection::open(cli.path("home/index.sqlite"))?.execute(
        "UPDATE revisions SET manifest_sha256=?1 WHERE case_id=?2",
        ["f".repeat(64), CASE.into()],
    )?;
    assert_eq!(
        cli.json(&["evidence", "summary", "--assessments", "assertions"])?["eligible"],
        0
    );
    // This is a damaged index, distinct from a stale assessment for a valid manifest.
    let _ = cli.run(
        &[
            "evidence",
            "show",
            CASE,
            "--revision",
            "1",
            "--assessments",
            "assertions",
        ],
        1,
    )?;
    let _ = cli.run(EXPORT, 1)?;
    assert!(!cli.path("examples").exists());
    Ok(())
}

#[test]
fn a_missing_eligible_object_aborts_while_closed_data_is_skipped_before_access() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let file = cli.path("home/evidence-v1.age");
    cli.json(&["evidence", "migrate", "--apply"])?;
    let original = fs::read(&file)?;
    let conn = Connection::open(cli.path("home/index.sqlite"))?;
    let map: String = conn.query_row(
        "SELECT sanitized_objects_json FROM revisions WHERE case_id=?1",
        [CASE],
        |r| r.get(0),
    )?;
    let digests: Value = serde_json::from_str(&map)?;
    let digest = docket_spec::Blake3Digest::parse(
        digests["sanitized/events.jsonl"]
            .as_str()
            .ok_or("events digest")?,
    )?;
    let object = docket_vault::object_rel_path(docket_spec::KeyDomain::Sanitized, &digest);
    fs::rename(
        cli.path("home/vault").join(object),
        cli.path("offline-object"),
    )?;
    let error = cli.run(&["evidence", "migrate", "--apply"], 1)?;
    assert!(
        error.contains("sanitized object")
            && !error.contains(CASE)
            && !error.contains(digest.as_str())
    );
    assert_eq!(fs::read(&file)?, original);
    conn.execute(
        "UPDATE revisions SET original_sensitivity='secret' WHERE case_id=?1",
        [CASE],
    )?;
    assert_eq!(cli.json(&["evidence", "summary"])?["eligible"], 0);
    assert_eq!(cli.json(&["evidence", "migrate"])?["skipped"], 1);
    assert_eq!(fs::read(&file)?, original);
    Ok(())
}

#[test]
fn an_invalid_previous_projection_is_never_overwritten() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let path = "home/evidence-v1.age";
    let sentinel = b"previous-private-marker";
    write_private(&cli, path, sentinel)?;
    for args in [
        &["evidence", "migrate", "--apply"][..],
        &["evidence", "summary"],
    ] {
        assert!(!cli.run(args, 1)?.contains("previous-private-marker"));
        assert_eq!(fs::read(cli.path(path))?, sentinel);
    }
    #[cfg(unix)]
    {
        fs::rename(cli.path(path), cli.path("sentinel"))?;
        std::os::unix::fs::symlink("../sentinel", cli.path(path))?;
        let _ = cli.run(&["evidence", "migrate", "--apply"], 1)?;
        assert!(cli.path(path).is_symlink());
        assert_eq!(fs::read(cli.path("sentinel"))?, sentinel);
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn even_an_invalid_vault_override_cannot_have_its_permissions_changed() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let cli = CliFixture::uploaded()?;
    let path = cli.path("unrelated");
    fs::create_dir(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
    let _ = cli.run(
        &[
            "--vault-dir",
            path.to_str().ok_or("test path")?,
            "evidence",
            "migrate",
        ],
        1,
    )?;
    assert_eq!(fs::metadata(path)?.permissions().mode() & 0o777, 0o755);
    Ok(())
}

#[test]
fn manifest_must_authenticate_each_sanitized_object_before_migration_or_reward() -> TestResult {
    let cli = CliFixture::uploaded()?;
    write_private(&cli, "assertions", &serde_json::to_vec(&assessment(&cli)?)?)?;
    let conn = Connection::open(cli.path("home/index.sqlite"))?;
    let map: String = conn.query_row(
        "SELECT sanitized_objects_json FROM revisions WHERE case_id=?1",
        [CASE],
        |r| r.get(0),
    )?;
    let mut digests: Value = serde_json::from_str(&map)?;
    let keys =
        docket_vault::AgeSanitizedKeyRing::load_file(&cli.path("home/keys/sanitized.agekey"))?;
    let digest = docket_spec::Blake3Digest::parse(
        digests["sanitized/events.jsonl"]
            .as_str()
            .ok_or("events digest")?,
    )?;
    let path = |hash: &docket_spec::Blake3Digest| {
        cli.path("home/vault").join(docket_vault::object_rel_path(
            docket_spec::KeyDomain::Sanitized,
            hash,
        ))
    };
    let events = docket_vault::open_sanitized_object(
        &digest,
        &fs::read(path(&digest))?,
        &keys,
        1024 * 1024,
    )?;
    let mut changed = events.to_vec();
    changed.push(b'\n');
    let (new, cipher) = docket_vault::seal_sanitized_object(&changed, &keys)?;
    let staged = path(&new);
    fs::create_dir_all(staged.parent().ok_or("test parent")?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            staged.parent().ok_or("test parent")?,
            fs::Permissions::from_mode(0o700),
        )?;
    }
    fs::write(&staged, cipher)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o600))?;
    }
    digests["sanitized/events.jsonl"] = json!(new);
    conn.execute(
        "UPDATE revisions SET sanitized_objects_json=?1 WHERE case_id=?2",
        [digests.to_string(), CASE.to_owned()],
    )?;
    for args in [
        &["evidence", "migrate", "--apply"][..],
        &["evidence", "show", CASE],
        EXPORT,
    ] {
        let error = cli.run(args, 1)?;
        assert!(!error.contains(CASE) && !error.contains(new.as_str()));
    }
    assert!(!cli.path("home/evidence-v1.age").exists());
    assert!(!cli.path("examples").exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn even_first_publication_contends_on_the_same_stable_directory() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let directory = fs::File::open(cli.path("home"))?;
    directory.try_lock()?;
    let _ = cli.run(&["evidence", "migrate", "--apply"], 1)?;
    assert!(!cli.path("home/evidence-v1.age").exists());
    drop(directory);
    assert_eq!(
        cli.json(&["evidence", "migrate", "--apply"])?["changed"],
        true
    );
    Ok(())
}

#[test]
fn masking_the_tool_name_preserves_activity_without_restoring_the_name() -> TestResult {
    let cli = CliFixture::new()?;
    cli.run(&["init"], 0)?;
    std::fs::write(
        cli.path("home/policy.toml"),
        "data_rights='own_open'\nallow_export=true\nredact_extra_patterns=['command_execution']\n",
    )?;
    cli.collect()?;
    cli.json(&["upload-and-verify", super::CASE])?;
    let events = cli.json(&["read", super::CASE, "--view", "events"])?;
    let body = events["content"].as_str().ok_or("missing events")?;
    assert!(body.contains("[REDACTED:CUSTOM_SECRET]") && !body.contains("command_execution"));
    let stored = docket_index::SqliteIndex::open_readonly(&cli.path("home/index.sqlite"))?
        .get_searchable_card_json(&docket_spec::CaseId::parse(super::CASE)?)?
        .ok_or("card")?;
    let card: docket_spec::CaseCard = serde_json::from_str(&stored)?;
    assert_eq!(card.metrics.tool_calls, 2);
    cli.json(&[
        "export",
        "--format",
        "atif-v2-jsonl",
        "--allow-rights",
        "own-open",
        "--allow-export",
        "--output",
        "calls.jsonl",
    ])?;
    let exported = std::fs::read_to_string(cli.path("calls.jsonl"))?;
    assert!(!exported.contains("command_execution"));
    let row: serde_json::Value =
        serde_json::from_str(exported.lines().nth(1).ok_or("trajectory")?)?;
    assert_eq!(row["trajectory"]["final_metrics"]["total_tool_calls"], 2);
    Ok(())
}
