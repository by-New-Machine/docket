use std::fs;
use std::process::Command;

use rusqlite::Connection;
use serde_json::Value;

use super::{CASE, CliFixture, TestResult, collect_failure};

fn write_claude_revision(cli: &CliFixture, name: &str, text: &str, rights: &str) -> TestResult {
    let dir = cli.path("claude/project");
    fs::create_dir_all(&dir)?;
    let user_event = serde_json::json!({
        "type":"user", "uuid":"u1", "timestamp":"2026-12-03T10:00:00Z",
        "message":{"role":"user","content": text}
    });
    fs::write(dir.join(format!("{name}.jsonl")), format!("{user_event}\n"))?;
    let result = cli.json(&[
        "collect",
        "--claude-session",
        name,
        "--claude-dir",
        "claude",
        "--data-rights",
        rights,
    ])?;
    assert_eq!(result["data_rights"], rights.replace('-', "_"));
    Ok(())
}

fn seed_ratcheted_case(
    cli: &CliFixture,
    secret_case: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    write_claude_revision(cli, "ratchet-case", "RATCHET_REV1_MARKER", "own-open")?;
    let ratchet_list = cli.json(&["list", "--limit", "10"])?;
    let ratchet_id = ratchet_list
        .as_array()
        .and_then(|rows| {
            rows.iter()
                .find(|r| {
                    r["case_id"]
                        .as_str()
                        .is_some_and(|id| id != CASE && id != secret_case)
                })
                .and_then(|r| r["case_id"].as_str())
        })
        .ok_or("missing ratchet case id")?
        .to_owned();
    cli.run(
        &[
            "upload-and-verify",
            &ratchet_id,
            "--revision",
            "1",
            "--purge-staging",
        ],
        0,
    )?;
    write_claude_revision(cli, "ratchet-case", "RATCHET_REV2_SECRET", "client-nda")?;
    cli.run(
        &[
            "upload-and-verify",
            &ratchet_id,
            "--revision",
            "2",
            "--purge-staging",
        ],
        0,
    )?;
    Ok(ratchet_id)
}

#[test]
fn rebuild_local_cas_restores_search_export_and_preserves_vault_only_ratchet() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let secret_case = collect_failure(&cli, "secret-case", "client-nda", "secret")?;
    cli.run(&["upload-and-verify", &secret_case, "--purge-staging"], 0)?;
    let ratchet_id = seed_ratcheted_case(&cli, &secret_case)?;

    // Destroy index.sqlite and take raw.agekey completely offline.
    for name in [
        "home/index.sqlite",
        "home/index.sqlite-wal",
        "home/index.sqlite-shm",
    ] {
        let p = cli.path(name);
        if p.exists() {
            fs::remove_file(p)?;
        }
    }
    fs::rename(
        cli.path("home/keys/raw.agekey"),
        cli.path("offline-raw.agekey"),
    )?;

    let report = cli.json(&["index", "rebuild", "--apply"])?;
    assert_eq!(report["applied"], true);
    assert_eq!(report["cases"], 3);
    assert_eq!(report["revisions"], 4);
    assert_eq!(report["verified_revisions"], 4);
    assert_eq!(report["unverified_revisions"], 0);
    assert_eq!(report["vault_only_cases"], 2);

    // Rebuilt snapshot is standalone DELETE mode without WAL sidecars.
    let conn = Connection::open(cli.path("home/index.sqlite"))?;
    let mode: String = conn.pragma_query_value(None, "journal_mode", |r| r.get(0))?;
    assert_eq!(mode.to_ascii_lowercase(), "delete");
    drop(conn);
    assert!(!cli.path("home/index.sqlite-wal").exists());

    // Raw SQLite file bytes must never contain any vault_only text from either restricted case.
    let db_bytes = fs::read(cli.path("home/index.sqlite"))?;
    for forbidden in [
        b"HTTP 403".as_slice(),
        b"RATCHET_REV1_MARKER".as_slice(),
        b"RATCHET_REV2_SECRET".as_slice(),
    ] {
        assert!(
            !db_bytes.windows(forbidden.len()).any(|w| w == forbidden),
            "leaked forbidden bytes into rebuilt index.sqlite"
        );
    }

    // Search, read, and export work cleanly for own_open, while vault_only cases are denied.
    let found = cli.json(&["search", "TLS"])?;
    assert!(
        found
            .as_array()
            .is_some_and(|rows| rows.len() == 1 && rows[0]["case_id"] == CASE),
        "{found}"
    );
    let read_out = cli.run(&["read", CASE, "--view", "card"], 0)?;
    assert!(read_out.contains("<untrusted_case_data"));
    cli.run(&["read", &secret_case], 1)?;
    cli.run(&["read", &ratchet_id], 1)?;

    let export_out = cli.path("rebuilt-export.parquet");
    let export_report = cli.json(&[
        "export",
        "--format",
        "parquet",
        "--case-id",
        CASE,
        "--allow-rights",
        "own-open",
        "--allow-export",
        "--output",
        &export_out.to_string_lossy(),
    ])?;
    assert_eq!(export_report["exported_cases"], 1);
    assert_eq!(export_report["skipped_cases"], 0);
    Ok(())
}

#[test]
fn rebuild_marks_missing_or_forged_proof_unverified_and_blocks_export() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let proof_path = cli.path(&format!("home/vault/proofs/{CASE}/rev-1.proof.json"));
    assert!(proof_path.is_file());

    // Tamper proof snapshot_id -> rebuild records UploadedPrimary, not RestoredVerified.
    let mut proof: Value = serde_json::from_slice(&fs::read(&proof_path)?)?;
    proof["snapshot_id"] = serde_json::json!("0000000000000000");
    fs::write(&proof_path, serde_json::to_vec(&proof)?)?;
    fs::remove_file(cli.path("home/index.sqlite"))?;

    let report = cli.json(&["index", "rebuild", "--apply"])?;
    assert_eq!(report["verified_revisions"], 0);
    assert_eq!(report["unverified_revisions"], 1);

    let export_out = cli.path("blocked-export.parquet");
    let err = cli.run(
        &[
            "export",
            "--format",
            "parquet",
            "--case-id",
            CASE,
            "--allow-rights",
            "own-open",
            "--allow-export",
            "--output",
            &export_out.to_string_lossy(),
        ],
        1,
    )?;
    assert_ne!(err, "");

    // Missing proof behaves identically.
    fs::remove_file(&proof_path)?;
    fs::remove_file(cli.path("home/index.sqlite"))?;
    let report = cli.json(&["index", "rebuild", "--apply"])?;
    assert_eq!(report["verified_revisions"], 0);
    assert_eq!(report["unverified_revisions"], 1);
    Ok(())
}

#[test]
fn rebuild_preserves_local_ratchet_unless_fresh_and_refuses_symlink_or_bad_meta() -> TestResult {
    let cli = CliFixture::uploaded()?;

    // Simulate a local-only policy ratchet in index.sqlite (tighter than CAS manifest).
    let conn = Connection::open(cli.path("home/index.sqlite"))?;
    conn.execute(
        "UPDATE cases SET data_rights = 'client_nda', sensitivity = 'secret', allow_export = 0 WHERE case_id = ?1",
        [CASE],
    )?;
    drop(conn);

    // Default rebuild preserves the stricter local floor.
    let preserved = cli.json(&["index", "rebuild", "--apply"])?;
    assert_eq!(preserved["preserved_local_ratchets"], 1);
    assert_eq!(preserved["vault_only_cases"], 1);
    cli.run(&["read", CASE], 1)?;

    // Passing --fresh discards the local-only floor and restores CAS classification.
    let fresh = cli.json(&["index", "rebuild", "--apply", "--fresh"])?;
    assert_eq!(fresh["preserved_local_ratchets"], 0);
    assert_eq!(fresh["vault_only_cases"], 0);
    cli.run(&["read", CASE, "--view", "card"], 0)?;

    // Symlink target must fail closed without touching the link target.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sentinel = cli.path("sentinel.txt");
        fs::write(&sentinel, "untouched")?;
        let link = cli.path("index-link.sqlite");
        symlink(&sentinel, &link)?;
        let err = cli.run(
            &["index", "rebuild", "--output", &link.to_string_lossy()],
            1,
        )?;
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(fs::read_to_string(&sentinel)?, "untouched");
    }

    // Mismatched vault.meta.json must fail closed.
    let meta_path = cli.path("home/vault/vault.meta.json");
    let mut meta: Value = serde_json::from_slice(&fs::read(&meta_path)?)?;
    meta["sanitized_recipient"] = serde_json::json!("age1wrongrecipient");
    fs::write(&meta_path, serde_json::to_vec(&meta)?)?;
    let out_path = cli.path("should-not-exist.sqlite");
    cli.run(
        &["index", "rebuild", "--output", &out_path.to_string_lossy()],
        1,
    )?;
    assert!(!out_path.exists());
    Ok(())
}

#[test]
fn rebuild_from_replicated_secondary_preserves_verified_state() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let replica = cli.path("replica-vault");
    cli.run(
        &[
            "replicate",
            CASE,
            "--secondary-dir",
            &replica.to_string_lossy(),
        ],
        0,
    )?;

    // Rebuild directly from the replicated secondary vault with raw.agekey offline.
    fs::rename(
        cli.path("home/keys/raw.agekey"),
        cli.path("offline-raw.agekey"),
    )?;
    let out_db = cli.path("replica-rebuilt.sqlite");
    let report = cli.json(&[
        "--vault-dir",
        &replica.to_string_lossy(),
        "index",
        "rebuild",
        "--output",
        &out_db.to_string_lossy(),
        "--fresh",
    ])?;
    assert_eq!(report["cases"], 1);
    assert_eq!(report["verified_revisions"], 1);
    assert_eq!(report["unverified_revisions"], 0);
    assert!(out_db.is_file());
    Ok(())
}

#[test]
fn doctor_flags_orphaned_staging_dirs_without_leaking_case_ids() -> TestResult {
    let cli = CliFixture::new()?;
    cli.run(&["init"], 0)?;
    let orphan_id = "2026-12-03_secret_deadbeef";
    let orphan_dir = cli.path(&format!("home/staging/cases/{orphan_id}/rev-1"));
    fs::create_dir_all(&orphan_dir)?;
    fs::write(orphan_dir.join("manifest.json"), "{}")?;

    let out = Command::new(env!("CARGO_BIN_EXE_docket"))
        .current_dir(cli.0.path())
        .args(["--vault-home", "home", "--json", "doctor"])
        .output()?;
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8(out.stdout)?;
    assert!(!stdout.contains(orphan_id), "leaked case id: {stdout}");
    let report: Value = serde_json::from_str(&stdout)?;
    let check = report["checks"]
        .as_array()
        .and_then(|arr| arr.iter().find(|c| c["name"] == "staging_orphans"))
        .ok_or("missing staging_orphans check")?;
    assert_eq!(check["status"], "fail");

    fs::remove_dir_all(cli.path(&format!("home/staging/cases/{orphan_id}")))?;
    let clean = Command::new(env!("CARGO_BIN_EXE_docket"))
        .current_dir(cli.0.path())
        .args(["--vault-home", "home", "--json", "doctor"])
        .output()?;
    assert!(clean.status.success());
    Ok(())
}

fn find_first_object(
    root: &std::path::Path,
) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    for prefix in fs::read_dir(root)? {
        let prefix = prefix?;
        if prefix.file_type()?.is_dir() {
            for entry in fs::read_dir(prefix.path())? {
                let entry = entry?;
                if entry.file_type()?.is_file() {
                    return Ok(entry.path());
                }
            }
        }
    }
    Err("no CAS object found".into())
}

#[test]
fn rebuild_fails_on_missing_sanitized_blob_and_downgrades_missing_raw_object() -> TestResult {
    let cli = CliFixture::new()?;
    let big_payload = "x".repeat(9_000);
    write_claude_revision(&cli, "blob-case", &big_payload, "own-open")?;
    let list = cli.json(&["list", "--limit", "5"])?;
    let case_id = list[0]["case_id"]
        .as_str()
        .ok_or("missing case_id")?
        .to_owned();
    let uploaded = cli.json(&["upload-and-verify", &case_id])?;
    assert!(
        uploaded["verified_objects"].as_u64().unwrap_or(0) >= 4,
        "expected raw + card + events + offloaded blob: {uploaded}"
    );

    // Removing a raw object must downgrade rebuild verification to UploadedPrimary.
    let raw_obj = find_first_object(&cli.path("home/vault/objects/raw"))?;
    let raw_backup = cli.path("raw-backup.age");
    fs::rename(&raw_obj, &raw_backup)?;
    fs::remove_file(cli.path("home/index.sqlite"))?;

    let downgraded = cli.json(&["index", "rebuild", "--apply"])?;
    assert_eq!(downgraded["verified_revisions"], 0);
    assert_eq!(downgraded["unverified_revisions"], 1);
    fs::rename(&raw_backup, &raw_obj)?;

    // Removing an offloaded sanitized blob must fail rebuild closed.
    let manifest_bytes =
        fs::read(cli.path(&format!("home/staging/cases/{case_id}/rev-1/manifest.json")))?;
    let manifest: Value = serde_json::from_slice(&manifest_bytes)?;
    let blob_b3 = manifest["files_blake3"]
        .as_object()
        .and_then(|map| {
            map.iter()
                .find(|(k, _)| k.starts_with("sanitized/blobs/"))
                .and_then(|(_, v)| v.as_str())
        })
        .ok_or("missing offloaded blob digest")?;
    let blob_obj = cli.path(&format!(
        "home/vault/objects/sanitized/{}/{blob_b3}.zst.age",
        &blob_b3[..2]
    ));
    assert!(blob_obj.is_file());
    fs::remove_file(&blob_obj)?;
    fs::remove_file(cli.path("home/index.sqlite"))?;

    let err = cli.run(&["index", "rebuild", "--apply"], 1)?;
    assert!(err.contains("sanitized/blobs/"), "{err}");
    Ok(())
}

#[test]
fn rebuild_output_preserves_target_ratchet_allows_bare_path_and_sync_stays_idempotent() -> TestResult
{
    let cli = CliFixture::new()?;
    write_claude_revision(&cli, "standalone-sync", "steady content", "own-open")?;
    let list = cli.json(&["list", "--limit", "5"])?;
    let case_id = list[0]["case_id"]
        .as_str()
        .ok_or("missing case_id")?
        .to_owned();
    cli.run(&["upload-and-verify", &case_id], 0)?;

    // Bare relative --output filename works.
    let out = cli.json(&["index", "rebuild", "--output", "standalone.sqlite"])?;
    assert_eq!(out["cases"], 1);
    assert!(cli.path("standalone.sqlite").is_file());

    // Locally ratchet standalone.sqlite, delete home/index.sqlite, and rebuild onto standalone.sqlite.
    let conn = Connection::open(cli.path("standalone.sqlite"))?;
    conn.execute(
        "UPDATE cases SET data_rights = 'client_nda', sensitivity = 'secret', allow_export = 0 WHERE case_id = ?1",
        [&case_id],
    )?;
    drop(conn);
    fs::remove_file(cli.path("home/index.sqlite"))?;

    let preserved = cli.json(&["index", "rebuild", "--output", "standalone.sqlite"])?;
    assert_eq!(preserved["preserved_local_ratchets"], 1);
    assert_eq!(preserved["vault_only_cases"], 1);

    // Rebuild home index and confirm incremental sync skips the unchanged standalone session.
    cli.json(&["index", "rebuild", "--apply", "--fresh"])?;
    let sync = cli.json(&["sync", "--source", "claude", "--claude-dir", "claude"])?;
    assert_eq!(sync["collected"], 0, "{sync}");
    assert_eq!(sync["skipped"], 1, "{sync}");

    // Active non-empty rollback journal must fail closed without touching target.
    let journal = cli.path("home/index.sqlite-journal");
    fs::write(&journal, b"active-journal")?;
    let j_err = cli.run(&["index", "rebuild", "--apply", "--fresh"], 1)?;
    assert!(j_err.contains("rollback journal"), "{j_err}");
    fs::remove_file(&journal)?;

    // Symlinked vault_dir must fail `status --json` instead of returning vault_meta: null.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let real_vault = cli.path("moved-vault");
        fs::rename(cli.path("home/vault"), &real_vault)?;
        symlink(&real_vault, cli.path("home/vault"))?;
        cli.run(&["--json", "status"], 1)?;
    }
    Ok(())
}
