use std::fs;
use std::io::Write;

use rusqlite::Connection;
use serde_json::{Value, json};

use super::{CASE, CliFixture, TestResult, TestValue, collect_failure};

fn manifest_sha(cli: &CliFixture, case_id: &str) -> TestValue<String> {
    let conn = Connection::open(cli.path("home/index.sqlite"))?;
    let sha: String = conn.query_row(
        "SELECT manifest_sha256 FROM revisions WHERE case_id=?1 AND revision=1",
        [case_id],
        |row| row.get(0),
    )?;
    Ok(sha)
}

fn write_private(cli: &CliFixture, name: &str, data: &[u8]) -> TestResult {
    let mut opts = fs::OpenOptions::new();
    opts.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(cli.path(name))?.write_all(data)?;
    Ok(())
}

#[test]
fn cli_export_audit_pack_supports_provenance_reviews_split_and_policy_veto() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let sha = manifest_sha(&cli, CASE)?;

    // Rejects --assessments on audit-pack.
    let _ = cli.run(
        &[
            "export",
            "--format",
            "audit-pack",
            "--output",
            "bad.jsonl",
            "--allow-rights",
            "own-open",
            "--allow-export",
            "--assessments",
            "missing.jsonl",
        ],
        2,
    )?;
    assert!(!cli.path("bad.jsonl").exists());

    // Baseline deterministic audit-pack export.
    let report = cli.json(&[
        "export",
        "--format",
        "audit-pack",
        "--output",
        "audit.jsonl",
        "--allow-rights",
        "own-open",
        "--allow-export",
        "--case-id",
        CASE,
    ])?;
    assert_eq!(report["format"], "audit_pack");
    assert_eq!(report["exported_cases"], 1);
    assert_eq!(report["exported_events"], 7);
    assert_eq!(report["skipped_cases"], 0);

    let line = fs::read_to_string(cli.path("audit.jsonl"))?;
    assert_eq!(line.lines().count(), 1);
    let row: Value = serde_json::from_str(&line)?;
    assert_eq!(row["audit_pack_version"], "docket-audit-pack-v1");
    assert_eq!(row["case_id"], CASE);
    assert_eq!(row["revision"], 1);
    assert_eq!(row["manifest_sha256"], sha);
    assert_eq!(row["source"], "t3");
    assert_eq!(row["data_rights"], "own_open");
    assert_eq!(row["metrics"]["event_count"], 7);
    assert_eq!(row["tool_trace_truncated"], false);
    assert!(row["tool_trace"].is_array());
    assert!(row.get("provenance").is_none());

    // Re-exporting to the same path must fail without clobbering (strict_binding).
    let original = fs::read(cli.path("audit.jsonl"))?;
    let _ = cli.run(
        &[
            "export",
            "--format",
            "audit-pack",
            "--output",
            "audit.jsonl",
            "--allow-rights",
            "own-open",
            "--allow-export",
            "--case-id",
            CASE,
        ],
        1,
    )?;
    assert_eq!(fs::read(cli.path("audit.jsonl"))?, original);

    // --with-provenance attaches provenance.
    let prov_report = cli.json(&[
        "export",
        "--format",
        "audit-pack",
        "--output",
        "audit-prov.jsonl",
        "--allow-rights",
        "own-open",
        "--allow-export",
        "--case-id",
        CASE,
        "--with-provenance",
    ])?;
    assert_eq!(prov_report["exported_cases"], 1);
    let prov_row: Value = serde_json::from_slice(&fs::read(cli.path("audit-prov.jsonl"))?)?;
    assert_eq!(prov_row["provenance"]["training_eligibility"], "unknown");
    assert_eq!(prov_row["provenance"]["sensitivity"], "normal");
    Ok(())
}

#[test]
fn cli_export_audit_pack_supports_training_reviews_split_and_policy_veto() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let sha = manifest_sha(&cli, CASE)?;

    let review = json!({
        "case_id": CASE,
        "revision": 1,
        "manifest_sha256": sha,
        "training_eligibility": "approved",
        "provider": "openai",
        "terms_reference": "tos/audit-2026:v1",
    });
    write_private(&cli, "reviews.jsonl", &serde_json::to_vec(&review)?)?;
    let train = cli.json(&[
        "export",
        "--format",
        "audit-pack",
        "--output",
        "audit-train.jsonl",
        "--allow-rights",
        "own-open",
        "--allow-export",
        "--training-reviews",
        "reviews.jsonl",
        "--split",
        "train",
    ])?;
    let eval = cli.json(&[
        "export",
        "--format",
        "audit-pack",
        "--output",
        "audit-eval.jsonl",
        "--allow-rights",
        "own-open",
        "--allow-export",
        "--training-reviews",
        "reviews.jsonl",
        "--split",
        "eval",
    ])?;
    let total_exported = train["exported_cases"].as_u64().unwrap_or(0)
        + eval["exported_cases"].as_u64().unwrap_or(0);
    assert_eq!(total_exported, 1);
    assert_eq!(train["skipped_unapproved"], 0);
    let exported_path = if train["exported_cases"] == 1 {
        cli.path("audit-train.jsonl")
    } else {
        cli.path("audit-eval.jsonl")
    };
    let reviewed_row: Value = serde_json::from_slice(&fs::read(exported_path)?)?;
    assert_eq!(
        reviewed_row["provenance"]["training_eligibility"],
        "approved"
    );
    assert_eq!(reviewed_row["provenance"]["provider"], "openai");

    let repo_id = reviewed_row["repo_id"].as_str().ok_or("missing repo_id")?;
    let policy = format!(
        "allow_export = true\n\n[[repo_rules]]\nmatch = \"{repo_id}\"\nallow_export = false\n"
    );
    write_private(&cli, "home/policy.toml", policy.as_bytes())?;
    let _ = cli.run(
        &[
            "export",
            "--format",
            "audit-pack",
            "--output",
            "vetoed.jsonl",
            "--allow-rights",
            "own-open",
            "--case-id",
            CASE,
        ],
        2,
    )?;
    assert!(!cli.path("vetoed.jsonl").exists());
    Ok(())
}

#[test]
fn cli_audit_pack_enforces_encrypted_manifest_rights_over_downgraded_sqlite() -> TestResult {
    let cli = CliFixture::new()?;
    let private_id = collect_failure(&cli, "priv-case", "own-private", "normal")?;
    let nda_id = collect_failure(&cli, "nda-case", "client-nda", "secret")?;
    let secret_id = collect_failure(&cli, "sec-case", "own-open", "secret")?;

    for id in [&private_id, &nda_id, &secret_id] {
        let verified = cli.json(&["upload-and-verify", id])?;
        assert!(verified["verified_objects"].as_u64().unwrap_or(0) > 0);
    }

    // Directly tamper with real index.sqlite to downgrade every case/revision to own_open/normal.
    {
        let conn = Connection::open(cli.path("home/index.sqlite"))?;
        conn.execute(
            "UPDATE cases SET data_rights = 'own_open', sensitivity = 'normal', allow_export = 1",
            [],
        )?;
        conn.execute(
            "UPDATE revisions SET data_rights = 'own_open', original_data_rights = 'own_open', sensitivity = 'normal', original_sensitivity = 'normal', allow_export = 1",
            [],
        )?;
    }

    // 1) --allow-rights own-open MUST refuse the downgraded own_private case.
    let _ = cli.run(
        &[
            "export",
            "--format",
            "audit-pack",
            "--output",
            "refused-private.jsonl",
            "--allow-rights",
            "own-open",
            "--allow-export",
            "--case-id",
            &private_id,
        ],
        2,
    )?;
    assert!(!cli.path("refused-private.jsonl").exists());

    // 2) --allow-rights own-open,own-private MUST succeed and emit ratcheted own_private.
    let report = cli.json(&[
        "export",
        "--format",
        "audit-pack",
        "--output",
        "ratcheted-private.jsonl",
        "--allow-rights",
        "own-open,own-private",
        "--allow-export",
        "--case-id",
        &private_id,
    ])?;
    assert_eq!(report["exported_cases"], 1);
    let row: Value = serde_json::from_slice(&fs::read(cli.path("ratcheted-private.jsonl"))?)?;
    assert_eq!(row["case_id"], private_id);
    assert_eq!(row["data_rights"], "own_private");

    // 3) Downgraded client_nda and secret cases MUST be refused even with own-open,own-private.
    for (label, id) in [("nda", &nda_id), ("secret", &secret_id)] {
        let out = format!("refused-{label}.jsonl");
        let _ = cli.run(
            &[
                "export",
                "--format",
                "audit-pack",
                "--output",
                &out,
                "--allow-rights",
                "own-open,own-private",
                "--allow-export",
                "--case-id",
                id,
            ],
            2,
        )?;
        assert!(!cli.path(&out).exists(), "{label} should not be exported");
    }
    Ok(())
}
