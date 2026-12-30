use std::fs;
use std::io::Write;

use rusqlite::Connection;
use serde_json::{Value, json};

use super::{CASE, CliFixture, TestResult, TestValue};

fn manifest_sha(cli: &CliFixture) -> TestValue<String> {
    let conn = Connection::open(cli.path("home/index.sqlite"))?;
    let sha: String = conn.query_row(
        "SELECT manifest_sha256 FROM revisions WHERE case_id=?1 AND revision=1",
        [CASE],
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
fn cli_rejects_provenance_and_training_reviews_for_atif_and_swebench() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let review = json!({
        "case_id": CASE,
        "revision": 1,
        "manifest_sha256": manifest_sha(&cli)?,
        "training_eligibility": "approved",
    });
    write_private(&cli, "reviews.jsonl", &serde_json::to_vec(&review)?)?;

    for format in ["atif", "swe-bench"] {
        let _ = cli.run(
            &[
                "export",
                "--format",
                format,
                "--output",
                "rejected-prov",
                "--allow-rights",
                "own-open",
                "--allow-export",
                "--with-provenance",
            ],
            2,
        )?;
        let _ = cli.run(
            &[
                "export",
                "--format",
                format,
                "--output",
                "rejected-reviews",
                "--allow-rights",
                "own-open",
                "--allow-export",
                "--training-reviews",
                "reviews.jsonl",
            ],
            2,
        )?;
    }
    assert!(!cli.path("rejected-prov").exists());
    assert!(!cli.path("rejected-reviews").exists());
    Ok(())
}

#[test]
fn cli_export_baseline_and_with_provenance_behave_as_specified() -> TestResult {
    let cli = CliFixture::uploaded()?;

    let base_report = cli.json(&[
        "export",
        "--format",
        "sft",
        "--output",
        "base.jsonl",
        "--allow-rights",
        "own-open",
        "--allow-export",
        "--case-id",
        CASE,
    ])?;
    assert_eq!(base_report["exported_cases"], 1);
    assert!(base_report.get("skipped_unapproved").is_none());
    let base_row: Value = serde_json::from_slice(&fs::read(cli.path("base.jsonl"))?)?;
    assert!(base_row.get("provenance").is_none());

    let prov_report = cli.json(&[
        "export",
        "--format",
        "sft",
        "--output",
        "prov.jsonl",
        "--allow-rights",
        "own-open",
        "--allow-export",
        "--case-id",
        CASE,
        "--with-provenance",
    ])?;
    assert_eq!(prov_report["exported_cases"], 1);
    assert!(prov_report.get("skipped_unapproved").is_none());
    let prov_row: Value = serde_json::from_slice(&fs::read(cli.path("prov.jsonl"))?)?;
    assert_eq!(prov_row["provenance"]["training_eligibility"], "unknown");
    assert_eq!(prov_row["provenance"]["sensitivity"], "normal");
    assert!(prov_row["provenance"].get("provider").is_none());
    assert!(prov_row["provenance"].get("terms_reference").is_none());
    Ok(())
}

#[test]
fn cli_training_reviews_approve_deny_and_refuse_overwrite() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let sha = manifest_sha(&cli)?;
    let approved = json!({
        "case_id": CASE,
        "revision": 1,
        "manifest_sha256": sha,
        "training_eligibility": "approved",
        "provider": "openai",
        "terms_reference": "tos/enterprise-2026:v1",
    });
    write_private(&cli, "reviews.jsonl", &serde_json::to_vec(&approved)?)?;
    let reviewed_report = cli.json(&[
        "export",
        "--format",
        "sft",
        "--output",
        "reviewed.jsonl",
        "--allow-rights",
        "own-open",
        "--allow-export",
        "--case-id",
        CASE,
        "--training-reviews",
        "reviews.jsonl",
    ])?;
    assert_eq!(reviewed_report["exported_cases"], 1);
    assert_eq!(reviewed_report["skipped_unapproved"], 0);
    let reviewed_row: Value = serde_json::from_slice(&fs::read(cli.path("reviewed.jsonl"))?)?;
    assert_eq!(
        reviewed_row["provenance"]["training_eligibility"],
        "approved"
    );
    assert_eq!(reviewed_row["provenance"]["provider"], "openai");
    assert_eq!(
        reviewed_row["provenance"]["terms_reference"],
        "tos/enterprise-2026:v1"
    );

    let original_bytes = fs::read(cli.path("reviewed.jsonl"))?;
    let _ = cli.run(
        &[
            "export",
            "--format",
            "sft",
            "--output",
            "reviewed.jsonl",
            "--allow-rights",
            "own-open",
            "--allow-export",
            "--case-id",
            CASE,
            "--training-reviews",
            "reviews.jsonl",
        ],
        1,
    )?;
    assert_eq!(fs::read(cli.path("reviewed.jsonl"))?, original_bytes);

    let denied = json!({
        "case_id": CASE,
        "revision": 1,
        "manifest_sha256": sha,
        "training_eligibility": "denied",
    });
    write_private(&cli, "denied.jsonl", &serde_json::to_vec(&denied)?)?;
    let denied_report = cli.json(&[
        "export",
        "--format",
        "sft",
        "--output",
        "denied-out.jsonl",
        "--allow-rights",
        "own-open",
        "--allow-export",
        "--case-id",
        CASE,
        "--training-reviews",
        "denied.jsonl",
    ])?;
    assert_eq!(denied_report["exported_cases"], 0);
    assert_eq!(denied_report["skipped_cases"], 1);
    assert_eq!(denied_report["skipped_unapproved"], 1);
    assert_eq!(fs::metadata(cli.path("denied-out.jsonl"))?.len(), 0);
    Ok(())
}

#[test]
fn cli_rejects_unsafe_or_malformed_training_reviews_without_echoing_canary() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let base_args = [
        "export",
        "--format",
        "sft",
        "--output",
        "out.jsonl",
        "--allow-rights",
        "own-open",
        "--allow-export",
        "--case-id",
        CASE,
        "--training-reviews",
        "reviews.jsonl",
    ];
    let _ = cli.run(&base_args, 2)?;

    let canary = "private-training-review-canary";
    write_private(
        &cli,
        "reviews.jsonl",
        format!(r#"{{"case_id":"{canary}","terms_reference":"tos/../{canary}"}}"#).as_bytes(),
    )?;
    let stderr = cli.run(&base_args, 2)?;
    assert!(!stderr.contains(canary));

    write_private(&cli, "reviews.jsonl", &[0xff, 0xfe])?;
    let _ = cli.run(&base_args, 2)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let valid = json!({
            "case_id": CASE,
            "revision": 1,
            "manifest_sha256": manifest_sha(&cli)?,
            "training_eligibility": "approved",
        });
        write_private(&cli, "reviews.jsonl", &serde_json::to_vec(&valid)?)?;

        fs::set_permissions(cli.path("reviews.jsonl"), fs::Permissions::from_mode(0o644))?;
        let _ = cli.run(&base_args, 2)?;
        fs::set_permissions(cli.path("reviews.jsonl"), fs::Permissions::from_mode(0o600))?;

        fs::rename(cli.path("reviews.jsonl"), cli.path("original.jsonl"))?;
        symlink("original.jsonl", cli.path("reviews.jsonl"))?;
        let _ = cli.run(&base_args, 2)?;

        fs::rename(cli.path("reviews.jsonl"), cli.path("symlink.jsonl"))?;
        fs::hard_link(cli.path("original.jsonl"), cli.path("reviews.jsonl"))?;
        let _ = cli.run(&base_args, 2)?;

        // Named pipe (FIFO) must be rejected without blocking on open/read.
        let fifo = cli.path("fifo.jsonl");
        let status = std::process::Command::new("mkfifo")
            .args(["-m", "0600"])
            .arg(&fifo)
            .status()?;
        assert!(status.success(), "mkfifo failed: {status}");
        let _ = cli.run(
            &[
                "export",
                "--format",
                "sft",
                "--output",
                "out.jsonl",
                "--allow-rights",
                "own-open",
                "--allow-export",
                "--case-id",
                CASE,
                "--training-reviews",
                "fifo.jsonl",
            ],
            2,
        )?;
    }
    assert!(!cli.path("out.jsonl").exists());
    Ok(())
}

#[test]
fn cli_tampered_sqlite_manifest_sha256_fails_closed_for_non_rlvr_training_reviews() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let forged_sha = "f".repeat(64);
    Connection::open(cli.path("home/index.sqlite"))?.execute(
        "UPDATE revisions SET manifest_sha256=?1 WHERE case_id=?2",
        [&forged_sha, CASE],
    )?;
    let review = json!({
        "case_id": CASE,
        "revision": 1,
        "manifest_sha256": forged_sha,
        "training_eligibility": "approved",
    });
    write_private(&cli, "reviews.jsonl", &serde_json::to_vec(&review)?)?;

    for format in ["sft", "dpo", "atif-v2-jsonl", "atif-v2-tar-zst", "parquet"] {
        let out = format!("tampered-{format}");
        let _ = cli.run(
            &[
                "export",
                "--format",
                format,
                "--output",
                &out,
                "--allow-rights",
                "own-open",
                "--allow-export",
                "--case-id",
                CASE,
                "--training-reviews",
                "reviews.jsonl",
            ],
            1,
        )?;
        assert!(!cli.path(&out).exists(), "{format} should not publish");
    }
    Ok(())
}
