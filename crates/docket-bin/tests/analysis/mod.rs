use super::{CASE, CliFixture, TestResult, collect_failure};
use serde_json::Value;
use std::fs;

#[test]
fn export_cli_writes_all_formats_with_explicit_rights_and_filters() -> TestResult {
    let cli = CliFixture::uploaded()?;
    fs::rename(cli.path("home/keys/raw.agekey"), cli.path("offline-key"))?;
    let assertion = super::evidence::assessment(&cli)?;
    super::evidence::write_private(&cli, "decisions.jsonl", &serde_json::to_vec(&assertion)?)?;
    for (format, reported, field) in [
        ("parquet", "parquet", ""),
        ("atif", "atif_json", "steps"),
        ("atif-v2-jsonl", "atif_v2_jsonl", "steps"),
        ("atif-v2-tar-zst", "atif_v2_tar_zst", ""),
        ("sft", "sft_jsonl", "messages"),
        ("dpo", "dpo_jsonl", "chosen"),
        ("rlvr", "rlvr_jsonl", "reward"),
        ("swe-bench", "swe_bench", "problem_statement"),
    ] {
        let mut args = vec![
            "export",
            "--format",
            format,
            "--output",
            format,
            "--allow-rights",
            "own-open",
            "--allow-export",
            "--case-id",
            CASE,
            "--case-id",
            CASE,
            "--repo",
            "github.com/acme/demo-repo",
            "--outcome",
            "success",
            "--limit",
            "1",
        ];
        let mut expected = serde_json::json!({
            "format": reported, "output_path": format, "exported_cases": 1,
            "exported_events": 7, "skipped_cases": 0
        });
        if format == "rlvr" {
            args.extend(["--assessments", "decisions.jsonl"]);
            expected["skipped_unassessed"] = Value::from(0);
        }
        assert_eq!(cli.json(&args)?, expected);
        let bytes = fs::read(cli.path(format))?;
        if format == "parquet" {
            assert!(bytes.starts_with(b"PAR1") && bytes.ends_with(b"PAR1"));
            continue;
        }
        if format == "atif-v2-tar-zst" {
            // Standard zstd frame magic (0xFD2FB528 LE) wrapping POSIX ustar tar archive.
            assert!(bytes.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]));
            continue;
        }
        if format == "atif-v2-jsonl" {
            let text = std::str::from_utf8(&bytes)?;
            let lines: Vec<Value> = text
                .lines()
                .map(serde_json::from_str)
                .collect::<Result<_, _>>()?;
            assert_eq!(lines.len(), 2);
            assert_eq!(lines[0]["type"], "meta");
            assert_eq!(lines[0]["meta"]["schema_version"], "ATIF-v2.0");
            assert_eq!(lines[1]["type"], "trajectory");
            assert_eq!(lines[1]["trajectory"]["session_id"], CASE);
            assert!(!lines[1]["trajectory"][field].is_null());
            continue;
        }
        let doc: Value = serde_json::from_slice(&bytes)?;
        let row = if format == "atif" { &doc[0] } else { &doc };
        assert_eq!(
            row.get("case_id").or_else(|| row.get("instance_id")),
            Some(&Value::from(CASE))
        );
        assert!(!row[field].is_null());
        if matches!(format, "atif" | "sft") {
            assert_eq!(row[field].as_array().map(Vec::len), Some(7));
        }
    }
    Ok(())
}

#[test]
fn export_cli_policy_denials_precede_output_and_cannot_be_overridden() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let base = ["export", "--format", "sft", "--output", "data.jsonl"];
    let allowed = ["--allow-rights", "own-open"];
    let policy = cli.path("home/policy.toml");
    let file = cli.path("data.jsonl");
    for flags in [
        &allowed[..],
        &["--allow-export", "--allow-rights", "client-nda"],
        &["--allow-export", "--allow-rights", "own-open,client-nda"],
        &[
            "--allow-export",
            "--allow-rights",
            "own-open",
            "--allow-rights",
            "client-nda",
        ],
    ] {
        let error = cli.run(&[&base[..], flags].concat(), 2)?;
        assert!(error.contains("export refused"), "{error}");
        assert!(!file.exists());
    }
    let empty = cli.run(&[&base[..], &["--allow-export"]].concat(), 2)?;
    assert!(empty.contains("at least one"));
    let enabled = [&base[..], &allowed, &["--allow-export"]].concat();
    for policy_text in [
        "allow_export = false",
        "schema_version = \"0.2\"",
        "allow_export = \"private-fixture-marker\"",
    ] {
        fs::write(&policy, policy_text)?;
        assert!(!cli.run(&enabled, 2)?.contains("private-fixture-marker"));
        assert!(!file.exists());
    }
    fs::write(policy, "allow_export = true")?;
    for rights in [
        &["--allow-rights", "own-open,own-private"][..],
        &[
            "--allow-rights",
            "own-private",
            "--allow-rights",
            "own-open",
        ],
    ] {
        let report = cli.json(&[&base[..], rights].concat())?;
        assert_eq!(report["exported_cases"], 1);
    }
    let existing = fs::read(&file)?;
    for invalid in [
        &["--case-id", "../escape"][..],
        &["--allow-rights", "client-nda"],
    ] {
        cli.run(&[&base[..], &allowed, invalid].concat(), 2)?;
        assert_eq!(fs::read(&file)?, existing);
    }
    for filter in [
        ["--limit", "0"],
        ["--repo", "other"],
        ["--outcome", "other"],
    ] {
        let result = cli.json(&[&base[..], &allowed, &filter].concat())?;
        assert_eq!(result["exported_cases"], 0);
        assert_eq!(fs::metadata(&file)?.len(), 0);
    }
    Ok(())
}

#[test]
fn improve_cli_validates_flags_before_opening_an_uninitialized_home() -> TestResult {
    let cli = CliFixture::new()?;
    for subcommand in ["cluster", "propose", "eval"] {
        cli.run(&["improve", subcommand, "--min-cases", "0"], 2)?;
    }
    for ratio in ["0", "51"] {
        cli.run(&["improve", "eval", "--holdout-ratio", ratio], 2)?;
    }
    for ratio in ["1", "50"] {
        cli.run(&["improve", "eval", "--holdout-ratio", ratio], 1)?;
    }
    assert!(!cli.path("home").exists());
    Ok(())
}

#[test]
fn improve_cli_reports_a_read_failure_for_a_missing_sqlite_schema() -> TestResult {
    let cli = CliFixture::new()?;
    fs::create_dir(cli.path("home"))?;
    fs::File::create(cli.path("home/index.sqlite"))?;
    for subcommand in ["cluster", "propose", "eval"] {
        let diagnostic = cli.run(&["improve", subcommand], 1)?;
        assert!(diagnostic.contains("cannot list searchable cards"));
    }
    Ok(())
}

#[test]
fn improve_cli_keeps_restricted_cases_out_of_clusters_drafts_and_eval() -> TestResult {
    let cli = CliFixture::new()?;
    let mut ids = [
        collect_failure(&cli, "issue-one", "own-open", "normal")?,
        collect_failure(&cli, "issue-two", "own-private", "normal")?,
    ];
    ids.sort();
    let baseline = cli.json(&["improve", "eval"])?;
    assert_eq!(baseline["total_searchable_cases"], 2);
    let hidden = [
        collect_failure(&cli, "issue-nda", "client-nda", "secret")?,
        collect_failure(&cli, "issue-secret", "own-open", "secret")?,
    ];
    let clusters = cli.json(&["improve", "cluster"])?;
    let tags = ["tls_protocol_error", "tuf_provenance_error"];
    assert_eq!(clusters.as_array().map(Vec::len), Some(tags.len()));
    let proposed = cli.json(&["improve", "propose", "--output-dir", "drafts"])?;
    assert_eq!(proposed.as_array().map(Vec::len), Some(tags.len()));
    assert_eq!(fs::read_dir(cli.path("drafts"))?.count(), tags.len());
    let markdown = cli.run(&["improve", "propose"], 0)?;
    for (i, tag) in tags.iter().enumerate() {
        assert_eq!(clusters[i]["error_tag"], *tag);
        assert_eq!(clusters[i]["case_ids"], serde_json::json!(ids));
        let proposal = &proposed[i];
        assert_eq!(proposal["error_tag"], *tag);
        let id = proposal["proposal_id"]
            .as_str()
            .ok_or("missing proposal ID")?;
        let text = fs::read_to_string(cli.path(&format!("drafts/{id}.md")))?;
        assert_eq!(proposal["markdown"], text);
        assert!(markdown.contains(&text));
        assert!(text.contains("Never Auto-Applied"));
        for case in &ids {
            assert!(text.contains(case));
        }
    }
    for case in &hidden {
        assert!(!clusters.to_string().contains(case));
        assert!(!proposed.to_string().contains(case));
        assert!(!markdown.contains(case));
    }
    assert_eq!(cli.json(&["improve", "eval"])?, baseline);
    assert_eq!(
        cli.json(&["improve", "cluster", "--min-cases", "3"])?,
        serde_json::json!([])
    );
    assert!(cli.run(&["improve", "cluster"], 0)?.contains(tags[0]));
    assert!(
        cli.run(&["improve", "eval", "--holdout-ratio", "25"], 0)?
            .contains("holdout")
    );
    cli.run(&["improve", "cluster", "--min-cases", "0"], 2)?;
    cli.run(&["improve", "eval", "--holdout-ratio", "51"], 2)?;
    Ok(())
}

#[test]
fn export_cli_rejects_restricted_explicit_ids_even_after_limit() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let restricted = collect_failure(&cli, "private-case", "client-nda", "secret")?;
    let args = [
        "export",
        "--format",
        "atif",
        "--output",
        "out",
        "--allow-export",
        "--allow-rights",
        "own-open",
        "--limit",
        "1",
    ];
    let error = cli.run(
        &[&args[..], &["--case-id", CASE, "--case-id", &restricted]].concat(),
        2,
    )?;
    assert!(error.contains("export refused"));
    assert!(!cli.path("out").exists());
    let report = cli.json(&args)?;
    assert_eq!(report["exported_cases"], 1);
    assert_eq!(report["skipped_cases"], 1);
    assert!(!fs::read_to_string(cli.path("out"))?.contains(&restricted));
    Ok(())
}

#[test]
fn export_distinguishes_unverified_and_missing_explicit_cases() -> TestResult {
    let cli = CliFixture::new()?;
    cli.collect()?;
    for (id, detail) in [
        (CASE, "upload-and-verify"),
        ("2026-12-03_t3_abcdef12", "not found"),
    ] {
        let diagnostic = cli.run(
            &[
                "export",
                "--format",
                "atif",
                "--output",
                "out",
                "--allow-export",
                "--allow-rights",
                "own-open",
                "--case-id",
                id,
                "--json",
            ],
            1,
        )?;
        let result: Value = serde_json::from_str(&diagnostic)?;
        assert!(
            result["error"]
                .as_str()
                .is_some_and(|msg| msg.contains(id) && msg.contains(detail)),
            "{diagnostic}"
        );
        assert!(!cli.path("out").exists());
    }
    Ok(())
}

#[test]
fn improve_filters_apply_to_clusters_proposals_and_evaluation() -> TestResult {
    let cli = CliFixture::new()?;
    let open = collect_failure(&cli, "open", "own-open", "normal")?;
    let private = collect_failure(&cli, "private", "own-private", "normal")?;
    for cmd in ["cluster", "propose"] {
        let args = ["improve", cmd, "--min-cases", "1"];
        let only = cli
            .json(&[&args[..], &["--allow-rights", "own-private"]].concat())?
            .to_string();
        assert!(only.contains(&private) && !only.contains(&open));
        let both = cli.json(&[&args[..], &["--allow-rights", "own-open,own-private"]].concat())?;
        assert_eq!(
            cli.json(
                &[
                    &args[..],
                    &[
                        "--allow-rights",
                        "own-open",
                        "--allow-rights",
                        "own-private"
                    ]
                ]
                .concat()
            )?,
            both
        );
        assert!(both.to_string().contains(&open));
        assert_eq!(
            cli.json(&[&args[..], &["--repo", "other"]].concat())?,
            serde_json::json!([])
        );
        cli.run(&[&args[..], &["--allow-rights", "client-nda"]].concat(), 2)?;
    }
    assert_eq!(
        cli.json(&["improve", "--allow-rights", "own-open", "eval"])?["total_searchable_cases"],
        1
    );
    assert_eq!(
        cli.json(&["improve", "eval", "--repo", "other"])?["total_searchable_cases"],
        0
    );
    Ok(())
}

#[test]
fn improve_cli_fails_closed_on_corrupt_card_json_under_repo_policy() -> TestResult {
    let cli = CliFixture::new()?;
    let id = collect_failure(&cli, "corrupt-card", "own-open", "normal")?;
    fs::write(
        cli.path("home/policy.toml"),
        "schema_version = \"0.2\"\n\n[[repo_rules]]\npattern = \"github.com/secret/*\"\ndata_rights = \"client_nda\"\n",
    )?;
    let conn = rusqlite::Connection::open(cli.path("home/index.sqlite"))?;
    let updated = conn.execute(
        "UPDATE cases SET card_json = '{corrupt' WHERE case_id = ?1",
        [id.as_str()],
    )?;
    assert_eq!(updated, 1);
    drop(conn);
    let err = cli.run(&["improve", "cluster", "--min-cases", "1"], 1)?;
    assert!(err.contains("cannot list searchable cards"), "{err}");
    Ok(())
}

#[test]
fn search_events_cli_finds_event_bodies_and_excludes_restricted_cases() -> TestResult {
    let cli = CliFixture::new()?;
    let open_id = collect_failure(&cli, "evt-open", "own-open", "normal")?;
    let nda_id = collect_failure(&cli, "evt-nda", "client-nda", "secret")?;

    let hits = cli.json(&["search", "--events", "TLS"])?;
    let rows = hits.as_array().ok_or("expected JSON array")?;
    assert_ne!(rows.len(), 0);
    assert!(rows.iter().all(|row| row["case_id"] == open_id));
    assert!(rows.iter().all(|row| row["case_id"] != nda_id));
    assert!(rows.iter().any(|row| row["seq"].as_u64().is_some()));

    let nda_hits = cli.json(&["search", "--events", "--case", &nda_id])?;
    assert_eq!(nda_hits, serde_json::json!([]));

    let text = cli.run(&["search", "--events", "TLS"], 0)?;
    assert!(text.contains(&open_id));
    assert!(!text.contains(&nda_id));

    cli.run(&["search", "--tool", "shell"], 2)?;
    cli.run(&["search", "--events", "--outcome", "failed"], 2)?;
    Ok(())
}

#[test]
fn improve_costs_cli_summarizes_searchable_cases_and_blocks_client_nda() -> TestResult {
    let cli = CliFixture::new()?;
    let _open_id = collect_failure(&cli, "cost-open", "own-open", "normal")?;
    let _nda_id = collect_failure(&cli, "cost-nda", "client-nda", "secret")?;

    let report = cli.json(&["improve", "costs"])?;
    assert_eq!(report["total_cases"], 1);
    let text = cli.run(&["improve", "costs"], 0)?;
    assert!(text.contains("1 cases"));
    assert!(text.contains("loop burn"));

    cli.run(&["improve", "--allow-rights", "client-nda", "costs"], 2)?;
    Ok(())
}

#[test]
fn export_split_requires_valid_flags_before_output() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let base = [
        "export",
        "--format",
        "sft",
        "--output",
        "data.jsonl",
        "--allow-rights",
        "own-open",
        "--allow-export",
    ];
    for (flags, diagnostic) in [
        (&["--eval-ratio", "0.1"][..], "--split"),
        (&["--split-seed", "0"], "--split"),
        (&["--split", "other"], "invalid value"),
        (&["--split", "train", "--split-seed=-1"], "invalid value"),
        (
            &["--split", "eval", "--split-seed", "18446744073709551616"],
            "invalid value",
        ),
    ] {
        let error = cli.run(&[&base[..], flags].concat(), 2)?;
        assert!(error.contains(diagnostic), "{error}");
        assert!(!cli.path("data.jsonl").exists());
    }
    for ratio in [
        "",
        "0",
        "1",
        "1.5",
        "-0.1",
        "0.000000",
        "NaN",
        "inf",
        "1e-1",
        "0.1234567",
    ] {
        let error = cli.run(
            &[
                &base[..],
                &["--split", "train", &format!("--eval-ratio={ratio}")],
            ]
            .concat(),
            2,
        )?;
        assert!(error.contains("invalid value"), "{error}");
        assert!(!cli.path("data.jsonl").exists());
    }
    Ok(())
}

#[test]
fn export_split_defaults_and_empty_output() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let base = [
        "export",
        "--format",
        "sft",
        "--allow-rights",
        "own-open",
        "--allow-export",
        "--output",
    ];
    let full = cli.json(&[&base[..], &["all"]].concat())?;
    assert!(full.get("split").is_none());
    let mut union = Vec::new();
    for split in ["train", "eval"] {
        let report = cli.json(&[&base[..], &[split, "--split", split]].concat())?;
        let stats = &report["split"];
        assert_eq!(stats["split"], split);
        assert_eq!(stats["seed"], 0);
        assert_eq!(stats["eval_ratio"], "0.1");
        assert_eq!(stats["cases_without_repo"], 0);
        assert_eq!(report["skipped_cases"], 0);
        assert_eq!(report["exported_cases"], stats[format!("{split}_cases")]);
        assert_eq!(stats["train_cases"], stats["train_repos"]);
        assert_eq!(stats["eval_cases"], stats["eval_repos"]);
        let bytes = fs::read(cli.path(split))?;
        assert_eq!(bytes.is_empty(), report["exported_cases"] == 0);
        union.extend(bytes);
    }
    assert_eq!(union, fs::read(cli.path("all"))?);
    let custom = cli.json(
        &[
            &base[..],
            &[
                "custom",
                "--split",
                "eval",
                "--split-seed",
                "18446744073709551615",
                "--eval-ratio",
                "0.000001",
            ],
        ]
        .concat(),
    )?;
    assert_eq!(custom["split"]["seed"], u64::MAX);
    assert_eq!(custom["split"]["eval_ratio"], "0.000001");
    Ok(())
}

fn create_git_repo(
    cli: &CliFixture,
    rel: &str,
    remote_url: &str,
) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    let repo = cli.path(rel);
    fs::create_dir_all(repo.join(".git"))?;
    fs::write(
        repo.join(".git/config"),
        format!("[remote \"origin\"]\n\turl = {remote_url}\n"),
    )?;
    Ok(repo)
}

fn write_and_collect_claude(
    cli: &CliFixture,
    name: &str,
    repo: &std::path::Path,
    lines: &[Value],
    rights: &str,
    sensitivity: &str,
    upload: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    let dir = cli.path("claude/proj");
    fs::create_dir_all(&dir)?;
    let cwd = repo.display().to_string();
    let mut body = String::new();
    for line in lines {
        let mut entry = line.clone();
        if let Some(obj) = entry.as_object_mut() {
            obj.insert("cwd".into(), Value::from(cwd.clone()));
        }
        body.push_str(&serde_json::to_string(&entry)?);
        body.push('\n');
    }
    fs::write(dir.join(format!("{name}.jsonl")), body)?;
    let collected = cli.json(&[
        "collect",
        "--claude-session",
        name,
        "--claude-dir",
        "claude",
        "--data-rights",
        rights,
        "--sensitivity",
        sensitivity,
    ])?;
    let case_id = collected["case_id"]
        .as_str()
        .ok_or("missing case_id")?
        .to_owned();
    if upload {
        cli.json(&["upload-and-verify", &case_id])?;
    }
    Ok(case_id)
}

fn waste_and_skill_session_lines(skill_name: &str, fail_cmd: &str) -> Vec<Value> {
    vec![
        serde_json::json!({
            "type": "user", "uuid": "u0", "timestamp": "2026-12-03T10:00:00Z",
            "message": { "role": "user", "content": "Fix build and check guide" }
        }),
        // Skill load via SKILL.md read
        serde_json::json!({
            "type": "assistant", "uuid": "a0", "timestamp": "2026-12-03T10:00:01Z",
            "message": { "role": "assistant", "content": [
                { "type": "tool_use", "id": "sk1", "name": "Read", "input": { "file_path": format!("skills/{skill_name}/SKILL.md") } }
            ] }
        }),
        // 3 failing identical Bash calls -> 1 rework loop (2 wasted calls)
        serde_json::json!({
            "type": "assistant", "uuid": "a1", "timestamp": "2026-12-03T10:00:02Z",
            "message": { "role": "assistant", "content": [
                { "type": "tool_use", "id": "b1", "name": "Bash", "input": { "command": fail_cmd } }
            ] }
        }),
        serde_json::json!({
            "type": "user", "uuid": "tr1", "timestamp": "2026-12-03T10:00:03Z",
            "message": { "role": "user", "content": [
                { "type": "tool_result", "tool_use_id": "b1", "is_error": true, "content": "failed" }
            ] }
        }),
        serde_json::json!({
            "type": "assistant", "uuid": "a2", "timestamp": "2026-12-03T10:00:04Z",
            "message": { "role": "assistant", "content": [
                { "type": "tool_use", "id": "b2", "name": "Bash", "input": { "command": fail_cmd } }
            ] }
        }),
        serde_json::json!({
            "type": "user", "uuid": "tr2", "timestamp": "2026-12-03T10:00:05Z",
            "message": { "role": "user", "content": [
                { "type": "tool_result", "tool_use_id": "b2", "is_error": true, "content": "failed" }
            ] }
        }),
        serde_json::json!({
            "type": "assistant", "uuid": "a3", "timestamp": "2026-12-03T10:00:06Z",
            "message": { "role": "assistant", "content": [
                { "type": "tool_use", "id": "b3", "name": "Bash", "input": { "command": fail_cmd } }
            ] }
        }),
        serde_json::json!({
            "type": "user", "uuid": "tr3", "timestamp": "2026-12-03T10:00:07Z",
            "message": { "role": "user", "content": [
                { "type": "tool_result", "tool_use_id": "b3", "is_error": true, "content": "failed" }
            ] }
        }),
        // 3 consecutive reads of src/lib.rs -> 1 redundant read (2 wasted calls)
        serde_json::json!({
            "type": "assistant", "uuid": "a4", "timestamp": "2026-12-03T10:00:08Z",
            "message": { "role": "assistant", "content": [
                { "type": "tool_use", "id": "rd1", "name": "Read", "input": { "file_path": "src/lib.rs" } },
                { "type": "tool_use", "id": "rd2", "name": "Read", "input": { "file_path": "./src/lib.rs" } },
                { "type": "tool_use", "id": "rd3", "name": "Read", "input": { "file_path": "src/lib.rs" } }
            ] }
        }),
        // Edit -> User turn -> Re-edit same path -> 1 steering rework (1 wasted call)
        serde_json::json!({
            "type": "assistant", "uuid": "a5", "timestamp": "2026-12-03T10:00:09Z",
            "message": { "role": "assistant", "content": [
                { "type": "tool_use", "id": "ed1", "name": "Edit", "input": { "file_path": "src/app.rs" } }
            ] }
        }),
        serde_json::json!({
            "type": "user", "uuid": "u1", "timestamp": "2026-12-03T10:00:10Z",
            "message": { "role": "user", "content": "Please change the return type" }
        }),
        serde_json::json!({
            "type": "assistant", "uuid": "a6", "timestamp": "2026-12-03T10:00:11Z",
            "message": { "role": "assistant", "content": [
                { "type": "tool_use", "id": "ed2", "name": "Edit", "input": { "file_path": "src/app.rs" } }
            ] }
        }),
    ]
}

#[test]
fn improve_waste_and_skill_coverage_enforce_vault_sanitization_and_policy_vetoes() -> TestResult {
    let cli = CliFixture::new()?;
    let open_repo = create_git_repo(&cli, "repos/open", "https://github.com/acme/open.git")?;
    let vetoed_repo =
        create_git_repo(&cli, "repos/vetoed", "https://github.com/secret/vetoed.git")?;

    // 1. Authorized uploaded session with rework loop + redundant reads + steering rework + skill.
    let open_id = write_and_collect_claude(
        &cli,
        "open-waste",
        &open_repo,
        &waste_and_skill_session_lines("rust-check", "cargo test --locked"),
        "own-open",
        "normal",
        true,
    )?;

    // 2. Authorized unuploaded session (must be gracefully skipped, not crash).
    let _unuploaded_id = write_and_collect_claude(
        &cli,
        "open-unuploaded",
        &open_repo,
        &[serde_json::json!({
            "type": "user", "uuid": "u0", "timestamp": "2026-12-03T11:00:00Z",
            "message": { "role": "user", "content": "Clean unuploaded session" }
        })],
        "own-open",
        "normal",
        false,
    )?;

    // 3. Restricted / policy-vetoed sessions that MUST NEVER leak into waste or skill-coverage.
    let nda_id = write_and_collect_claude(
        &cli,
        "nda-waste",
        &open_repo,
        &waste_and_skill_session_lines("nda-only-skill", "cargo check --nda"),
        "client-nda",
        "secret",
        true,
    )?;
    let secret_id = write_and_collect_claude(
        &cli,
        "secret-waste",
        &open_repo,
        &waste_and_skill_session_lines("secret-only-skill", "cargo check --secret"),
        "own-open",
        "secret",
        true,
    )?;
    let vetoed_id = write_and_collect_claude(
        &cli,
        "vetoed-waste",
        &vetoed_repo,
        &waste_and_skill_session_lines("vetoed-only-skill", "cargo check --vetoed"),
        "own-open",
        "normal",
        true,
    )?;

    // Add policy.toml vetoing github.com/secret/* as client_nda.
    fs::write(
        cli.path("home/policy.toml"),
        "schema_version = \"0.2\"\n\n[[repo_rules]]\npattern = \"github.com/secret/*\"\ndata_rights = \"client_nda\"\n",
    )?;

    // Move raw.agekey offline to prove neither command ever touches raw-custody.
    fs::rename(
        cli.path("home/keys/raw.agekey"),
        cli.path("offline-raw-key"),
    )?;

    let waste_json = cli.json(&["improve", "waste"])?;
    assert_eq!(waste_json["total_cases"], 2);
    assert_eq!(waste_json["analyzed_cases"], 1);
    assert_eq!(waste_json["skipped_cases"], 1);
    assert_eq!(waste_json["cases_with_waste"], 1);
    assert_eq!(waste_json["rework_loop_count"], 1);
    assert_eq!(waste_json["redundant_read_count"], 1);
    assert_eq!(waste_json["steering_rework_count"], 1);
    assert_eq!(waste_json["total_wasted_calls"], 5);
    assert_eq!(waste_json["cases"][0]["case_id"], open_id);

    let waste_text = cli.run(&["improve", "waste"], 0)?;
    assert!(waste_text.contains("1/2 cases analyzed (1 skipped)"));
    assert!(waste_text.contains(&open_id));

    let skill_json = cli.json(&["improve", "skill-coverage"])?;
    assert_eq!(skill_json["total_cases"], 2);
    assert_eq!(skill_json["analyzed_cases"], 1);
    assert_eq!(skill_json["skipped_cases"], 1);
    assert_eq!(skill_json["cases_with_any_skill"], 1);
    assert_eq!(skill_json["coverage_bps"], 5_000);
    assert_eq!(skill_json["skills"].as_array().map(Vec::len), Some(1));
    assert_eq!(skill_json["skills"][0]["skill_name"], "rust-check");
    assert_eq!(skill_json["skills"][0]["waste_case_count"], 1);

    let skill_filtered = cli.json(&[
        "improve",
        "skill-coverage",
        "--skill",
        "rust-check",
        "--skill",
        "missing-skill",
    ])?;
    assert_eq!(skill_filtered["skills"].as_array().map(Vec::len), Some(2));
    assert_eq!(skill_filtered["skills"][1]["skill_name"], "missing-skill");
    assert_eq!(skill_filtered["skills"][1]["case_count"], 0);

    let skill_text = cli.run(&["improve", "skill-coverage"], 0)?;
    assert!(skill_text.contains("rust-check"));

    // Verify ZERO leakage of client_nda, secret, or policy-vetoed cases/skills.
    for output in [
        waste_json.to_string(),
        waste_text,
        skill_json.to_string(),
        skill_text,
    ] {
        for forbidden in [
            nda_id.as_str(),
            secret_id.as_str(),
            vetoed_id.as_str(),
            "nda-only-skill",
            "secret-only-skill",
            "vetoed-only-skill",
            "github.com/secret/vetoed",
        ] {
            assert!(
                !output.contains(forbidden),
                "leaked {forbidden} in {output}"
            );
        }
    }

    // Invalid flags & client-nda rejected upfront with exit code 2.
    cli.run(&["improve", "--allow-rights", "client-nda", "waste"], 2)?;
    cli.run(
        &["improve", "--allow-rights", "client-nda", "skill-coverage"],
        2,
    )?;
    cli.run(&["improve", "waste", "--min-rework-repeats", "1"], 2)?;
    cli.run(&["improve", "waste", "--min-redundant-reads", "1"], 2)?;
    cli.run(&["improve", "waste", "--limit-cases", "0"], 2)?;
    cli.run(&["improve", "skill-coverage", "--skill", "   "], 2)?;

    // Neither waste nor skill-coverage writes to SecureCache.
    let cache_dir = cli.path("home/cache");
    if cache_dir.exists() {
        assert_eq!(fs::read_dir(&cache_dir)?.count(), 0);
    }
    Ok(())
}

#[test]
fn improve_policy_vetoes_top_level_and_index_vs_card_repo_mismatch_with_zero_leakage() -> TestResult
{
    let cli = CliFixture::new()?;
    let open_repo = create_git_repo(&cli, "repos/open", "https://github.com/acme/open.git")?;

    let case_id = write_and_collect_claude(
        &cli,
        "mismatch-case",
        &open_repo,
        &waste_and_skill_session_lines("leak-canary-skill", "cargo test --canary"),
        "own-open",
        "normal",
        true,
    )?;

    // 1. Top-level policy.toml with data_rights = "client_nda" (no repo_rules) must veto all cases.
    fs::write(
        cli.path("home/policy.toml"),
        "schema_version = \"0.2\"\ndata_rights = \"client_nda\"\n",
    )?;
    for args in [
        &["improve", "waste"][..],
        &["improve", "skill-coverage"][..],
        &["improve", "costs"][..],
    ] {
        let out = cli.json(args)?;
        assert_eq!(out["total_cases"], 0, "args={args:?} out={out}");
        assert!(!out.to_string().contains(&case_id));
        assert!(!out.to_string().contains("leak-canary-skill"));
    }

    // 2. Top-level policy.toml with default_sensitivity = "secret" (no repo_rules) must veto all cases.
    fs::write(
        cli.path("home/policy.toml"),
        "schema_version = \"0.2\"\ndefault_sensitivity = \"secret\"\n",
    )?;
    for args in [
        &["improve", "waste"][..],
        &["improve", "skill-coverage"][..],
        &["improve", "costs"][..],
    ] {
        let out = cli.json(args)?;
        assert_eq!(out["total_cases"], 0, "args={args:?} out={out}");
        assert!(!out.to_string().contains(&case_id));
        assert!(!out.to_string().contains("leak-canary-skill"));
    }

    // 3. Cross-revision / index-vs-card repo_id mismatch:
    //    card_json keeps github.com/acme/open, while cases.repo_id is updated to github.com/secret/vetoed.
    fs::write(
        cli.path("home/policy.toml"),
        "schema_version = \"0.2\"\n\n[[repo_rules]]\npattern = \"github.com/secret/*\"\ndata_rights = \"client_nda\"\n",
    )?;
    let conn = rusqlite::Connection::open(cli.path("home/index.sqlite"))?;
    let updated = conn.execute(
        "UPDATE cases SET repo_id = 'github.com/secret/vetoed' WHERE case_id = ?1",
        [case_id.as_str()],
    )?;
    assert_eq!(updated, 1);
    drop(conn);

    for args in [
        &["improve", "waste"][..],
        &["improve", "skill-coverage"][..],
        &["improve", "costs"][..],
    ] {
        let out = cli.json(args)?;
        assert_eq!(out["total_cases"], 0, "args={args:?} out={out}");
        assert!(!out.to_string().contains(&case_id));
        assert!(!out.to_string().contains("leak-canary-skill"));
    }
    Ok(())
}

#[test]
fn improve_skips_unverified_uploaded_primary_without_reading_cas_objects() -> TestResult {
    let cli = CliFixture::new()?;
    let open_repo = create_git_repo(&cli, "repos/open", "https://github.com/acme/open.git")?;

    // Collect & upload so CAS objects exist on disk and in sanitized_objects_json.
    let case_id = write_and_collect_claude(
        &cli,
        "unverified-primary",
        &open_repo,
        &waste_and_skill_session_lines("unverified-only-skill", "cargo test --unverified"),
        "own-open",
        "normal",
        true,
    )?;

    // Downgrade the case + revision in SQLite to unverified UploadedPrimary while leaving
    // sanitized_objects_json populated in revisions and ciphertext present in CAS.
    let conn = rusqlite::Connection::open(cli.path("home/index.sqlite"))?;
    conn.execute(
        "UPDATE cases SET latest_verified_revision = NULL WHERE case_id = ?1",
        [case_id.as_str()],
    )?;
    conn.execute(
        "UPDATE revisions SET state = 'uploaded_primary', verified_at = NULL WHERE case_id = ?1",
        [case_id.as_str()],
    )?;
    drop(conn);

    // Move sanitized key offline too: if improve tried to open/decrypt unverified CAS, it would fail!
    fs::rename(
        cli.path("home/keys/sanitized.agekey"),
        cli.path("offline-sanitized-key"),
    )?;

    let waste_json = cli.json(&["improve", "waste"])?;
    assert_eq!(waste_json["total_cases"], 1);
    assert_eq!(waste_json["analyzed_cases"], 0);
    assert_eq!(waste_json["skipped_cases"], 1);
    assert_eq!(waste_json["total_wasted_calls"], 0);

    let skill_json = cli.json(&["improve", "skill-coverage"])?;
    assert_eq!(skill_json["total_cases"], 1);
    assert_eq!(skill_json["analyzed_cases"], 0);
    assert_eq!(skill_json["skipped_cases"], 1);
    assert!(
        !skill_json.to_string().contains("unverified-only-skill"),
        "unverified CAS events leaked: {skill_json}"
    );
    Ok(())
}

#[test]
fn improve_propose_skips_no_change_justified_without_writing_junk_files() -> TestResult {
    let cli = CliFixture::new()?;
    let id1 = collect_failure(&cli, "noise-one", "own-open", "normal")?;
    let id2 = collect_failure(&cli, "noise-two", "own-open", "normal")?;

    // Rewrite both indexed cards to have a tag but zero actionable signal
    // (success outcome, empty dead_ends, empty verification_commands).
    let conn = rusqlite::Connection::open(cli.path("home/index.sqlite"))?;
    for id in [&id1, &id2] {
        let raw: String = conn.query_row(
            "SELECT card_json FROM cases WHERE case_id = ?1",
            [id.as_str()],
            |row| row.get(0),
        )?;
        let mut card: Value = serde_json::from_str(&raw)?;
        card["outcome"] = Value::from("success");
        card["dead_ends"] = serde_json::json!([]);
        card["verification_commands"] = serde_json::json!([]);
        card["error_tags"] = serde_json::json!(["noisy_tag"]);
        let updated = conn.execute(
            "UPDATE cases SET outcome = 'success', card_json = ?1 WHERE case_id = ?2",
            [serde_json::to_string(&card)?.as_str(), id.as_str()],
        )?;
        assert_eq!(updated, 1);
    }
    drop(conn);

    // Output directory must not receive any junk .md file.
    let gate = cli.json(&[
        "improve",
        "propose",
        "--gate-report",
        "--output-dir",
        "gate-drafts",
    ])?;
    assert_eq!(gate["proposals"].as_array().map(Vec::len), Some(0));
    assert_eq!(gate["skipped"].as_array().map(Vec::len), Some(1));
    assert_eq!(gate["skipped"][0]["error_tag"], "noisy_tag");
    assert_eq!(gate["skipped"][0]["reason"], "no_actionable_signal");
    assert!(!cli.path("gate-drafts").exists());

    // Text mode explicitly reports skipped no_change_justified clusters.
    let text = cli.run(&["improve", "propose"], 0)?;
    assert!(text.contains("no_change_justified"), "{text}");
    assert!(text.contains("noisy_tag"), "{text}");
    assert!(text.contains("no_actionable_signal"), "{text}");
    Ok(())
}

#[test]
fn improve_propose_gate_report_exposes_single_case_and_insufficient_count() -> TestResult {
    let cli = CliFixture::new()?;
    let one = collect_failure(&cli, "single-case-noise", "own-open", "normal")?;
    let two_a = collect_failure(&cli, "two-case-a", "own-open", "normal")?;
    let two_b = collect_failure(&cli, "two-case-b", "own-open", "normal")?;

    let conn = rusqlite::Connection::open(cli.path("home/index.sqlite"))?;
    let retag = |id: &str, tag: &str| -> Result<(), Box<dyn std::error::Error>> {
        let raw: String = conn.query_row(
            "SELECT card_json FROM cases WHERE case_id = ?1",
            [id],
            |row| row.get(0),
        )?;
        let mut card: Value = serde_json::from_str(&raw)?;
        card["error_tags"] = serde_json::json!([tag]);
        card["outcome"] = Value::from("failed");
        card["dead_ends"] = serde_json::json!(["hit blocker"]);
        conn.execute(
            "UPDATE cases SET outcome = 'failed', card_json = ?1 WHERE case_id = ?2",
            [serde_json::to_string(&card)?.as_str(), id],
        )?;
        Ok(())
    };
    retag(&one, "one_off_tag")?;
    retag(&two_a, "two_case_tag")?;
    retag(&two_b, "two_case_tag")?;
    drop(conn);

    // With --min-cases 3 --gate-report, both single_case_noise and insufficient_case_count appear.
    let gate_3 = cli.json(&["improve", "propose", "--min-cases", "3", "--gate-report"])?;
    assert_eq!(gate_3["proposals"].as_array().map(Vec::len), Some(0));
    let skipped = gate_3["skipped"]
        .as_array()
        .ok_or("expected skipped array")?;
    assert_eq!(skipped.len(), 2);
    assert!(
        skipped
            .iter()
            .any(|s| s["error_tag"] == "one_off_tag" && s["reason"] == "single_case_noise"),
        "{gate_3}"
    );
    assert!(
        skipped
            .iter()
            .any(|s| s["error_tag"] == "two_case_tag" && s["reason"] == "insufficient_case_count"),
        "{gate_3}"
    );

    // Default --json (without --gate-report) stays backward-compatible Vec<ProposalDraft>.
    let default_json = cli.json(&["improve", "propose", "--min-cases", "2"])?;
    let proposals = default_json
        .as_array()
        .ok_or("expected Vec<ProposalDraft> array")?;
    assert_eq!(proposals.len(), 1);
    assert_eq!(proposals[0]["error_tag"], "two_case_tag");
    Ok(())
}

#[test]
fn improve_blocks_cross_revision_policy_bypass() -> TestResult {
    let cli = CliFixture::new()?;
    let vetoed_repo =
        create_git_repo(&cli, "repos/vetoed", "https://github.com/secret/vetoed.git")?;

    // Collect & upload rev-1 under github.com/secret/vetoed BEFORE policy.toml vetoes it.
    let case_id = write_and_collect_claude(
        &cli,
        "cross-rev",
        &vetoed_repo,
        &waste_and_skill_session_lines("rev1-vetoed-skill", "cargo test --rev1"),
        "own-open",
        "normal",
        true,
    )?;

    // Simulate unverified rev-2 under github.com/acme/open while rev-1 remains latest_verified_revision.
    let conn = rusqlite::Connection::open(cli.path("home/index.sqlite"))?;
    let raw_card: String = conn.query_row(
        "SELECT card_json FROM cases WHERE case_id = ?1",
        [case_id.as_str()],
        |row| row.get(0),
    )?;
    let mut rev2_card: Value = serde_json::from_str(&raw_card)?;
    rev2_card["repo_id"] = Value::from("github.com/acme/open");
    rev2_card["error_tags"] = serde_json::json!(["cross_rev_tag"]);
    conn.execute(
        "UPDATE cases SET latest_revision = 2, repo_id = 'github.com/acme/open', card_json = ?1 WHERE case_id = ?2",
        [serde_json::to_string(&rev2_card)?.as_str(), case_id.as_str()],
    )?;
    conn.execute(
        "INSERT INTO revisions (
            case_id, revision, state, data_rights, sensitivity,
            original_data_rights, original_sensitivity, allow_export,
            link_confidence, manifest_sha256, sanitized_objects_json,
            created_at, verified_at
        )
        SELECT
            case_id, 2, 'distilled', 'own_open', 'normal',
            'own_open', 'normal', 0,
            link_confidence, manifest_sha256, '{}',
            created_at, NULL
        FROM revisions WHERE case_id = ?1 AND revision = 1",
        [case_id.as_str()],
    )?;
    drop(conn);

    // Add policy.toml vetoing github.com/secret/*.
    fs::write(
        cli.path("home/policy.toml"),
        "schema_version = \"0.2\"\n\n[[repo_rules]]\npattern = \"github.com/secret/*\"\ndata_rights = \"client_nda\"\n",
    )?;

    // Cross-revision bypass must be blocked: rev-1's verified manifest/card belong to vetoed repo.
    for args in [
        &["improve", "waste"][..],
        &["improve", "skill-coverage"][..],
    ] {
        let out = cli.json(args)?;
        assert_eq!(out["total_cases"], 0, "args={args:?} out={out}");
        assert_eq!(out["analyzed_cases"], 0, "args={args:?} out={out}");
        assert_eq!(out["skipped_cases"], 0, "args={args:?} out={out}");
        assert!(!out.to_string().contains(&case_id), "{out}");
        assert!(!out.to_string().contains("rev1-vetoed-skill"), "{out}");
    }
    Ok(())
}

#[test]
fn improve_enforces_top_level_rights_allowlist_and_propose_repo_mismatch() -> TestResult {
    let cli = CliFixture::new()?;
    let open_repo = create_git_repo(&cli, "repos/open", "https://github.com/acme/open.git")?;

    let open_id = write_and_collect_claude(
        &cli,
        "allowlist-open",
        &open_repo,
        &waste_and_skill_session_lines("open-skill", "cargo test --open"),
        "own-open",
        "normal",
        true,
    )?;

    // Top-level data_rights = "own_private" excludes own_open cases when --allow-rights own-open.
    fs::write(
        cli.path("home/policy.toml"),
        "schema_version = \"0.2\"\ndata_rights = \"own_private\"\n",
    )?;
    for args in [
        &["improve", "--allow-rights", "own-open", "waste"][..],
        &["improve", "--allow-rights", "own-open", "skill-coverage"][..],
    ] {
        let out = cli.json(args)?;
        assert_eq!(out["total_cases"], 0, "args={args:?} out={out}");
        assert!(!out.to_string().contains(&open_id), "{out}");
    }

    // unmatched_data_rights = "client_nda" with allow_repos admits only listed repos.
    fs::write(
        cli.path("home/policy.toml"),
        "schema_version = \"0.2\"\nunmatched_data_rights = \"client_nda\"\nallow_repos = [\"github.com/acme/open\"]\n",
    )?;
    let allowlist_waste = cli.json(&["improve", "waste"])?;
    assert_eq!(allowlist_waste["analyzed_cases"], 1);
    assert_eq!(allowlist_waste["cases"][0]["case_id"], open_id);

    // If cases.repo_id is updated to an unlisted repo while card_json keeps github.com/acme/open,
    // propose, waste, and skill-coverage all exclude it.
    let conn = rusqlite::Connection::open(cli.path("home/index.sqlite"))?;
    let raw_open: String = conn.query_row(
        "SELECT card_json FROM cases WHERE case_id = ?1",
        [open_id.as_str()],
        |row| row.get(0),
    )?;
    let mut tagged_open: Value = serde_json::from_str(&raw_open)?;
    tagged_open["error_tags"] = serde_json::json!(["mismatch_tag"]);
    tagged_open["outcome"] = Value::from("failed");
    tagged_open["dead_ends"] = serde_json::json!(["blocked"]);
    conn.execute(
        "UPDATE cases SET repo_id = 'github.com/unlisted/private', card_json = ?1 WHERE case_id = ?2",
        [serde_json::to_string(&tagged_open)?.as_str(), open_id.as_str()],
    )?;
    drop(conn);

    assert_eq!(
        cli.json(&["improve", "propose", "--min-cases", "1"])?,
        serde_json::json!([])
    );
    assert_eq!(cli.json(&["improve", "waste"])?["total_cases"], 0);
    assert_eq!(cli.json(&["improve", "skill-coverage"])?["total_cases"], 0);
    Ok(())
}

#[test]
fn improve_reads_large_event_stream_beyond_page_limit_in_single_pass_without_cache() -> TestResult {
    let cli = CliFixture::new()?;
    let open_repo = create_git_repo(&cli, "repos/open", "https://github.com/acme/open.git")?;

    // Build > 250 events (exceeding the legacy MAX_EVENTS_LIMIT = 200 page boundary)
    // with the waste + skill events placed at the very end of the stream.
    let mut lines = Vec::new();
    for i in 0..240u32 {
        lines.push(serde_json::json!({
            "type": "assistant",
            "uuid": format!("pad-{i}"),
            "timestamp": "2026-12-03T10:00:00Z",
            "message": { "role": "assistant", "content": format!("progress step {i}") }
        }));
    }
    lines.extend(waste_and_skill_session_lines(
        "tail-stream-skill",
        "cargo test --tail",
    ));

    let case_id = write_and_collect_claude(
        &cli,
        "large-stream",
        &open_repo,
        &lines,
        "own-open",
        "normal",
        true,
    )?;

    let waste_json = cli.json(&["improve", "waste"])?;
    assert_eq!(waste_json["analyzed_cases"], 1);
    assert_eq!(waste_json["rework_loop_count"], 1);
    assert_eq!(waste_json["redundant_read_count"], 1);
    assert_eq!(waste_json["steering_rework_count"], 1);
    assert_eq!(waste_json["cases"][0]["case_id"], case_id);

    let skill_json = cli.json(&["improve", "skill-coverage"])?;
    assert_eq!(skill_json["analyzed_cases"], 1);
    assert_eq!(skill_json["skills"][0]["skill_name"], "tail-stream-skill");

    let cache_dir = cli.path("home/cache");
    if cache_dir.exists() {
        assert_eq!(fs::read_dir(&cache_dir)?.count(), 0);
    }
    Ok(())
}
