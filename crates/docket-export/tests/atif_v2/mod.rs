use std::collections::BTreeMap;
use std::fs;

use super::support::sha256_hex;
use docket_export::{
    ATIF_V2_SCHEMA_VERSION, ExportError, ExportFilter, ExportFormat, ExportRequest,
};
use docket_spec::{CaseId, DataRights};
use serde_json::{Value, json};
use tempfile::TempDir;

use super::support::{Fixture, NDA, OPEN, PRIVATE, Result, SECRET, Seed};

fn enabled() -> ExportFilter {
    ExportFilter {
        policy_allow_export: true,
        ..ExportFilter::default()
    }
}

fn parse_ustar_archive(tar_bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>> {
    assert_eq!(tar_bytes.len() % 512, 0, "tar length must be 512-aligned");
    let mut offset = 0usize;
    let mut members = BTreeMap::new();
    while offset + 512 <= tar_bytes.len() {
        let header = &tar_bytes[offset..offset + 512];
        if header.iter().all(|&b| b == 0) {
            assert!(
                offset + 1024 <= tar_bytes.len(),
                "missing 1024-byte tar EOF"
            );
            assert!(
                tar_bytes[offset + 512..offset + 1024]
                    .iter()
                    .all(|&b| b == 0)
            );
            return Ok(members);
        }
        assert_eq!(&header[257..263], b"ustar\0");
        assert_eq!(&header[263..265], b"00");
        assert_eq!(header[156], b'0');
        assert_eq!(&header[100..108], b"0000644\0");
        assert_eq!(&header[136..148], b"00000000000\0");

        let stored_sum_str = std::str::from_utf8(&header[148..154])?.trim();
        let stored_sum = u32::from_str_radix(stored_sum_str, 8)?;
        let mut computed = 0u32;
        for (i, &b) in header.iter().enumerate() {
            computed += if (148..156).contains(&i) {
                u32::from(b' ')
            } else {
                u32::from(b)
            };
        }
        assert_eq!(stored_sum, computed, "ustar header checksum mismatch");

        let name = read_cstr(&header[0..100])?;
        let prefix = read_cstr(&header[345..500])?;
        let full_path = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        let size_str = read_cstr(&header[124..136])?;
        let size = usize::from_str_radix(size_str.trim(), 8)?;
        offset += 512;
        assert!(offset + size <= tar_bytes.len());
        let data = tar_bytes[offset..offset + size].to_vec();
        members.insert(full_path, data);
        let padded = size.div_ceil(512) * 512;
        offset += padded;
    }
    Err("missing tar EOF zero blocks".into())
}

fn read_cstr(slice: &[u8]) -> Result<&str> {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    Ok(std::str::from_utf8(&slice[..end])?)
}

fn tool_pair_events(case_id: &str) -> String {
    let events = [
        json!({
            "case_id": case_id, "seq": 1, "span_id": "u1", "parent_span_id": null,
            "ts": "2026-12-29T10:00:00Z", "source": "codex", "actor": "user",
            "type": "message", "tool_name": null, "exit_code": null, "tokens": null,
            "duration_ms": null, "content": "Run tests", "blob_ref": null
        }),
        json!({
            "case_id": case_id, "seq": 2, "span_id": "c1", "parent_span_id": null,
            "ts": "2026-12-29T10:00:01Z", "source": "codex", "actor": "assistant",
            "type": "tool_call", "tool_name": "shell", "exit_code": null, "tokens": 50,
            "duration_ms": null, "content": r#"{"cmd":"cargo test"}"#, "blob_ref": null,
            "reasoning": "verify suite"
        }),
        json!({
            "case_id": case_id, "seq": 3, "span_id": "r1", "parent_span_id": "c1",
            "ts": "2026-12-29T10:00:02Z", "source": "codex", "actor": "tool",
            "type": "tool_result", "tool_name": "shell", "exit_code": 0, "tokens": null,
            "duration_ms": 140, "content": "all green", "blob_ref": null
        }),
        json!({
            "case_id": case_id, "seq": 4, "span_id": "c2", "parent_span_id": null,
            "ts": "2026-12-29T10:00:03Z", "source": "codex", "actor": "assistant",
            "type": "tool_call", "tool_name": "lint", "exit_code": null, "tokens": null,
            "duration_ms": null, "content": "plain-arg", "blob_ref": null
        }),
        json!({
            "case_id": case_id, "seq": 5, "span_id": "r2", "parent_span_id": "c2",
            "ts": "2026-12-29T10:00:04Z", "source": "codex", "actor": "tool",
            "type": "error", "tool_name": "lint", "exit_code": 1, "tokens": null,
            "duration_ms": 20, "content": "lint failed", "blob_ref": null
        }),
        json!({
            "case_id": case_id, "seq": 6, "span_id": "orphan", "parent_span_id": "missing",
            "ts": "2026-12-29T10:00:05Z", "source": "codex", "actor": "tool",
            "type": "tool_result", "tool_name": "shell", "exit_code": 0, "tokens": null,
            "duration_ms": null, "content": "orphan preserved", "blob_ref": null
        }),
    ];
    events
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

#[tokio::test]
async fn atif_v2_jsonl_writes_meta_header_and_unified_colocated_actions() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    fixture
        .seed(Seed {
            events: tool_pair_events(OPEN),
            ..Seed::open(OPEN)
        })
        .await?;
    fixture.seed(Seed::open(PRIVATE)).await?;
    let (exporter, _) = fixture.exporter()?;
    let out = dir.path().join("dataset.atif.jsonl");
    let req = ExportRequest {
        format: ExportFormat::AtifV2Jsonl,
        output_path: out.clone(),
        allowed_rights: vec![DataRights::OwnOpen, DataRights::OwnPrivate],
        with_provenance: false,
    };
    let report = exporter.with_filter(enabled()).export_report(&req).await?;
    assert_eq!(report.format, ExportFormat::AtifV2Jsonl);
    assert_eq!(report.exported_cases, 2);
    assert_eq!(report.exported_events, 8);

    let text = fs::read_to_string(&out)?;
    let lines: Vec<Value> = text
        .lines()
        .map(serde_json::from_str)
        .collect::<std::result::Result<_, _>>()?;
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["type"], "meta");
    assert_eq!(lines[0]["meta"]["schema_version"], ATIF_V2_SCHEMA_VERSION);
    assert_eq!(lines[0]["meta"]["document_type"], "trajectories");
    assert_eq!(
        lines[0]["meta"]["extensions"]["dev.docket"]["exporter"],
        "docket"
    );

    let traj = lines[1..]
        .iter()
        .find(|line| line["trajectory"]["session_id"] == OPEN)
        .ok_or("missing OPEN trajectory")?;
    assert_eq!(traj["type"], "trajectory");
    assert_eq!(traj["trajectory"]["schema_version"], ATIF_V2_SCHEMA_VERSION);
    assert_eq!(traj["trajectory"]["agent"]["name"], "codex");
    assert_eq!(traj["trajectory"]["final_metrics"]["total_events"], 6);
    // The archived fixture card has a stale tool_calls value of zero.
    assert_eq!(traj["trajectory"]["final_metrics"]["total_tool_calls"], 2);

    let steps = traj["trajectory"]["steps"]
        .as_array()
        .ok_or("steps array")?;
    // 6 raw events collapse into 4 steps: user msg, c1+r1 action, c2+r2 action, orphan tool_result.
    assert_eq!(steps.len(), 4);
    assert_eq!(steps[0]["source"], "user");
    assert_eq!(steps[0]["message"], "Run tests");

    let action1 = &steps[1]["actions"][0];
    assert_eq!(steps[1]["reasoning_content"], "verify suite");
    assert_eq!(action1["action_id"], "c1");
    assert_eq!(action1["type"], "tool");
    assert_eq!(action1["name"], "shell");
    assert_eq!(action1["arguments"], json!({"cmd": "cargo test"}));
    assert_eq!(action1["output"], "all green");
    assert_eq!(action1["status"], "ok");
    assert_eq!(action1["exit_code"], 0);
    assert_eq!(action1["duration_ms"], 140);
    assert_eq!(action1["extensions"]["dev.docket"]["result_seq"], 3);

    let action2 = &steps[2]["actions"][0];
    assert_eq!(action2["name"], "lint");
    assert_eq!(action2["arguments"], "plain-arg");
    assert_eq!(action2["output"], "lint failed");
    assert_eq!(action2["status"], "error");
    assert_eq!(action2["exit_code"], 1);

    assert_eq!(steps[3]["message"], "orphan preserved");
    assert_eq!(
        traj["trajectory"]["extensions"]["dev.docket"]["case_id"],
        OPEN
    );
    Ok(())
}

#[tokio::test]
async fn atif_v2_tar_zst_is_deterministic_valid_ustar_and_handles_max_len_case_ids() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    let long_id = format!("c{}", "a".repeat(127));
    assert_eq!(long_id.len(), 128);
    let long_digest = sha256_hex(long_id.as_bytes());
    let lookalike_id = format!("{}_{}", &long_id[..72], &long_digest[..16]);
    assert_eq!(lookalike_id.len(), 89);
    let mut events = tool_pair_events(OPEN);
    for (seq, source, actor, kind, exit_code) in [
        (7, "t3", "tool", "error", Some(1)),
        (8, "t3", "tool", "tool_result", Some(0)),
        (9, "codex", "tool", "tool_result", Some(0)),
        (10, "t3", "system", "error", Some(1)),
        (11, "t3", "tool", "message", None),
    ] {
        let event = json!({
            "case_id": OPEN, "seq": seq, "span_id": format!("{source}:{seq}"),
            "parent_span_id": null, "ts": "2026-12-29T10:00:06Z",
            "source": source, "actor": actor, "type": kind, "tool_name": "command_execution",
            "exit_code": exit_code, "tokens": null, "duration_ms": null,
            "content": "$ cargo test", "blob_ref": null
        });
        events.push_str(&event.to_string());
        events.push('\n');
    }
    fixture
        .seed(Seed {
            events,
            ..Seed::open(OPEN)
        })
        .await?;
    fixture.seed(Seed::open(&long_id)).await?;
    fixture.seed(Seed::open(&lookalike_id)).await?;

    let (exporter, _) = fixture.exporter()?;
    let exporter = exporter.with_filter(enabled());
    let out_a = dir.path().join("a.atif.tar.zst");
    let out_b = dir.path().join("b.atif.tar.zst");
    for out in [&out_a, &out_b] {
        let req = ExportRequest {
            format: ExportFormat::AtifV2TarZst,
            output_path: out.clone(),
            allowed_rights: vec![DataRights::OwnOpen],
            with_provenance: false,
        };
        let report = exporter.export_report(&req).await?;
        assert_eq!(report.format, ExportFormat::AtifV2TarZst);
        assert_eq!(report.exported_cases, 3);
        assert_eq!(report.exported_events, 15);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&out_a)?.permissions().mode() & 0o777, 0o600);
    }

    let bytes_a = fs::read(&out_a)?;
    let bytes_b = fs::read(&out_b)?;
    assert_eq!(
        bytes_a, bytes_b,
        "tar.zst archive must be byte-reproducible"
    );

    let tar_bytes = zstd::stream::decode_all(bytes_a.as_slice())?;
    let members = parse_ustar_archive(&tar_bytes)?;
    assert_eq!(members.len(), 4);
    assert!(members.contains_key(&format!("trajectories/{lookalike_id}.atif.jsonl")));
    assert!(members.contains_key(&format!("trajectories/long/{lookalike_id}.atif.jsonl")));
    let manifest: Value = serde_json::from_slice(
        members
            .get("manifest.json")
            .ok_or("missing manifest.json")?,
    )?;
    assert_eq!(manifest["schema_version"], ATIF_V2_SCHEMA_VERSION);
    assert_eq!(manifest["exported_cases"], 3);
    assert_eq!(manifest["exported_events"], 15);

    let entries = manifest["entries"].as_array().ok_or("entries array")?;
    assert_eq!(entries.len(), 3);
    for entry in entries {
        let path = entry["path"].as_str().ok_or("entry path")?;
        let data = members.get(path).ok_or("missing tar member")?;
        assert_eq!(entry["size_bytes"].as_u64(), Some(data.len() as u64));
        assert_eq!(entry["sha256"].as_str(), Some(sha256_hex(data).as_str()));
        let lines: Vec<Value> = std::str::from_utf8(data)?
            .lines()
            .map(serde_json::from_str)
            .collect::<std::result::Result<_, _>>()?;
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["type"], "meta");
        assert_eq!(lines[1]["type"], "trajectory");
        assert_eq!(lines[1]["trajectory"]["session_id"], entry["case_id"]);
        let expected_calls = if entry["case_id"] == OPEN { 4 } else { 0 };
        assert_eq!(
            lines[1]["trajectory"]["final_metrics"]["total_tool_calls"],
            expected_calls
        );
    }
    Ok(())
}

#[tokio::test]
async fn atif_v2_handles_duplicate_span_ids_and_preserves_call_exit_code() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    let events = [
        json!({
            "case_id": OPEN, "seq": 1, "span_id": "dup", "parent_span_id": null,
            "ts": "2026-12-29T10:00:01Z", "source": "codex", "actor": "assistant",
            "type": "tool_call", "tool_name": "shell", "exit_code": null, "tokens": null,
            "duration_ms": null, "content": "first", "blob_ref": null
        }),
        json!({
            "case_id": OPEN, "seq": 2, "span_id": "dup", "parent_span_id": null,
            "ts": "2026-12-29T10:00:02Z", "source": "codex", "actor": "assistant",
            "type": "tool_call", "tool_name": "shell", "exit_code": null, "tokens": null,
            "duration_ms": null, "content": "second", "blob_ref": null
        }),
        json!({
            "case_id": OPEN, "seq": 3, "span_id": "r-dup", "parent_span_id": "dup",
            "ts": "2026-12-29T10:00:03Z", "source": "codex", "actor": "tool",
            "type": "tool_result", "tool_name": "shell", "exit_code": 0, "tokens": null,
            "duration_ms": null, "content": "ambiguous result", "blob_ref": null
        }),
        json!({
            "case_id": OPEN, "seq": 4, "span_id": "fail-call", "parent_span_id": null,
            "ts": "2026-12-29T10:00:04Z", "source": "codex", "actor": "assistant",
            "type": "tool_call", "tool_name": "lint", "exit_code": 2, "tokens": null,
            "duration_ms": null, "content": "check", "blob_ref": null
        }),
        json!({
            "case_id": OPEN, "seq": 5, "span_id": "r-fail", "parent_span_id": "fail-call",
            "ts": "2026-12-29T10:00:05Z", "source": "codex", "actor": "tool",
            "type": "tool_result", "tool_name": "lint", "exit_code": null, "tokens": null,
            "duration_ms": 15, "content": "stderr summary", "blob_ref": null
        }),
    ]
    .iter()
    .map(ToString::to_string)
    .collect::<Vec<_>>()
    .join("\n")
        + "\n";
    fixture
        .seed(Seed {
            events,
            ..Seed::open(OPEN)
        })
        .await?;
    let (exporter, _) = fixture.exporter()?;
    let out = dir.path().join("edge.atif.jsonl");
    let req = ExportRequest {
        format: ExportFormat::AtifV2Jsonl,
        output_path: out.clone(),
        allowed_rights: vec![DataRights::OwnOpen],
        with_provenance: false,
    };
    exporter.with_filter(enabled()).export_report(&req).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&out)?.permissions().mode() & 0o777, 0o600);
    }
    let text = fs::read_to_string(&out)?;
    let lines: Vec<Value> = text
        .lines()
        .map(serde_json::from_str)
        .collect::<std::result::Result<_, _>>()?;
    assert_eq!(
        lines[1]["trajectory"]["final_metrics"]["total_tool_calls"],
        3
    );
    let steps = lines[1]["trajectory"]["steps"]
        .as_array()
        .ok_or("steps array")?;
    // Two dup calls + 1 orphan ambiguous result + 1 paired fail-call = 4 steps.
    assert_eq!(steps.len(), 4);
    assert!(steps[0]["actions"][0].get("output").is_none());
    assert!(steps[1]["actions"][0].get("output").is_none());
    assert_eq!(steps[2]["message"], "ambiguous result");
    let fail_action = &steps[3]["actions"][0];
    assert_eq!(fail_action["action_id"], "fail-call");
    assert_eq!(fail_action["exit_code"], 2);
    assert_eq!(fail_action["status"], "error");
    assert_eq!(fail_action["output"], "stderr summary");
    Ok(())
}

#[tokio::test]
async fn atif_v2_formats_enforce_client_nda_secret_and_repo_export_vetoes() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::new(&dir).await?;
    let no_export = "case-no-export";
    fixture
        .seed(Seed {
            allow_export: false,
            ..Seed::open(no_export)
        })
        .await?;
    let (exporter, cases) = fixture.exporter()?;
    let exporter = exporter
        .with_filter(enabled())
        .with_repo_export_veto(|repo| repo == Some(PRIVATE));
    for (idx, format) in [ExportFormat::AtifV2Jsonl, ExportFormat::AtifV2TarZst]
        .into_iter()
        .enumerate()
    {
        let out = dir.path().join(format!("bulk-{idx}.out"));
        let req = ExportRequest {
            format,
            output_path: out.clone(),
            allowed_rights: vec![DataRights::OwnOpen, DataRights::OwnPrivate],
            with_provenance: false,
        };
        let report = exporter.export_report(&req).await?;
        assert_eq!(report.exported_cases, 1);
        assert_eq!(report.skipped_cases, 4);
        let raw = fs::read(&out)?;
        let decoded = if format == ExportFormat::AtifV2TarZst {
            zstd::stream::decode_all(raw.as_slice())?
        } else {
            raw
        };
        let text = String::from_utf8_lossy(&decoded);
        assert!(text.contains(OPEN));
        for blocked in [PRIVATE, NDA, SECRET, no_export] {
            assert!(!text.contains(blocked));
            let denied = dir.path().join(format!("denied-{idx}-{blocked}.out"));
            let req = ExportRequest {
                format,
                output_path: denied.clone(),
                allowed_rights: vec![DataRights::OwnOpen, DataRights::OwnPrivate],
                with_provenance: false,
            };
            let filter = ExportFilter {
                case_ids: vec![CaseId::parse(blocked)?],
                ..enabled()
            };
            let err = exporter.export_filtered(&req, &cases, &filter).await;
            assert!(matches!(err, Err(ExportError::RightsViolation)));
            assert!(!denied.exists());
        }
        let policy_denied = dir.path().join(format!("policy-denied-{idx}.out"));
        let req = ExportRequest {
            format,
            output_path: policy_denied.clone(),
            allowed_rights: vec![DataRights::OwnOpen],
            with_provenance: false,
        };
        let err = exporter
            .export_filtered(&req, &cases, &ExportFilter::default())
            .await;
        assert!(matches!(err, Err(ExportError::RightsViolation)));
        assert!(!policy_denied.exists());
    }
    Ok(())
}
