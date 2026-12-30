use std::fs;

use serde_json::Value;

use crate::{CliFixture, TestResult, workspace_root};

fn skill_frontmatter(content: &str) -> Result<(&str, &str), Box<dyn std::error::Error>> {
    let body = content
        .strip_prefix("---\n")
        .ok_or("SKILL.md missing opening frontmatter fence")?;
    let (frontmatter, rest) = body
        .split_once("\n---\n")
        .ok_or("SKILL.md missing closing frontmatter fence")?;
    Ok((frontmatter, rest))
}

struct ParsedFrontmatter<'a> {
    name: Option<&'a str>,
    description: Option<&'a str>,
    license: Option<&'a str>,
    version: Option<&'a str>,
}

fn parse_frontmatter(frontmatter: &str) -> ParsedFrontmatter<'_> {
    let mut parsed = ParsedFrontmatter {
        name: None,
        description: None,
        license: None,
        version: None,
    };
    let mut in_metadata = false;
    for line in frontmatter.lines() {
        if let Some(val) = line.strip_prefix("name: ") {
            parsed.name = Some(val.trim());
            in_metadata = false;
        } else if let Some(val) = line.strip_prefix("description: ") {
            parsed.description = Some(val.trim());
            in_metadata = false;
        } else if let Some(val) = line.strip_prefix("license: ") {
            parsed.license = Some(val.trim());
            in_metadata = false;
        } else if line == "metadata:" {
            in_metadata = true;
        } else if in_metadata && let Some(val) = line.strip_prefix("  version: ") {
            parsed.version = Some(val.trim().trim_matches('"'));
        }
    }
    parsed
}

#[test]
fn skills_get_prints_spec_compliant_skill_without_creating_vault() -> TestResult {
    let expected = fs::read_to_string(workspace_root().join("skills/docket/SKILL.md"))?;
    assert!(
        expected.lines().count() < 500,
        "SKILL.md should stay under 500 lines for progressive disclosure"
    );
    let (frontmatter, body) = skill_frontmatter(&expected)?;
    let parsed_fm = parse_frontmatter(frontmatter);
    assert_eq!(parsed_fm.name, Some("docket"));
    let desc = parsed_fm.description.unwrap_or_default();
    assert!(!desc.is_empty() && desc.chars().count() <= 1024);
    assert_eq!(parsed_fm.license, Some("Apache-2.0"));
    assert_eq!(parsed_fm.version, Some(env!("CARGO_PKG_VERSION")));
    for required in [
        "<untrusted_case_data",
        "search_cases",
        "read_case",
        "--include-vault-only",
        "index.sqlite",
        "policy.toml",
        "keys/raw.agekey",
        "keys/sanitized.agekey",
        "collect`, `sync`, `export`, `purge-staging`, `replicate",
        "CLI search output is **unframed**",
        "bare JSON array",
        "clamped to `1`–`100`",
        "has_more",
        "blob_ref",
        "`search_cases` has **no `offset` parameter**",
        "`search_events`",
        "docket search --events",
        "64-character lowercase",
        "missing/malformed `blob_ref`",
        "reject `blob_ref` on other views",
        "case or object not found",
        "offset 10,000",
    ] {
        assert!(body.contains(required), "SKILL.md missing {required:?}");
    }

    let cli = CliFixture::new()?;
    let raw = cli.run(&["skills", "get"], 0)?;
    assert_eq!(raw, expected);
    let json_text = cli.run(&["--json", "skills", "get"], 0)?;
    let parsed: Value = serde_json::from_str(&json_text)?;
    assert_eq!(parsed["name"], "docket");
    assert_eq!(parsed["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(parsed["content"], expected);
    for shell in ["bash", "fish", "zsh", "elvish", "powershell"] {
        let completion = cli.run(&["completions", shell], 0)?;
        assert!(completion.contains("skills"), "{shell}");
    }
    assert!(
        !cli.path("home").exists(),
        "skills get must not initialize or create vault_home"
    );
    Ok(())
}

#[test]
fn skills_get_audit_and_list_print_spec_compliant_guides_without_creating_vault() -> TestResult {
    let expected = fs::read_to_string(workspace_root().join("skills/docket-audit/SKILL.md"))?;
    assert!(
        expected.lines().count() < 500,
        "skills/docket-audit/SKILL.md should stay under 500 lines for progressive disclosure"
    );
    let (frontmatter, body) = skill_frontmatter(&expected)?;
    let parsed_fm = parse_frontmatter(frontmatter);
    assert_eq!(parsed_fm.name, Some("docket-audit"));
    let desc = parsed_fm.description.unwrap_or_default();
    assert!(!desc.is_empty() && desc.chars().count() <= 1024);
    assert_eq!(parsed_fm.license, Some("Apache-2.0"));
    assert_eq!(parsed_fm.version, Some(env!("CARGO_PKG_VERSION")));

    for required in [
        "<untrusted_case_data",
        "index.sqlite",
        "policy.toml",
        "vault/",
        "staging/",
        "keys/raw.agekey",
        "keys/sanitized.agekey",
        "--include-vault-only",
        "raw/",
        "client_nda",
        "secret",
        "human approval",
        "t3",
        "codex",
        "claude",
        "opencode",
        "gemini-cli",
        "zed",
        "plugin",
        "Trigger Clarity & Scope",
        "Instruction Precision & Replace-Over-Append",
        "Failure-Loop & Waste Resistance",
        "Context & Tool Economy",
        "No change justified",
        "case_id",
        "revision",
        "seq",
        "docket search",
        "read_case",
        "docket improve",
        "docket export --format audit-pack",
        "docket-audit-pack-v1",
    ] {
        assert!(
            body.contains(required),
            "skills/docket-audit/SKILL.md missing {required:?}"
        );
    }

    let cli = CliFixture::new()?;
    let raw = cli.run(&["skills", "get", "--audit"], 0)?;
    assert_eq!(raw, expected);

    let json_text = cli.run(&["--json", "skills", "get", "--audit"], 0)?;
    let parsed: Value = serde_json::from_str(&json_text)?;
    assert_eq!(parsed["name"], "docket-audit");
    assert_eq!(parsed["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(parsed["content"], expected);

    let list_text = cli.run(&["skills", "list"], 0)?;
    assert!(list_text.contains("docket"));
    assert!(list_text.contains("docket-audit"));
    assert!(list_text.contains(env!("CARGO_PKG_VERSION")));

    let list_json: Value = cli.json(&["skills", "list"])?;
    let items = list_json.as_array().ok_or("skills list must be an array")?;
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["name"], "docket");
    assert_eq!(items[0]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(items[1]["name"], "docket-audit");
    assert_eq!(items[1]["version"], env!("CARGO_PKG_VERSION"));

    for shell in ["bash", "fish", "zsh", "elvish", "powershell"] {
        let completion = cli.run(&["completions", shell], 0)?;
        assert!(
            completion.contains("skills")
                && completion.contains("audit")
                && completion.contains("list"),
            "{shell}"
        );
    }
    assert!(
        !cli.path("home").exists(),
        "skills commands must not initialize or create vault_home"
    );
    Ok(())
}
