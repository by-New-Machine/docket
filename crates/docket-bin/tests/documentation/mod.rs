use std::fs;
use std::path::Path;
use std::process::Command;

use clap::ValueEnum;
use docket_bin::commands::{CliExportFormat, Source};

use super::{CASE, CliFixture, TestResult, workspace_root};

fn check_choices<T: ValueEnum + 'static>(guide: &str, heading: &str) -> TestResult {
    let (_, section) = guide.split_once(heading).ok_or_else(|| {
        format!("Restore {heading} in docs/working-with-data.md or update the table test")
    })?;
    // Read the first table, including rows without backticks or outer pipes.
    let mut table = section
        .lines()
        .map(str::trim)
        .take_while(|line| !line.starts_with('#'))
        .skip_while(|line| !line.contains('|'))
        .take_while(|line| line.contains('|'));
    assert!(
        table
            .nth(1)
            .is_some_and(|separator| separator.contains("---")),
        "Expected a table header and separator under {heading} in docs/working-with-data.md"
    );
    let mut documented: Vec<_> = table
        .map(|line| {
            line.strip_prefix('|')
                .unwrap_or(line)
                .split('|')
                .next()
                .unwrap_or_default()
                .trim()
                .trim_matches('`')
        })
        .collect();
    let mut actual: Vec<_> = T::value_variants()
        .iter()
        .filter_map(ValueEnum::to_possible_value)
        .map(|value| value.get_name().to_owned())
        .collect();
    documented.sort_unstable();
    actual.sort_unstable();
    assert_eq!(
        documented, actual,
        "List each CLI choice once in the first column of {heading} in docs/working-with-data.md"
    );
    Ok(())
}

#[test]
fn guide_lists_the_supported_sources_and_export_formats() -> TestResult {
    let guide = fs::read_to_string(workspace_root().join("docs/working-with-data.md"))?;
    check_choices::<Source>(&guide, "## Choose a source")?;
    check_choices::<CliExportFormat>(&guide, "## Choose an export format")
}

fn check_walkthrough(expected: &str) -> TestResult {
    let readme = fs::read_to_string(workspace_root().join("README.md"))?;
    let (_, start) = readme
        .split_once("\n## Try a synthetic session\n")
        .ok_or("Restore the README walkthrough or update the test heading")?;
    let mut section = start.split("\n## ").next().unwrap_or_default();
    for command in ["cargo build --locked -p docket-bin --bin docket", expected] {
        let block = format!("\n```sh\n{command}\n```\n");
        // A later copy or an HTML comment must not hide a broken first example.
        let (_, rest) = section
            .split_once(&block)
            .filter(|(intro, _)| !["```", "~~~", "<!--"].iter().any(|s| intro.contains(s)))
            .ok_or_else(|| {
                format!("Keep the synthetic README example in order and visible:{block}")
            })?;
        section = rest;
    }
    Ok(())
}

// Only test-owned arguments reach the process. Markdown is never executed.
fn verify_step(demo: &CliFixture, inputs: &Path, args: &[&str], expected: &str) -> TestResult {
    let output = Command::new(env!("CARGO_BIN_EXE_docket"))
        .current_dir(inputs)
        .env("HOME", demo.path(""))
        .env("USERPROFILE", demo.path(""))
        .env("DOCKET_HOME", demo.path("archive"))
        .env_remove("TRACEVAULT_HOME")
        .env_remove("CASE_VAULT_HOME")
        .env_remove("XDG_DATA_HOME")
        .env_remove("PI_CODING_AGENT_SESSION_DIR")
        .env_remove("PI_CODING_AGENT_DIR")
        .env_remove("HERMES_HOME")
        .env("PATH", demo.path(""))
        .args(args)
        .output()?;
    assert!(
        output.status.success(),
        "README {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8(output.stdout)?.contains(expected),
        "Check the README result for {args:?}, expected {expected}"
    );
    Ok(())
}

#[test]
fn readme_walkthrough_finds_an_error_in_a_successful_session() -> TestResult {
    let demo = CliFixture::new()?;
    let parquet = demo.path("events.parquet");
    let destination = parquet.to_str().ok_or("temporary path must be UTF-8")?;
    let inputs = workspace_root().join("fixtures/t3-codex-basic/inputs");
    let steps: &[(&[&str], &str)] = &[
        (&["init"], "Initialized"),
        (
            &["discover", "--source", "t3", "--t3-db", "t3/statev2.sqlite"],
            "t3:fixture-0001",
        ),
        (
            &[
                "collect",
                "--t3-thread",
                "t3:fixture-0001",
                "--t3-db",
                "t3/statev2.sqlite",
                "--codex-dir",
                "codex",
                "--data-rights",
                "own-open",
            ],
            "2 artifacts, 7 events",
        ),
        (
            &["upload-and-verify", CASE, "--purge-staging"],
            "5 verified",
        ),
        (
            &["search", "TLS", "--error-tag", "tuf_provenance_error"],
            "success",
        ),
        (
            &["search", "--events", "TLS", "--event-type", "error"],
            "#3 ",
        ),
        (
            &[
                "read",
                CASE,
                "--revision",
                "1",
                "--view",
                "events",
                "--offset",
                "2",
                "--limit",
                "1",
            ],
            "\"seq\":3,",
        ),
        (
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
                destination,
            ],
            "7 events, 0 skipped",
        ),
    ];
    let mut block = format!(
        r#"(
  set -eu
  umask 077
  demo=$(mktemp -d "${{TMPDIR:-/tmp}}/docket.XXXXXXXX")
  export HOME="${{demo:?}}" DOCKET_HOME="$demo/archive"
  dk="$PWD/target/debug/docket"
  cd fixtures/t3-codex-basic/inputs
  case_id={CASE}
"#
    );
    for &(args, expected) in steps {
        let line = args
            .join(" ")
            .replace(CASE, "\"$case_id\"")
            .replace(destination, "\"$HOME/events.parquet\"");
        block.push_str("  \"$dk\" ");
        block.push_str(&line);
        block.push('\n');
        verify_step(&demo, &inputs, args, expected)?;
    }
    block.push_str("  printf 'Demo directory: %s\\n' \"$demo\"\n)");
    assert!(parquet.metadata()?.len() > 0);
    check_walkthrough(&block)
}
