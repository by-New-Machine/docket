mod analysis;
mod audit_pack;
mod documentation;
mod evidence;
mod explorer;
mod index_rebuild;
mod pipeline;
mod pre_flight;
mod protection;
mod provenance;
mod remote;
mod replication;
mod skills;
mod sources;
mod workflow;

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map_or_else(|| PathBuf::from("."), PathBuf::from)
}

const CASE: &str = "2026-12-03_t3_c7407531";
type TestValue<T> = Result<T, Box<dyn std::error::Error>>;

struct CliFixture(TempDir);

impl CliFixture {
    fn new() -> TestValue<Self> {
        Ok(Self(TempDir::new()?))
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_docket"));
        command
            .current_dir(self.0.path())
            .env("HOME", self.0.path())
            .env("USERPROFILE", self.0.path())
            .env("LOCALAPPDATA", self.0.path().join("AppData").join("Local"))
            .env_remove("XDG_DATA_HOME")
            .env_remove("PI_CODING_AGENT_SESSION_DIR")
            .env_remove("PI_CODING_AGENT_DIR")
            .env_remove("HERMES_HOME")
            .env_remove("DOCKET_COPILOT_DIR")
            .env_remove("DOCKET_AGY_DIR")
            .env_remove("DOCKET_ACP_DIR")
            .env_remove("DOCKET_GROK_DIR")
            .env("PATH", self.0.path())
            .args(["--vault-home", "home"]);
        command
    }

    fn run(&self, args: &[&str], code: i32) -> TestValue<String> {
        let out = self.command().args(args).output()?;
        let stderr = String::from_utf8(out.stderr)?;
        assert_eq!(out.status.code(), Some(code), "{args:?} {stderr}");
        if code != 0 {
            assert_eq!(out.stdout.as_slice(), b"");
            return Ok(stderr);
        }
        assert!(stderr.is_empty(), "{stderr}");
        Ok(String::from_utf8(out.stdout)?)
    }

    fn json(&self, args: &[&str]) -> TestValue<Value> {
        let text = self.run(&[&["--json"][..], args].concat(), 0)?;
        Ok(serde_json::from_str(&text)?)
    }

    fn collect(&self) -> TestResult {
        let inputs = workspace_root().join("fixtures/t3-codex-basic/inputs");
        let result = self.json(&[
            "collect",
            "--t3-thread",
            "t3:fixture-0001",
            "--t3-db",
            &inputs.join("t3/statev2.sqlite").to_string_lossy(),
            "--codex-dir",
            &inputs.join("codex").to_string_lossy(),
            "--data-rights",
            "own-open",
        ])?;
        assert_eq!(result["case_id"], CASE);
        assert_eq!(result["data_rights"], "own_open");
        Ok(())
    }

    fn uploaded() -> TestValue<Self> {
        let cli = Self::new()?;
        cli.collect()?;
        assert_eq!(
            cli.json(&["upload-and-verify", CASE])?["verified_objects"],
            5
        );
        Ok(cli)
    }
}

fn collect_failure(
    cli: &CliFixture,
    name: &str,
    rights: &str,
    sensitivity: &str,
) -> TestValue<String> {
    let dir = cli.path("claude/project");
    fs::create_dir_all(&dir)?;
    let content = if rights == "client-nda" || sensitivity == "secret" {
        "TLS provenance HTTP 403"
    } else {
        "TLS provenance"
    };
    let user_event = serde_json::json!({
        "type":"user", "uuid":"u1", "timestamp":"2026-12-03T10:00:00Z",
        "message":{"role":"user","content":"Check failure"}
    });
    let tool_error = serde_json::json!({
        "type":"user", "uuid":"u2", "timestamp":"2026-12-03T10:00:05Z",
        "message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","is_error":true,"content":content}]}
    });
    fs::write(
        dir.join(format!("{name}.jsonl")),
        format!("{user_event}\n{tool_error}\n"),
    )?;
    let result = cli.json(&[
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
    assert_eq!(result["data_rights"], rights.replace('-', "_"));
    assert_eq!(result["sensitivity"], sensitivity);
    Ok(result["case_id"]
        .as_str()
        .ok_or("missing case ID")?
        .to_owned())
}

#[test]
fn help_and_completion_scripts_are_documented_and_reproducible() -> TestResult {
    use clap::CommandFactory;
    fn documented(cmd: &clap::Command) {
        for arg in cmd.get_arguments() {
            assert!(
                arg.get_help().is_some(),
                "{} / {}",
                cmd.get_name(),
                arg.get_id()
            );
        }
        for sub in cmd.get_subcommands() {
            assert!(sub.get_about().is_some(), "{}", sub.get_name());
            documented(sub);
        }
    }

    let cli = CliFixture::new()?;
    let help = cli.run(&["--help"], 0)?;
    assert!(!help.lines().any(|line| line.trim().is_empty()));
    assert!(help.contains("DOCKET_HOME"));
    insta::assert_snapshot!("help", help);
    documented(&docket_bin::Cli::command());
    for subcommand in ["discover", "sync", "collect", "doctor"] {
        let help = cli.run(&[subcommand, "--help"], 0)?;
        assert!(
            help.contains("--gemini-dir")
                && help.contains("--zed-db")
                && help.contains("--pi-dir")
                && help.contains("--hermes-db")
                && help.contains("--copilot-dir")
                && help.contains("--agy-dir")
                && help.contains("--acp-dir")
                && help.contains("--grok-dir")
        );
        if matches!(subcommand, "discover" | "sync") {
            assert!(
                help.contains("- gemini-cli:")
                    && help.contains("- zed:")
                    && help.contains("- pi:")
                    && help.contains("- hermes:")
                    && help.contains("- copilot:")
                    && help.contains("- agy:")
                    && help.contains("- acp:")
                    && help.contains("- grok:")
            );
        } else if subcommand == "collect" {
            assert!(
                help.contains("--gemini-session")
                    && help.contains("--zed-thread")
                    && help.contains("--pi-session")
                    && help.contains("--hermes-session")
                    && help.contains("--copilot-session")
                    && help.contains("--agy-session")
                    && help.contains("--acp-session")
                    && help.contains("--grok-session")
            );
        }
    }
    for name in ["bash", "fish", "zsh", "elvish", "powershell"] {
        let output = cli.run(&["completions", name], 0)?;
        assert!(
            [
                "docket",
                "upload-and-verify",
                "gemini-dir",
                "zed-db",
                "pi-dir",
                "hermes-db",
                "gemini-session",
                "zed-thread",
                "pi-session",
                "hermes-session",
                "copilot-dir",
                "agy-dir",
                "copilot-session",
                "agy-session",
                "acp-dir",
                "grok-dir",
                "acp-session",
                "grok-session",
            ]
            .iter()
            .all(|flag| output.contains(flag)),
            "{name}"
        );
    }
    assert!(!cli.path("home").exists());
    Ok(())
}

#[tokio::test]
async fn case_explorer_snapshot() -> TestResult {
    use docket_bin::tui::{TuiApp, render_app};
    use docket_gateway::Gateway;
    use docket_index::SearchQuery;
    use ratatui::{
        Terminal,
        backend::TestBackend,
        style::{Color, Modifier},
    };
    let cli = CliFixture::uploaded()?;
    let gateway = pipeline::gateway(&cli.path("home"))?;
    let mut app = TuiApp::new(
        gateway.index().stats()?,
        gateway.search_cases(&SearchQuery::default())?,
    );
    app.refresh_detail(&gateway).await;
    let mut terminal = Terminal::new(TestBackend::new(120, 30))?;
    terminal.draw(|frame| render_app(frame, &app))?;
    let buffer = terminal.backend().buffer();
    assert!(
        buffer
            .content
            .iter()
            .any(|cell| cell.modifier.contains(Modifier::BOLD) && cell.fg != Color::Reset)
    );
    let screen = pipeline::buffer_to_string(terminal.backend())
        .lines()
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!screen.contains("untrusted_case_data"));
    assert!(screen.contains("own-open/normal"), "{screen}");
    insta::assert_snapshot!("case_explorer", screen);
    Ok(())
}
