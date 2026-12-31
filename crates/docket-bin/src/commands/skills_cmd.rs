use clap::{Args, Subcommand};
use serde::Serialize;
use serde_json::json;

use super::{CommandResult, json_output};

const DOCKET_SKILL_MD: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../skills/docket/SKILL.md"
));

const DOCKET_AUDIT_SKILL_MD: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../skills/docket-audit/SKILL.md"
));

#[derive(Debug, Clone, Copy, Serialize)]
struct SkillSummary {
    name: &'static str,
    version: &'static str,
    description: &'static str,
}

const BUNDLED_SKILLS: &[SkillSummary] = &[
    SkillSummary {
        name: "docket",
        version: env!("CARGO_PKG_VERSION"),
        description: "Read-only search and inspection of past coding-agent sessions in Docket.",
    },
    SkillSummary {
        name: "docket-audit",
        version: env!("CARGO_PKG_VERSION"),
        description: "Evidence-backed 4-rubric skill audit protocol using Docket sessions and audit packs.",
    },
];

/// Print or list version-matched agent skill documents.
#[derive(Debug, Args)]
pub struct SkillsArgs {
    #[command(subcommand)]
    pub command: SkillsCommand,
}

/// Skill document operations.
#[derive(Debug, Subcommand)]
pub enum SkillsCommand {
    /// Print SKILL.md for this docket version to standard output.
    Get {
        /// Print the bundled docket-audit 4-rubric skill audit guide instead of docket.
        #[arg(long)]
        audit: bool,
    },
    /// List bundled skill documents shipped with this docket version.
    List,
}

#[optimize(size)]
pub(super) fn run(args: &SkillsArgs, as_json: bool) -> CommandResult {
    match args.command {
        SkillsCommand::Get { audit } => {
            let (name, content) = if audit {
                ("docket-audit", DOCKET_AUDIT_SKILL_MD)
            } else {
                ("docket", DOCKET_SKILL_MD)
            };
            if as_json {
                json_output(&json!({
                    "name": name,
                    "version": env!("CARGO_PKG_VERSION"),
                    "content": content,
                }))
            } else {
                Ok(content.to_owned())
            }
        }
        SkillsCommand::List => {
            if as_json {
                json_output(&BUNDLED_SKILLS)
            } else {
                Ok(BUNDLED_SKILLS
                    .iter()
                    .map(|skill| {
                        format!("{} ({})\t{}", skill.name, skill.version, skill.description)
                    })
                    .collect::<Vec<_>>()
                    .join("\n"))
            }
        }
    }
}
