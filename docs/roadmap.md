# Docket roadmap

Docket's first job is to collect useful work records, store them efficiently and make them easy to find, inspect and reuse. The owner chooses the sources, access rules and how much data stays on the workstation. The same collection can help recover a solution, prepare training and evaluation datasets, or identify improvements to the development environment.

This page distinguishes capabilities in this checkout from work still under consideration. See the [changelog](../CHANGELOG.md) for tagged versions and the [walkthrough](../README.md#try-a-synthetic-session) for a reproducible example.

## Available in this checkout

| Task | What works | Boundary |
| --- | --- | --- |
| [Collect](working-with-data.md#choose-a-source) | Twelve built-in read-only adapters (`t3` with multi-provider linking, `agy`, `codex`, `opencode`, `grok`, `pi`, `copilot`, `hermes`, `claude`, `gemini-cli`, `zed`, and universal `acp`), explicitly selected plugin inputs, incremental sync, chunked Codex rollouts and opt-in [per-case pseudonymization](privacy-and-data-rights.md#per-case-pseudonyms) | Client coverage depends on the available source records. Plugin execution requires supported isolation on macOS or Linux. |
| [Store and verify](architecture.md#from-session-to-revision) | Separate raw and sanitized key domains, deduplicated objects, verification, replication and verified staging removal across the `docket-*` [workspace crates](architecture.md#workspace-crates) | Client originals remain on disk. A copy of the object store lacks keys and the search index. |
| [Find past work](working-with-data.md#find-a-case-and-open-the-right-revision) | Card and event search, terminal browsing across pages, repository filters, targeted reads and bundled [agent](../skills/docket/SKILL.md) and [skill-audit](../skills/docket-audit/SKILL.md) guides (`docket skills list`) | Event indexing is bounded. An older archive can lack event rows. The server requires its own index snapshot for MCP. |
| [Reuse permitted data](working-with-data.md#choose-an-export-format) | Parquet, ATIF v1.6 and v2 outputs, supervised examples, preference pairs, verifiable rewards, benchmark candidates, privacy-safe `audit-pack` bundles, [content provenance and training-rights export gates](privacy-and-data-rights.md#export-authorization) and [repo-grouped train/eval splits](working-with-data.md#split-training-and-evaluation-data) | Redaction and pseudonymization need review. Rewards require a matching [independent assessment](task-evidence.md). External trainer and benchmark compatibility varies. |
| [Review recurring work](working-with-data.md#analyze-past-work) | Failure clusters, deterministic silent-waste (`improve waste`) and skill-coverage (`improve skill-coverage`) detectors, anti-spam proposal drafts (`improve propose`), held-out tag coverage and offline cost estimates | These commands do not execute proposals, measure their causal effect or reconcile provider bills. |

The workspace uses the `docket-*` crate layout (`docket-bin`, `docket-daemon`, and `docket-{spec,redact,adapters,vault,index,gateway,export,improve}`). The [improvement library](../crates/docket-improve/src/lib.rs) also contains trajectory comparison, trigger measurement, a simulated driver, protected paths, an evaluation loop, git-diff editable surfaces (`EditableSurface`), model/domain evaluation scopes (`EvalScope`), and an executable held-out regression gate (`PairedEvalGate`). Those library interfaces are distinct from the six `docket improve` commands. There is no unattended process that rewrites the owner's environment.

## Priorities for the archive

1. **Reliable accumulation.** Make it easy to pin and roll back the daily collector, keep development data separate and see which sources or updates were skipped. Scheduling with launchd or cron remains an operator decision (see [macOS `launchd` background sync](self-hosting.md#macos-launchd-background-sync)). A schema backup already precedes a writable v1 or v2 index migration. A complete rollback and compatibility workflow remains open.
2. **Useful retrieval at a known storage cost.** Measure which real queries are missed by summary and event search, how much the event index costs on disk and how older sessions should be indexed. Preserve the existing restrictions on search and avoid accepting arbitrary agent SQL.
3. **Dataset quality and auditability.** Validate concrete downstream uses of ATIF v2, `audit-pack`, and the training formats against selected readers. Track provenance, duplicate work, missing labels and train/evaluation overlap. Explore operator-controlled refresh of the model catalog. Keep collection and retrieval usable offline.
4. **Recovery and disk use.** Measure workstation bytes before and after each storage choice, including the source clients, staging, index, cache and backups. Test recovery on an independent device. [Vault simulations](../crates/docket-vault-raw/tests/fault_simulation.rs), [network tests](../crates/docket-daemon/tests/cases/network.rs) and [MCP tests](../crates/docket-daemon/tests/cases/mcp.rs) cover selected faults. Process crashes on independent hosts and native deletion remain separate work.

## Further proposals

These are candidates for evaluation. No release or date is promised.

- **Source coverage.** Keep adding read-only adapters via ACP or Tier-2 plugins when a new client emerges (for example Warp via plugin/ACP rather than native AGPL/Protobuf parsing). Windows [plugin execution](plugin-protocol.md#execution-requirements) stays disabled pending a vetted implementation that restricts reads, denies writes and network access, controls child lifetimes from launch and passes native tests.
- **Feedback from the archive.** Try isolated patch verification, protected grading inputs and a verifier independent of the proposer. Test any live model connection outside the default collection path. Potential consumers include local fine-tuning, evaluation runners and observability tools.
- **Additional assurance.** Evaluate opt-in local-only privacy auditing, scanning of container layers and vendored C libraries, continuous fuzzing and a pre-launch security review.
- **Optional interfaces.** Consider a graphical explorer, additional MCP capabilities and credential isolation for agents that need them. Keep the CLI and terminal explorer usable independently.

## Outside the core

- Keep immutable sanitized logs, deterministic collection, deterministic indexing, deterministic re-distillation and retrieval at query time as the default, with zero LLM or Python in the default collection path. Exclude vector databases, knowledge-graph memory layers and LLM consolidation during writes or in the background.
- Tiny, reliable, strictly local-only opt-in models for pre-export privacy/PII auditing remain open for evaluation outside the default collector. They must never be required for collection, indexing, verification or search.
- Configuration stays in TOML. Keep `NVIDIA-NeMo/Curator`, Apple Foundation Models and Evaluations, `apple/pkl`, `openai/openai-agents-python` and embedded Python or Swift runtimes outside the Rust crates.
