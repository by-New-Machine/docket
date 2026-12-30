# Docket roadmap

Docket's first job is to collect useful work records, store them efficiently and make them easy to find, inspect and reuse. The owner chooses the sources, access rules and how much data stays on the workstation. The same collection can help recover a solution, prepare training and evaluation datasets, or identify improvements to the development environment.

This page distinguishes capabilities in this checkout from work still under consideration. See the [changelog](../CHANGELOG.md) for tagged versions and the [walkthrough](../README.md#try-a-synthetic-session) for a reproducible example.

## Available in this checkout

| Task | What works | Boundary |
| --- | --- | --- |
| [Collect](working-with-data.md#choose-a-source) | Six native adapters, explicitly selected plugin inputs, incremental sync and chunked Codex rollouts | Client coverage depends on the available source records. Plugin execution requires supported isolation on macOS or Linux. |
| [Store and verify](architecture.md#from-session-to-revision) | Separate raw and sanitized key domains, deduplicated objects, verification, replication and verified staging removal | Client originals remain on disk. A copy of the object store lacks keys and the search index. |
| [Find past work](working-with-data.md#find-a-case-and-open-the-right-revision) | Card and event search, terminal browsing across pages, repository filters, targeted reads and a [bundled agent guide](../skills/docket/SKILL.md) | Event indexing is bounded. An older archive can lack event rows. The server requires its own index snapshot for MCP. |
| [Reuse permitted data](working-with-data.md#choose-an-export-format) | Parquet, ATIF v1.6 and v2 outputs, supervised examples, preference pairs, verifiable rewards and benchmark candidates | Redaction needs review. Rewards require a matching [independent assessment](task-evidence.md). External trainer and benchmark compatibility varies. |
| [Review recurring work](working-with-data.md#analyze-past-work) | Failure clusters, proposal drafts, held-out tag coverage and offline cost estimates | These commands do not execute proposals, measure their causal effect or reconcile provider bills. |

The [improvement library](../crates/docket-improve/src/lib.rs) also contains trajectory comparison, trigger measurement, a simulated driver, protected paths and an evaluation loop. Those library interfaces are distinct from the four `docket improve` commands. There is no unattended process that rewrites the owner's environment.

## Priorities for the archive

1. **Reliable accumulation.** Make it easy to pin and roll back the daily collector, keep development data separate and see which sources or updates were skipped. Scheduling with launchd or cron remains an operator decision. A schema backup already precedes a writable v1 or v2 index migration. A complete rollback and compatibility workflow remains open.
2. **Useful retrieval at a known storage cost.** Measure which real queries are missed by summary and event search, how much the event index costs on disk and how older sessions should be indexed. Preserve the existing restrictions on search and avoid accepting arbitrary agent SQL.
3. **Dataset quality.** Validate concrete downstream uses of ATIF v2 and the training formats against selected readers. Track provenance, duplicate work, missing labels and train/evaluation overlap. Explore operator-controlled refresh of the model catalog. Keep collection and retrieval usable offline.
4. **Recovery and disk use.** Measure workstation bytes before and after each storage choice, including the source clients, staging, index, cache and backups. Test recovery on an independent device. [Vault simulations](../crates/docket-vault/tests/fault_simulation.rs), [network tests](../crates/docket-daemon/tests/cases/network.rs) and [MCP tests](../crates/docket-daemon/tests/cases/mcp.rs) cover selected faults. Process crashes on independent hosts and native deletion remain separate work.

## Further proposals

These are candidates for evaluation. No release or date is promised.

- **Source coverage.** Explore Agent Client Protocol interoperability and additional adapters when a source is missing. Windows [plugin execution](plugin-protocol.md#execution-requirements) stays disabled pending a vetted implementation that restricts reads, denies writes and network access, controls child lifetimes from launch and passes native tests.
- **Feedback from the archive.** Try isolated patch verification, protected grading inputs and a verifier independent of the proposer. Test any live model connection outside the default collection path. Potential consumers include local fine-tuning, evaluation runners and observability tools.
- **Additional assurance.** Evaluate local-only privacy auditing, scanning of container layers and vendored C libraries, continuous fuzzing and a pre-launch security review.
- **Optional interfaces.** Consider a graphical explorer, additional MCP capabilities and credential isolation for agents that need them. Keep the CLI and terminal explorer usable independently.

## Outside the core

- Keep immutable sanitized logs, deterministic indexing and retrieval at query time. Exclude vector databases, knowledge-graph memory layers and LLM consolidation during writes or in the background. Keep re-distillation deterministic.
- Configuration stays in TOML. Keep `NVIDIA-NeMo/Curator`, Apple Foundation Models and Evaluations, `apple/pkl`, `openai/openai-agents-python` and embedded Python or Swift runtimes outside the Rust crates.
