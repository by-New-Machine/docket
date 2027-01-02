# ADR-0004: Split core pipeline primitives from built-in client adapters

Status: accepted
Date: 2027-01-02 · Decided by: owner · Confidence: high

## Context

`crates/docket-adapters` previously combined two distinct trust boundaries in a single crate:

1. Security-critical core ingestion, redaction integration, policy evaluation, artifact packaging, session linking, SQLite snapshot isolation, and the OS-sandboxed Tier-2 plugin runner.
2. Twelve built-in read-only client adapters (`acp`, `agy`, `claude`, `codex`, `copilot`, `gemini_cli`, `grok`, `hermes`, `opencode`, `pi`, `t3`, `zed`) that parse untrusted local session files, SQLite databases, and compressed zstd rollouts.

Because both lived in one crate, `docket-adapters` pulled in `docket-redact`, `blake3`, `globset`, `tempfile`, and `thiserror`, while core modules imported types such as `RolloutLimits`, `CodexThreadSummary`, and `normalize_repo_id` directly from the `codex` adapter.

## Decision

Extract core ingestion, packaging, policy, linking, evidence observation, SQLite snapshotting, hashing, and Tier-2 plugin primitives into a new workspace crate, `crates/docket-pipeline`, leaving `crates/docket-adapters` dedicated solely to the 12 built-in read-only client adapters.

- Move `blobs`, `distiller`, `evidence`, `git_origin`, `hash`, `jsonl_stream`, `linker`, `packager`, `plugin`, `policy_rules`, `sqlite_snapshot`, and `unique_keys` from `docket-adapters` to `docket-pipeline`.
- Move `RolloutLimits`, `CodexThreadSummary`, `has_unsafe_repo_path`, and `normalize_repo_id` (in `repo_id.rs`) into `docket-pipeline` so no core module depends on `codex` or any other client adapter.
- Move `AdapterError`, `DiscoveredSession`, `RawArtifactData`, `RawArtifactPayload`, `RawAdapterEvent`, `SourceSession`, `SourceAdapter`, shared size constants, and file/event helpers (`open_regular_source_file`, `has_reserved_part_suffix`, `is_zstd_window_too_large`, `outcome_from_events`, `numeric_exit_code`) into `docket-pipeline`.
- Enforce one-way dependencies: `docket-adapters` depends on `docket-pipeline`, while `docket-pipeline` has zero dependency on `docket-adapters` and zero dependency on `zstd`.
- Drop `docket-redact`, `blake3`, `globset`, `tempfile`, and `thiserror` from `docket-adapters` `[dependencies]` (keeping `docket-redact` and `tempfile` only in `[dev-dependencies]` for integration tests).
- Preserve all ADR-0001 evidence/assessment invariants and ADR-0002 legacy path/env and plugin sandbox exclusion invariants verbatim.

## Rejected

- Keeping all modules in `docket-adapters` would continue coupling security-critical policy/sandbox/packaging code to 12 untrusted-input parsers and `zstd`.
- Re-exporting `docket-pipeline` symbols through `docket-adapters` would blur the crate boundary and weaken dependency auditing.
- Introducing a third trait crate solely for `SourceAdapter` would add unnecessary indirection when `docket-pipeline` already owns packaging, policy, linking, and Tier-2 plugins.

## Consequences

- `docket-pipeline` can be audited and compiled without `zstd` or any client-specific parser.
- `docket-adapters` exposes only the 12 built-in adapter modules and structs (`AcpAdapter` through `ZedAdapter`) with no direct runtime dependency on `docket-redact`, `blake3`, `globset`, `tempfile`, or `thiserror`.
- Consumers such as `docket-bin` import pipeline primitives from `docket_pipeline` and built-in client adapters from `docket_adapters`.
- External dependencies are unchanged; only workspace member wiring and `Cargo.lock` reflect the new internal crate.

Enforced by: crates/docket-pipeline/Cargo.toml, crates/docket-adapters/Cargo.toml, crates/docket-pipeline/tests/plugin_isolation.rs
Code: crates/docket-pipeline/src/lib.rs, crates/docket-pipeline/src/repo_id.rs, crates/docket-adapters/src/lib.rs
