# ADR-0002: Rename TraceVault to Docket in phases

Status: accepted
Date: 2026-12-30 · Decided by: owner · Confidence: high

## Context

The product is renaming from TraceVault to **Docket** (`by-New-Machine/docket`, binaries `docket` and `docketd`). Existing workstations hold live encrypted archives under `~/.local/share/tracevault`, and `crates.io` already assigns `docket` and `docket-cli`. Open CI PRs #15 and #16 touch `crates/tv-*` paths.

## Decision

Execute the rename in phases. Ship the user-facing layer first (`docket`/`docketd`, installers, workflows, docs, MCP server `docket`, ATIF v2 `dev.docket`, plugins `docket-adapter-*` and `DOCKET_PLUGIN_INPUT_*`) while preserving workspace crate directories `crates/tv-*` until PRs #15 and #16 settle; rename crates later using `docket-bin` for the CLI crate and `docket-*` for the rest. Keep existing `.tvpack.zst.age` CAS paths unchanged. Preserve access to existing archives via `DOCKET_HOME -> TRACEVAULT_HOME -> CASE_VAULT_HOME`, `DOCKETD_TOKEN -> TRACEVAULTD_TOKEN` (only when unset), and `~/.local/share/docket` falling back to existing `~/.local/share/tracevault` while failing closed on symlinks. Keep both `docket` and legacy `tracevault` paths excluded from the plugin sandbox.

## Rejected

- Renaming all `crates/tv-*` directories immediately would create widespread merge conflicts with open PR #16.
- Hard cutover of default home paths would silently hide live local archives behind a new empty directory.
- Reusing `docket-vault` for the CLI conflicts with the existing `tv-vault` library crate.

## Consequences

- Existing archives remain readable without re-encryption or CAS migration.
- Package names stay `tv-*` temporarily until Phase 3 (`docket-bin`, `docket-daemon`, `docket-vault`, etc.).

Enforced by: crates/docket-bin/tests/workflow/mod.rs, crates/docket-daemon/tests/cases/cli.rs, crates/docket-bin/tests/sources/mod.rs
Code: crates/docket-bin/src/paths.rs, crates/docket-daemon/src/config.rs, crates/docket-adapters/src/plugin/sandbox/snapshot.rs
