# ADR-0003: Extract raw-custody into a dedicated crate

Status: accepted
Date: 2027-01-02 · Decided by: owner · Confidence: high

## Context

Raw custody (`RawKeyRing`, `AgeRawKeyRing`, `seal_raw_object`, `open_raw_object`, upload/verify, and scrub workflows) previously lived behind the `docket-vault/raw-custody` Cargo feature. During workspace builds, Cargo feature unification could link raw-key code into `docketd` unless every build invocation kept `docket-bin` and `docket-daemon` separate.

## Decision

Move all raw-custody code and tests into a dedicated workspace crate, `docket-vault-raw`, depended on only by `docket-bin`. Remove the `raw-custody` feature from `docket-vault`. Expose only domain-neutral age identity and zstd/integrity helpers from `docket-vault` for `docket-vault-raw` to reuse.

Enforce zero `docket-vault-raw` and `raw-custody` matches in `cargo tree` for `docket-vault`, `docket-gateway`, `docket-export`, `docket-improve`, and `docket-daemon`, and keep pre-`strip` `nm`/`strings`/PDB checks on release binaries as defense in depth.

## Rejected

- Keeping `raw-custody` as a Cargo feature relies on invocation hygiene to stop feature unification from linking raw custody into `docketd`.
- Duplicating age identity permission, symlink, and size-cap guards inside `docket-vault-raw` risks security drift between raw and sanitized key handling.

## Consequences

- Raw-key linkage into `docketd` or agent-facing crates is structurally impossible in the Cargo dependency graph.
- `docket-vault` no longer carries optional `chrono` or `sha2` dependencies.
- Workspace tests cover `docket-vault-raw` directly without separate `--features raw-custody` runs.

Enforced by: scripts/check, deploy/Dockerfile, .github/workflows/ci.yml, .github/workflows/release.yml, .github/actions/build-macos-release/action.yml
Code: crates/docket-vault-raw/src/lib.rs, crates/docket-vault/src/crypto.rs, crates/docket-vault/src/cas.rs
