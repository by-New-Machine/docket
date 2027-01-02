# ADR-0005: Verified CAS index rebuild and proof retrieval

Status: accepted
Date: 2027-01-02 · Decided by: owner · Confidence: high

## Context

`index.sqlite` is a derived local search and state index, while the encrypted CAS vault (`vault.meta.json`, `refs/<case_id>/rev-<N>.json.age`, `objects/<domain>/<blake3>.tvpack.zst.age`, and `proofs/<case_id>/rev-<N>.proof.json`) is the source of truth. Previously:

1. There was no CLI command to rebuild `index.sqlite` from CAS using only `sanitized.agekey` (for workstation recovery, provisioning a second machine, or generating a standalone snapshot for `docketd` MCP).
2. `SanitizedVaultReader` and `docketd` (`PUT /v1/proofs/{case_id}/{revision}`) could write proofs but could not read them back over the trait or HTTP API, and `replicate_revision_opaque` copied objects and refs without copying `proof.json` to secondary vaults.
3. Replacing `index.sqlite` atomically while `docketd` served `/mcp` could fail in-flight reads instead of retrying once on a clean standalone inode swap.

## Decision

Provide a verified, sanitized-only CAS rebuild workflow (`docket index rebuild [--output PATH] [--apply] [--fresh]`):

- Extend `SanitizedVaultReader` with `get_proof` (implemented across `LocalFsVault`, `OpenDalVault`, `HttpVaultBackend`, and `docket-bin::Backend`), expose `GET /v1/proofs/{case_id}/{revision}` on `docketd` under write-scope bearer auth with `Cache-Control: no-store` and the 64 KiB cap, and copy primary `proof.json` when present during `replicate_revision_opaque` (ignoring `NotFound` for legacy vaults).
- Require only `sanitized.agekey` (`raw.agekey` is never opened or referenced). Verify `vault.meta.json` key binding before reading any refs.
- Decrypt every ref, validate `case_id`, `revision`, and digest sets, verify BLAKE3 + SHA-256 on every agent-readable object (`distilled/card.json`, `sanitized/events.jsonl`, and all `sanitized/blobs/*`) one object at a time plus `case_id` match on card and events, verify every `raw/*` object exists with a bounded ciphertext size via `head_object`, and validate `proof.json` against `case_id`, `revision`, `snapshot_id == blake3(ref_plain)[..16]`, `verified_files`, and RFC 3339 `verified_at`. Record verified revisions as `RestoredVerified` only when both `raw/*` existence and `proof.json` pass, and as `UploadedPrimary` otherwise (never export-eligible).
- Compute the monotonic cross-revision policy ratchet across all revisions of each case — plus any existing policy floor from `index.sqlite` and any existing `--output` target unless `--fresh` is explicitly passed, re-verified under `PublicationLock` — BEFORE writing any rows into the new SQLite database so `vault_only` cases never touch FTS5 or leave plaintext bytes on disk.
- Build the temporary database inside a private `0700` directory on the target filesystem, finalize it as a standalone `journal_mode=DELETE` snapshot (`PRAGMA wal_checkpoint(TRUNCATE)` + `PRAGMA journal_mode = DELETE` + `PRAGMA integrity_check`), `fchmod` to `0600`, publish atomically under `PublicationLock`, and only then clean up stale `-wal`/`-shm`/`-journal` sidecars.
- Allow `docketd`'s `ReloadingIndex` and MCP `call_tool` to retry once on a clean standalone inode swap with zero non-empty `-wal`/`-journal` sidecars while continuing to reject dirty sidecars and double races.

## Rejected

- Marking every ref present in CAS as `RestoredVerified` without verifying `proof.json` would bypass restore-verification gating for `docket export`.
- Replaying revisions incrementally into FTS5 and deleting later when a higher revision ratchets to `vault_only` could leave plaintext pages in the SQLite file.
- Requiring `raw.agekey` for index rebuilds would violate split-key custody and prevent rebuilding on sanitized-only servers.

## Consequences

- Operators can recover `index.sqlite` from a local, HTTP `docketd`, S3/WebDAV, or replicated secondary CAS vault using only `sanitized.agekey`.
- Rebuilt snapshots are directly consumable by `docketd /mcp` and can be swapped atomically without dropping active MCP reads.
- Unverified or proof-missing revisions remain visible as `UploadedPrimary` until re-verified.

Enforced by: crates/docket-index/tests/rebuild_suite.rs, crates/docket-daemon/tests/daemon_suite.rs, crates/docket-bin/tests/cli_suite.rs
Code: crates/docket-index/src/sqlite/rebuild.rs, crates/docket-bin/src/commands/index_cmd.rs, crates/docket-daemon/src/server/cas.rs, crates/docket-daemon/src/server/gateway.rs
