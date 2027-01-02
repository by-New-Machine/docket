# Changelog

All notable changes to Docket (formerly TraceVault) are documented here following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.4.3] - 2027-01-03

### Added

- **Executable held-out regression gate & git-diff editable surface guard (`docket-improve`, #26, #27):** Added `EditableSurface` (strict git-diff attribution enforcing allowlisted modules, denylisted `ProtectedPaths`, and sanitized git metadata/index checks), `EvalScope` (binding proposals, `EvalLoopReport`, and gate reports to an exact model/domain pair), and `PairedEvalGate` (fresh paired incumbent-vs-candidate evaluation over disjoint train/held-out splits with equal retry budgets, `InfraFault` anti-dodge, floor-divided signed deltas, critical-regression veto, and fail-closed rollback enforcement).

### Fixed

- **Bounded WAL purge retry budget & shared plugin pipe-join deadline (`docket-index`, `docket-pipeline`, #41):** Bounded `checkpoint_purge` `PRAGMA wal_checkpoint(TRUNCATE)` retries to a 1-second wall-clock budget while preserving fail-closed `pending_purges` retention on busy writers, shared a single `PIPE_JOIN_GRACE` (`200ms`) deadline across stdout/stderr in `PluginAdapter` so timed-out plugins with detached grandchildren never double-wait, and stabilized slow macOS/Windows test fixtures.

## [0.4.2] - 2027-01-03

### Added

- **Single-node scale hardening across the full stack ([ADR-0006](docs/adr/0006-single-node-scale-hardening.md)):**
  - **Disk-spooled streaming capture & shared batch snapshots (`docket-pipeline`, `docket-adapters`):** Added `SpoolArtifact` (`RawArtifactData::Spool`) to stream chunked raw rollouts up to 64 GiB without buffering full sessions in RAM, deferred staging `cases/` directory creation until atomic commit, and added `SourceAdapter::prepare_batch()` so `t3`, `opencode`, `zed`, `codex`, and `hermes` take one shared SQLite snapshot per sync pass while `claude` reuses an O(1) path map.
  - **Keyset pagination, batched index rebuild & bounded cache eviction (`docket-index`, `docket-gateway`, `docket-export`, `docket-improve`):** Added `list_cases_after`, `list_revisions_after`, `list_revisions_for_case`, `has_revision`, `list_latest_artifact_watermarks_after`, `SearchableCardSource::list_searchable_cards_after`, `get_searchable_card_for_repo`, `SqliteIndex::record_rebuilt_cases_batch`, bounded `SecureCache` eviction, and streaming `for_each_authorized_card`.
  - **Streaming CAS transport, paginated refs, sharded locks & pooled MCP readers (`docket-vault`, `docket-daemon`):** Streamed `PUT /v1/objects/...` and `PUT /v1/refs/...` directly to temporary files with `chunk_idle_timeout` (`30s` default), added `SanitizedVaultReader::list_refs_page` and `GET /v1/refs?limit=&after=&case_id=` (preserving bare `GET /v1/refs` compatibility), sharded `LocalFsVault` locks, parallelized opaque replication, and pooled up to 16 read-only SQLite connections in `docketd`'s `ReloadingIndex`.
  - **O(1)-RAM CLI orchestration (`docket-bin`):** Delegated `Backend::list_refs_page`; streamed `docket index rebuild` via `list_refs_page` with bounded concurrency (`<= 8`), batched `256`-case SQLite writes (`record_rebuilt_cases_batch`), and post-publish keyset `SecureCache` purges; wired `prepare_batch()`, keyset watermarks, per-case revision lookup, and bounded-concurrency (`<= 4`) backup in `docket sync`; switched `docket doctor` orphan checks to O(staging dirs) `has_revision` lookups; paginated `purge-staging` and `gc`; and streamed `docket improve waste` / `skill-coverage` with bounded-concurrency (`<= 8`) event loading and optimized `PolicyFilteredCardSource`.
- **Verified CAS index rebuild & proof retrieval (`docket-index`, `docket-vault`, `docket-daemon`, `docket-bin`):**
  - Added `docket index rebuild [--output PATH | --apply] [--fresh]` to reconstruct a standalone `PRAGMA journal_mode=DELETE` `0600` `index.sqlite` snapshot from encrypted CAS refs, sanitized objects, and stored proofs using `sanitized.agekey` only, pre-ratcheting cross-revision and local `vault_only` policies before writing FTS5 rows ([ADR-0005](docs/adr/0005-verified-cas-index-rebuild.md)).
  - Added `SanitizedVaultReader::get_proof`, `GET /v1/proofs/{case_id}/{revision}` on `docketd` (write-scope auth, `Cache-Control: no-store`, 64 KiB cap), and primary proof replication with read-back verification in `replicate_revision_opaque`.
  - Added `staging_orphans` check to `docket doctor` to flag unindexed staging directories without disclosing private case IDs.

### Changed

- **Dedicated `docket-vault-raw` custody crate ([ADR-0003](docs/adr/0003-dedicated-raw-custody-crate.md)):** Moved `RawKeyRing`, `AgeRawKeyRing`, `seal_raw_object`, `open_raw_object`, and two-domain upload/scrub workflows out of `docket-vault`'s `raw-custody` Cargo feature into a separate `docket-vault-raw` crate depended on only by `docket-bin`, making raw-key linkage into `docketd` structurally impossible even under unified workspace builds.
- **Extracted `docket-pipeline` crate ([ADR-0004](docs/adr/0004-split-pipeline-from-adapters.md)):** Separated shared ingestion, policy, plugin sandbox, linking, SQLite snapshot, distillation, and atomic staging primitives from the twelve built-in client adapters in `docket-adapters`.
- **Per-object streaming upload verification (`docket-vault-raw`, `docket-pipeline`, `docket-bin`):** Added `StagedFileSource` and `upload_and_verify_revision_from_source` with two-pass BLAKE3 + SHA-256 verification and removed `StagedCase::files_content` so `upload-and-verify` no longer materializes an entire revision in RAM.

### Fixed

- **`docket-daemon` hot-reload concurrency:** `ReloadingIndex` and `Gateway::call_tool` now retry once when a clean standalone `index.sqlite` inode swap occurs mid-read while still failing closed on dirty `-wal` / `-journal` sidecars; `replicator` also validates the `proofs` directory against symlinks.
- **Sync, gateway, redaction, index, manifest, and status hardening:** Fixed linked-session watermark skips and non-bijective `same_payload()` checks in `docket sync`; added `original_classification` ratcheting, strict UTF-8 validation in `render_view`, and `offset` pagination (capped at `10,000`) for MCP `search_cases` in `docket-gateway`; capped `RedactionEngine::new` at `64` extra patterns (`MAX_EXTRA_PATTERNS`); removed the unused `patterns` table from fresh `index.sqlite` schemas; deduplicated `looks_like_short_8_3_name` in `docket-improve`; explicitly validated every manifest path via `domain_for_staged_path`; and stopped `docket status --json` from masking non-`NotFound` vault metadata errors or an explicit missing `--vault-dir` / `DOCKET_VAULT_DIR` as `null`.

## [0.4.1] - 2027-01-01

### Fixed

- **Skill-coverage precision (`docket-improve`):** `docket improve skill-coverage` now counts only actual skill tool invocations (`skill`, `load_skill`, etc.) and file/shell read calls targeting a `.../SKILL.md` file (including inline T3 shell command records), ignoring passive mentions in tool outputs, user/assistant prose, errors, and card text.
- **Paginated-read calibration (`docket-improve`):** `docket improve waste` now tracks per-file read slices (`sed -n 'a,bp'`, `nl | sed -n ...`, `read_file` with `StartLine`/`EndLine`, `offset`/`limit`, `view_range`, `ByteOffset`, `head` vs. `tail`, and distinct piped filters) so disjoint paginated reads are no longer misclassified as `redundant_reads`, while overlapping ranges, repeated whole-file/tail/filter reads, and write-reset behavior remain detected.

### Added

- **Privacy-safe archive classification diagnostic (`docket-index`, `docket-bin`):** Added `ReadOnlySqliteIndex::classification_stats()` and an `archive_classification` check to `docket doctor` reporting `vault_only` (`client_nda` vs. `secret`) and `missing_repo_id` counts with a bounded built-in source breakdown without exposing private titles, repositories, or paths and without changing `DoctorReport` compatibility.
- **Contract backward-compatibility tests:** Added regression tests verifying frozen pre-`v0.4.1` `CaseCard`, `EventSpan`, and legacy SQLite index fixtures plus strict `v0.4.0` `WasteReport`, `SkillCoverageReport`, and `DoctorReport` client schemas against `v0.4.1`.

## [0.4.0] - 2027-01-01

### Added

- **Deterministic silent-waste, skill-coverage, and anti-spam proposal gates (`docket-improve`, `docket-bin`):**
  - `docket improve waste [--json]` scans authorized sanitized event streams in a single bounded pass to detect rework loops, redundant file reads (with write/patch reset), and post-user-turn file re-edits while enforcing `policy.toml`, `--allow-rights`, and verified revision bindings.
  - `docket improve skill-coverage [--json] [--skill NAME]` reports per-skill coverage, success rates, and waste deltas against the archive baseline.
  - `docket improve propose [--gate-report]` enforces replace-over-append anti-spam gates, emitting `## Replace or Retire First` and `## Signal Summary` while skipping low-signal clusters as `no_change_justified`.
- **Privacy-safe `audit-pack` export and 4-rubric skill audit guide (`docket-export`, `docket-bin`, `skills/docket-audit`):**
  - `docket export --format audit-pack` emits manifest-bound deterministic JSONL (`docket-audit-pack-v1`) with ratcheted `data_rights`, `noclobber` publication safety, and full compatibility with `--with-provenance`, `--training-reviews`, `--split`, `--repo`, `--outcome`, and `--limit`.
  - Bundled [skills/docket-audit/SKILL.md](skills/docket-audit/SKILL.md) (4-rubric 0–3 scoring protocol with mandatory `No change justified` anti-bloat rule) accessible via `docket skills get --audit` and `docket skills list` without creating `vault_home`.
- **Six new built-in read-only adapters and multi-provider T3 linking (`docket-adapters`, `docket-bin`):**
  - **`pi`** (`--pi-dir`, `--pi-session`) — streaming Pi JSONL session tree parser with active-branch resolution and bounded memory.
  - **`hermes`** (`--hermes-db`, `--hermes-session`) — read-only SQLite snapshot adapter for Hermes agent sessions.
  - **`copilot`** (`--copilot-dir` / `DOCKET_COPILOT_DIR`, `--copilot-session`) — native GitHub Copilot CLI adapter (`events.jsonl`, `workspace.yaml` via zero-dependency parser, legacy `<id>.jsonl`, and `skill.invoked` extraction).
  - **`agy`** (`--agy-dir` / `DOCKET_AGY_DIR`, `--agy-session`) — native Antigravity adapter supporting both standalone (`~/.gemini/antigravity`) and T3-managed (`~/.t3/userdata/providers/antigravity/*/antigravity-acp`) roots with optional `conversation_summaries.db` metadata.
  - **`acp`** (`--acp-dir` / `DOCKET_ACP_DIR`, `--acp-session`) — universal streaming ACP JSON-RPC 2.0 `session/update` adapter covering the long tail of ACP-speaking agents.
  - **`grok`** (`--grok-dir` / `DOCKET_GROK_DIR`, `--grok-session`) — native Grok Build adapter capturing `updates.jsonl` alongside `summary.json` and `signals.json` as extra raw artifacts (`SourceSession::extra_raw_artifacts`).
  - **Multi-provider T3 linking:** `collect --t3-thread` and `sync --source t3` now link Codex, Antigravity, OpenCode, Grok Build, and Claude Code native sessions, and `T3Adapter` maps `file_search` and `subagent` turn items to structured tool calls.
- **OSS governance, templates, and macOS `launchd` guide:** Updated [CONTRIBUTING.md](CONTRIBUTING.md) (`ready-to-spec` → `ready-to-implement`, AI-assisted PR verification, no-training guarantee), [docs/self-hosting.md](docs/self-hosting.md#macos-launchd-background-sync) (`/bin/sh -c 'exec ...'` wrapper avoiding repeated macOS Background Activity banners), and added [.github/ISSUE_TEMPLATE/adapter_request.yml](.github/ISSUE_TEMPLATE/adapter_request.yml).

### Changed

- **Rust `1.101.0` modernization and supply-chain hardening:** Bumped workspace MSRV to `rust-version = "1.101"` (`Cargo.toml`, CI MSRV job, and `deploy/Dockerfile`), enabled `CARGO_PROFILE_RELEASE_TRIM_PATHS=object` across release, Docker, and deep-check builds (keeping `Cargo.toml` compatible with `kani-verifier 0.68.0`), added `.cargo/config.toml` with `[registry] global-min-publish-age = "7 days"`, applied targeted `#[optimize(speed)]` on hot `docket-redact` scanners and `#[optimize(size)]` on cold CLI helper commands, and adopted Rust `1.101` `map_or_default` simplifications across the workspace.
- Updated [docs/privacy-and-data-rights.md](docs/privacy-and-data-rights.md#export-authorization), [docs/architecture.md](docs/architecture.md), [docs/working-with-data.md](docs/working-with-data.md), [docs/roadmap.md](docs/roadmap.md), and [README.md](README.md) for `v0.4.0`.

## [0.3.0] - 2026-12-31

### Added

- Opt-in per-case pseudonymization (`pseudonymize = true` in `policy.toml`) replacing emails, IPv4/IPv6 addresses, and Unix/Windows home usernames with consistent per-case `[REDACTED:<KIND>_N]` placeholders while preserving JSON escapes, code/URL syntax, and byte-identical default-off output ([privacy-and-data-rights.md](docs/privacy-and-data-rights.md#per-case-pseudonyms)).
- Content provenance and training-rights export metadata (`--with-provenance`, `--training-reviews`) with manifest-bound approvals, ratcheted `data_rights`, `training-review.schema.json`, 6-column Parquet provenance support, ATIF v2 `dev.docket` fields, and Kani formal proofs for `ContentOrigin::combine` and `can_export_with_training_gate`.
- Deterministic repository-grouped train/eval export partitioning (`--split <train|eval>`, `--eval-ratio`, `--split-seed`) keyed on verified historical `card.repo_id` via versioned BLAKE3 hashing and exact `u128` fixed-point thresholds ([working-with-data.md](docs/working-with-data.md#split-training-and-evaluation-data)).
- Search [bounded, sanitized event text](docs/working-with-data.md#find-a-case-and-open-the-right-revision) with `search --events` and MCP `search_events`. A writable index upgrade adds the v3 tables without filling them from prior sessions.
- Export [ATIF v2](docs/working-with-data.md#choose-an-export-format) as JSON Lines or a Zstandard-compressed tar archive.
- Inspect [recorded checks](docs/task-evidence.md) on new cards, rebuild a separate encrypted history from eligible revisions and supply independent assessments for specific manifests.
- Estimate costs using a bundled model catalog. The improvement library also adds trajectory comparison, trigger measurement, a simulated driver and evaluation with protected paths.
- Include a CycloneDX SBOM in the release workflow and extend recovery tests for interrupted uploads and replication.
- Browse beyond the first 100 matches in the terminal explorer. Preview indexed excerpts, filter by repository and inspect recorded checks alongside the source label.

### Changed

- **Renamed workspace crates to `docket-*` (Phase 3) and bumped version to `0.3.0`.** Internal crates moved from `crates/tv-*` to `crates/docket-*` (`docket-bin` for the CLI, `docket-daemon` for the daemon, and `docket-{spec,redact,adapters,vault,index,gateway,export,improve}` for libraries) alongside CI, release, Kani, mutants, and Dockerfile updates.
- **Renamed TraceVault to Docket (Phase 1).** CLI and daemon binaries are now `docket` and `docketd`, default vault home is `~/.local/share/docket`, and environment variables use the `DOCKET_*` / `DOCKETD_*` prefix (`DOCKET_HOME`, `DOCKETD_TOKEN`, `DOCKET_INSTALL_DIR`, `DOCKET_VERSION`, `DOCKET_VERIFY_ATTESTATION`, `DOCKET_LIBC`, `DOCKET_TEST_REQUIRE_SANDBOX`). Server defaults move to `/var/lib/docket`, `/var/lib/docket-secondary`, `/etc/docket/docketd.env`, user/group `docket`, and `ghcr.io/by-new-machine/docketd`.
- **Legacy fallback policy.** `DOCKET_HOME` falls back to `TRACEVAULT_HOME`, `CASE_VAULT_HOME`, and an existing `~/.local/share/tracevault` when `~/.local/share/docket` is absent. `DOCKETD_TOKEN` falls back to `TRACEVAULTD_TOKEN` when unset. The plugin sandbox denies both `docket` and legacy `tracevault` protected vault paths. On-disk `.tvpack.zst.age` CAS pack files remain unchanged.
- **ATIF v2 and plugin protocol cutover.** Plugins are named `docket-adapter-*` and receive `DOCKET_PLUGIN_INPUT_COUNT` / `DOCKET_PLUGIN_INPUT_{i}`. ATIF v2 exports emit `exporter: "docket"` and `dev.docket` extensions.
- **RLVR eligibility.** An assessment must independently verify the exact case, revision and manifest. Unassessed cases are counted and skipped. A previously nonempty selection can produce zero rows. Earlier exports remain unchanged.
- **Plugin compatibility.** Every plugin launch requires OS isolation. Plugins receive no session files unless you [grant them explicitly](docs/plugin-protocol.md#explicit-inputs). Existing plugins that scan home directories may need changes. Windows can list plugins but refuses to run them.
- Stream large Codex rollouts and chunk large raw artifacts. Collection still enforces limits on records and staged files.
- Update the [quickstart](README.md#try-a-synthetic-session), [operator guide](docs/working-with-data.md) and [agent guide](skills/docket/SKILL.md) with synthetic examples and checks against this checkout's CLI.

### Fixed

- Discard stale results when the index changes between terminal interactions.
- Count tool invocations once in new cards and ATIF v2 exports. Existing cards remain unchanged.

## [0.2.3] - 2026-12-25

### Fixed

- **Windows release PE/PDB isolation lookup:** Locate `llvm-pdbutil.exe` from `PATH`, preinstalled `C:\Program Files\LLVM\bin`, or Visual Studio LLVM tools (instead of Rust's `llvm-tools` sysroot, which does not bundle `llvm-pdbutil`), and verify `llvm-pdbutil` availability inside `checks (windows-latest)`.

## [0.2.2] - 2026-12-25

### Added

- **First-class Windows (`x86_64-pc-windows-msvc`) support:** Added cross-platform Windows local-disk path validation (`C:/...` policy paths, verbatim `\\?\` stripping, fail-closed UNC/SMB/DeviceNS/NTFS-ADS guards across policies, `.git`, `exclude_paths`, and `checked_directory`), Windows SQLite immutable URI encoding and header-stamped snapshot checks, `USERPROFILE`/`LOCALAPPDATA` defaults, `.exe`/`.cmd`/`.bat` plugin discovery with strict `native_id` allowlist and `taskkill` cleanup, Windows `.vault.lock` locking, `windows-latest` CI and `.zip` release builds with `llvm-pdbutil` PE/PDB isolation verification, and a SHA-256-verified [`install.ps1`](install.ps1) installer.
- **Repository line-ending normalization:** Added `.gitattributes` enforcing LF endings for text files and binary handling for `.sqlite`/`.zst` fixtures across Windows and Unix checkouts.
- **Local Mac gate & nightly deep assurance:** Added [`scripts/check`](scripts/check) (`sccache`, `nextest`, `osv-scanner`, `zizmor`, `actionlint`, `duckdb` Parquet verification, plus `--deep` mode) with [`.githooks/pre-push`](.githooks/pre-push) / [`scripts/setup-hooks`](scripts/setup-hooks), [`osv-scanner.toml`](osv-scanner.toml), [`.dive-ci`](.dive-ci), and [`.github/workflows/nightly.yml`](.github/workflows/nightly.yml) (`macos-26` → `macos-15`, `cargo-mutants`, `cargo-llvm-cov`).

### Changed

- **Optimized CI & release pipeline:** Upgraded CI and release toolchains to Rust `1.101.0` with `CARGO_PROFILE_RELEASE_TRIM_PATHS=object` on release builds (preserving MSRV `1.95.0`), enabled the `mold` linker on Linux jobs, added digest-pinned `rhysd/actionlint` and `wagoodman/dive --ci` container checks, raised Dependabot cooldowns to 7 days, switched macOS Apple Silicon runners to `macos-26` with automatic `macos-15` fallback on unassigned runner timeouts (`MACOSX_DEPLOYMENT_TARGET=11.0` on releases), and kept PR `ci-gate` strictly on deterministic Linux/Windows runners while running macOS CI on `main`, `nightly`, `Release`, and `run-macos`-labeled PRs.

## [0.2.1] - 2026-12-24

### Changed

- **Release targets:** Dropped Intel macOS (`x86_64-apple-darwin`) from release builds, Homebrew formula templates, and `install.sh` (Apple Silicon `aarch64-apple-darwin` plus Linux `x86_64-gnu`, `aarch64-gnu`, and `x86_64-musl` remain).

### Fixed

- **Release workflow:** Fixed tag-to-commit verification in `.github/workflows/release.yml` to query `commits/refs/tags/<tag>` on the GitHub API.

## [0.2.0] - 2026-12-24

### Added

- **`unmatched_data_rights` allowlist mode (`tv-spec`, `tv-adapters`, `tv-cli`)** — Add vault-only `policy.toml` default-deny NDA allowlists (`unmatched_data_rights = "client_nda"`, `allow_repos`, `allow_paths`) with per-session checks across linked cases, all-remote git inspection, strict path canonicalization, and retroactive vetoes in `export` and `improve`.
- **SHA-256-verified [`install.sh`](install.sh)** — Add a POSIX installer verifying `SHA256SUMS.txt`, tar member types, and exact `--version` (with optional `TRACEVAULT_VERIFY_ATTESTATION=1` `gh` provenance verification and musl auto-detection on Linux `x86_64`).
- **`tracevault skills get` and [`skills/docket/SKILL.md`](skills/docket/SKILL.md)** — Ship a version-matched Agent Skills document teaching external agents safe `search_cases` → `read_case` retrieval, pagination, bare 64-hex `blob_ref` rules, and `<untrusted_case_data>` isolation without touching the vault on disk.
- **`GeminiCliAdapter`** — Read local Gemini CLI JSONL and legacy JSON chats, including subagent recordings, edits, and rewinds.
- **`ZedAdapter`** — Read JSON and zstd-compressed agent threads from a read-only snapshot of Zed's SQLite database.
- **CLI and health checks** — Select `gemini-cli` or `zed` in `discover` and `sync`, or collect by `--gemini-session` or `--zed-thread`. Pass `--gemini-dir` or `--zed-db` to `doctor` to check discovery. The CLI reserves both source names against plugin collisions.
- **Specifications and schemas (`tv-spec`)** — [Open Trajectory Format (RFC-0001)](spec/RFC-0001-open-trajectory-format.md) and [Split-Key CAS Vault (RFC-0002)](spec/RFC-0002-split-key-cas-vault.md) drafts, Rust 2024 10-crate workspace, generated JSON Schemas for manifests, cards, events, and archive policies, and [Kani formal verification proofs](crates/docket-spec/src/kani_proofs.rs) covering classification ratchets, export vetoes, and GC transition guards.
- **Core archive, search, TUI, and stdio MCP (`tv-redact`, `tv-adapters`, `tv-vault`, `tv-index`, `tv-gateway`, `tv-cli`)** — Read-only native adapters for T3, Codex, Claude Code, OpenCode, Gemini CLI, and Zed plus an executable [plugin protocol](docs/plugin-protocol.md) with a runnable [sample adapter](examples/plugins/docket-adapter-sample); linear-time redaction gate; post-quantum split-key `age::pq` (ML-KEM-768 + X25519) CAS vault with unified `LocalFsVault`, remote HTTP client (`--vault-url`), and `<vault_home>/config.toml` (`local`, `http`, `s3`, `webdav`, `gdrive` without inline secrets); round-trip verification and `scrub`; SQLite WAL + FTS5 search; `ratatui` TUI; and read-only `rmcp` stdio MCP.
- **CLI workflow & UX commands (`tv-cli`)** — Added `discover` (scan local clients and `PATH` plugins without collecting), `sync` (incremental watermarked collection with `--since`, `--upload`, secondary replication, and `--purge-staging`), `purge-staging` and `upload-and-verify --purge-staging` (safe cleanup of verified staging copies after `RestoreProof`), `completions` (`clap_complete` shell scripts), and `list` masking of `vault_only` metadata by default (`--include-vault-only`).
- **Datasets, failure analysis, and self-hosted daemon (`tv-export`, `tv-improve`, `tv-daemon`)** — Rights-filtered dataset exports (Parquet, ATIF-v1.6, SFT, DPO, RLVR, SWE-bench); failure clustering, Fix Ladder Markdown proposals, and SHA-256 holdout evaluation; headless `tracevaultd` HTTP CAS receiver, secondary ciphertext replication, Streamable HTTP MCP with hot-reload `index.sqlite` inode tracking, and built-in `tracevaultd healthcheck`.
- **Verification, release automation, and community files** — Added [`deny.toml`](deny.toml) (`cargo-deny`), [Kani workflow](.github/workflows/kani.yml), CI hygiene and MSRV (`1.95.0`) jobs in [CI](.github/workflows/ci.yml), `insta` snapshot suites across CLI/TUI/export/improve, 5-target [release workflow](.github/workflows/release.yml) (including `x86_64-unknown-linux-musl`) with `actions/attest-build-provenance` attestations for tarballs and GHCR `tracevaultd` images, `SHA256SUMS.txt`, generated [Homebrew formula](packaging/homebrew/docket.rb.tmpl), `cargo-binstall` metadata, [Roadmap](docs/roadmap.md), [VHS demo tape](docs/demo.tape), [Code of Conduct](CODE_OF_CONDUCT.md), GitHub issue/PR templates, and Dependabot.
- **Operations and documentation** — [Architecture](docs/architecture.md), [Privacy and data rights](docs/privacy-and-data-rights.md), [Self-hosting](docs/self-hosting.md), [Security](SECURITY.md), and [Contributing](CONTRIBUTING.md) guides; and hardened [Dockerfile](deploy/Dockerfile), [Docker Compose](deploy/docker-compose.yml), and [systemd unit](deploy/docketd.service).

### Changed

- Replaced the TypeScript/Bun prototype with a pure Rust 2024 workspace using content-addressed split-key `age::pq` storage. Default CLI vault home is `~/.local/share/tracevault`.
- Made `tracevault gc` default to read-only dry-run mode (`--dry-run`); `--execute` remains locked with exit status `2`.
- Modularized crates so every Rust source file under `crates/*/src/` stays at `<= 1000` lines, with streaming ciphertext transfers and bounded memory usage in `tv-daemon` and `tv-export`, plus atomic staging rollback if SQLite indexing fails.

### Fixed

- SQLite snapshots now handle leftover empty journals without creating WAL or shared-memory files beside idle source databases.
- On Unix, `LocalFsVault` now uses shared and exclusive `flock` locks to prevent concurrent readers from racing file replacements.

### Security

- SQLite adapter errors report the failed operation and available result code without echoing database-supplied text.
- **Policy enforcement:** Enforced `exclude_paths` globs during collection (rejecting matching session `cwd`s and redacting matching tool events to `[REDACTED:EXCLUDED_PATH]` with `secret` escalation) and persisted repository `.archive-policy.toml` `allow_export = false` as a monotonic export veto.
- **Scoped daemon tokens & secret delivery:** Added `--write-token-{env,file}` (`/v1/*` only) and `--mcp-read-token-{env,file}` (`/mcp` only, returning `403 Forbidden` on `/v1/*`) alongside legacy `--auth-token-{env,file}`, with non-symlink `0600`/`0400` token file loading for systemd `LoadCredential=` and Docker secrets.
- **Hardened CAS & daemon invariants:** Unified `LocalFsVault` (`0700`/`0600` enforced even on existing paths, parent-dir `fsync`, symlink/hardlink rejection, write-once CAS returning `204` on identical retries and `409 Conflict` on mismatch), `age-encryption.org/v1\n` framing checks on object/ref uploads, 64 KiB JSON proof cap, startup and metadata `sanitized.agekey` recipient binding checks, and `ReloadingIndex` inode/sidecar verification on `index.sqlite` hot reloads.
- **Metadata & prompt-injection hardening:** Blanked `title`, `card_json`, `error_tags_json`, and `sanitized_excerpt` in `index.sqlite` for `vault_only` cases; neutralized both opening and closing `<untrusted_case_data` tags (case and whitespace variants) in `tv-spec`; and installed a `panic::set_hook` terminal guard in `tracevault tui` so raw mode restores cleanly under `panic = "abort"`.
- **Release & dependency isolation:** Enforced separate Cargo release builds for `tv-cli` and `tv-daemon`, dependency-tree checks blocking `raw-custody` and cloud/SSH crates (`russh`, `ssh-key`, `services-sftp`, `services-s3`, `aws-lc`) from `tv-daemon`, and pre-`strip` `nm -C`/`strings` symbol verification ([Release isolation](SECURITY.md#release-isolation)).
- **Keyless receiver & scanner-safe fixtures:** Enabled keyless receiver mode so `tracevaultd` can ingest and store encrypted CAS objects without either private identity, and assembled synthetic token patterns in test suites via compile-time `concat!` to prevent static secret-scanner false positives.

## [0.1.0-ts-prototype] - 2026-12-19

### Added

- Archived `v0.1.0-ts-prototype` tag preserving the initial TypeScript/Bun prototype with linked T3 + Codex collection, restic-backed storage, FTS5 search, an OpenTUI browser, and read-only stdio MCP.
