# Architecture

This guide describes the current source tree. Start with [working with data](working-with-data.md) for user workflows. A workstation keeps the local index and keys. The primary object store can be local or remote. Only a separate, explicitly provisioned server index can provide remote search.

## Processes and trust boundaries

The workstation runs **`docket`**. The optional **`docketd`** daemon receives encrypted objects. The diagram shows alternative destinations for those objects.

```mermaid
flowchart TD
    subgraph Workstation ["Workstation — docket (raw + sanitized keys)"]
        client["Client databases and plugins"] --> adapters["Adapters, exclusions and linker"]
        adapters -->|"raw artifacts"| staging["Private plaintext staging"]
        adapters --> redact["Redaction and card distillation"]
        redact -->|"sanitized files"| staging
        redact --> index["Plaintext SQLite and bounded FTS5 indexes"]
        staging -->|"upload-and-verify (local FS, HTTP, OpenDAL)"| pcas["Primary CAS (raw + sanitized)"]
        pcas -->|"replicate (local FS or HTTP)"| scas["Secondary CAS"]
        index --> gw["Read gateway (sanitized key only)"]
        pcas -->|"sanitized objects only"| gw
        gw --> surfaces["read / TUI / stdio MCP"]
    end

    subgraph Server ["Server — docketd (no docket-vault-raw)"]
        http["HTTP client (scoped Bearer auth)"] --> recv["Write-once CAS receiver"]
        recv --> dcas["Filesystem CAS"]
        dcas -->|"sanitized key + ref"| dsec["Secondary CAS"]
        dcas -->|"sanitized key + hot-reloading index"| dgw["Read gateway"]
        dgw --> dmcp["Streamable HTTP MCP (/mcp)"]
    end

    staging -.->|"encrypted by CLI before transfer"| http
    index -.->|"separate snapshot for MCP"| dgw
    pcas -.->|"--secondary-url"| http
```

- **Local, HTTP, and cloud backends in the CLI.** The [CLI](../crates/docket-bin/src/commands/mod.rs) talks directly to a local `LocalFsVault` by default, to a remote `docketd` over HTTPS via [`HttpVaultBackend`](../crates/docket-vault/src/http_backend.rs) (`--vault-url`, `--secondary-url`, or `<vault_home>/config.toml`), or to feature-gated OpenDAL cloud stores (`s3`, `webdav`, `gdrive`) configured in [`<vault_home>/config.toml`](../crates/docket-bin/src/backend/config.rs).
- **No server-side indexing.** Uploading ciphertext to `docketd` does not create or update a search index. Serving HTTP MCP still requires pushing a standalone `index.sqlite` snapshot to the server.
- **Read path.** The gateway receives only the sanitized key. This limits its API. A process with direct filesystem access under the workstation account can still read plaintext files or keys. See [key custody](../SECURITY.md#split-key-custody).

> [!IMPORTANT]
> **Raw custody lives exclusively in `docket-vault-raw` ([ADR-0003](adr/0003-dedicated-raw-custody-crate.md)).** Only `docket-bin` depends on `docket-vault-raw`, so Cargo feature unification cannot link raw-key code into `docketd`. Release packaging still builds `docket-bin` and `docket-daemon` separately and verifies unstripped symbols as defense in depth.
>
> ```sh
> cargo build --release --locked -p docket-bin
> cargo build --release --locked -p docket-daemon
> ```
>
> See [build isolation and key custody](../SECURITY.md) for binary verification steps.

## Workspace crates

| Crate | Entry point | Responsibility |
| --- | --- | --- |
| `docket-spec` | [`crates/docket-spec/src/lib.rs`](../crates/docket-spec/src/lib.rs) | Shared IDs, classifications, optional policy axes, validated relative paths, lifecycle transitions, trajectory records, `<untrusted_case_data>` framing, and JSON schemas. |
| `docket-pipeline` | [`crates/docket-pipeline/src/lib.rs`](../crates/docket-pipeline/src/lib.rs) | Shared adapter traits/limits, [external plugin sandbox](plugin-protocol.md), linking, `exclude_paths` glob enforcement, event ordering, blob offload, card distillation, read-only SQLite snapshots, and atomic staging ([ADR-0004](adr/0004-split-pipeline-from-adapters.md)). |
| `docket-adapters` | [`crates/docket-adapters/src/lib.rs`](../crates/docket-adapters/src/lib.rs) | Twelve built-in client adapters converting local databases and session logs into `SourceSession` values. |
| `docket-redact` | [`crates/docket-redact/src/engine.rs`](../crates/docket-redact/src/engine.rs) | Aho-Corasick prefiltered, `Cow`-backed redaction engine returning masked text, match counts by rule, and a flag that can escalate sensitivity. |
| `docket-vault` | [`crates/docket-vault/src/lib.rs`](../crates/docket-vault/src/lib.rs) | Sanitized-domain key ring, `SanitizedVaultReader`, `VaultBackend`, opaque replication, `LocalFsVault`, feature-gated [`HttpVaultBackend`](../crates/docket-vault/src/http_backend.rs) (`remote-http`), and [`OpenDalVault`](../crates/docket-vault/src/backend.rs) (memory, filesystem, and `cloud-backends` for S3, WebDAV, and Google Drive). |
| `docket-vault-raw` | [`crates/docket-vault-raw/src/lib.rs`](../crates/docket-vault-raw/src/lib.rs) | Workstation-only raw key custody (`RawKeyRing`, `AgeRawKeyRing`, `seal_raw_object`, `open_raw_object`) and two-domain upload-and-verify / scrub workflows ([ADR-0003](adr/0003-dedicated-raw-custody-crate.md)). |
| `docket-index` | [`crates/docket-index/src/sqlite/mod.rs`](../crates/docket-index/src/sqlite/mod.rs) | SQLite WAL database, FTS5 search, standalone CAS rebuild snapshots, `SearchableCardSource`, revision state, monotonic policy ratchets, and rights checks. Its [cache](../crates/docket-index/src/cache.rs) accepts only validated paths under `sanitized/` and `distilled/`. |
| `docket-gateway` | [`crates/docket-gateway/src/gateway.rs`](../crates/docket-gateway/src/gateway.rs) | Combines the index, read cache, sanitized reader, and key ring. Both stdio and HTTP transports share its [MCP tools](../crates/docket-gateway/src/mcp.rs). |
| `docket-export` | [`crates/docket-export/src/exporter.rs`](../crates/docket-export/src/exporter.rs) | Selects eligible `RestoredVerified` (or later) revisions, reads cards and events with the sanitized key, and rechecks rights and digest bindings before publishing output. |
| `docket-improve` | [`crates/docket-improve/src/lib.rs`](../crates/docket-improve/src/lib.rs) | Clusters failure tags, measures silent waste and skill coverage, and drafts anti-spam proposals from searchable cards and authorized sanitized streams. |
| `docket-bin` | [`crates/docket-bin/src/main.rs`](../crates/docket-bin/src/main.rs) | Builds `docket`: discovery, sync, collection, verification, replication, verified CAS index rebuild, staging cleanup, terminal UI, and stdio MCP across local, HTTP, and cloud backends. |
| `docket-daemon` | [`crates/docket-daemon/src/main.rs`](../crates/docket-daemon/src/main.rs) | Builds `docketd`: scoped-auth write-once filesystem CAS receiver, secondary replication, hot-reloading Streamable HTTP MCP, and built-in `healthcheck`. |

## From session to revision

The [source table](working-with-data.md#choose-a-source) identifies the twelve built-in adapters, their inputs and the plugin protocol. Collection can capture an exported record or a source file. In particular a T3, OpenCode, Zed or Hermes artifact is an export of a session, not a byte copy of the client database.

The CLI reserves all twelve source names when selecting [plugins](plugin-protocol.md#discovery-and-selection). By default, `doctor` checks for detected source paths without opening client stores. Explicit override flags (and `DOCKET_COPILOT_DIR`, `DOCKET_AGY_DIR`, `DOCKET_ACP_DIR`, `DOCKET_GROK_DIR`) run discovery and report counts or errors.

1. **Identify the case.** `collect` selects one native session. T3 can include linked Codex, Antigravity, OpenCode, Grok Build and Claude Code sessions by native reference. If no exact link loads, `--heuristic-link` opts into a match by directory, timing and text. The [linker](../crates/docket-pipeline/src/linker.rs) uses a date prefix from the primary creation time (fallback `1970-01-01`), the source name and the first eight SHA-256 hex digits of `source:native_id`. Explicit collection increments the revision. [Sync](working-with-data.md#collect-and-verify) uses `SourceAdapter::prepare_batch()` (one shared SQLite snapshot per SQLite-backed adapter and a cached path map for Claude) plus keyset-paginated watermarks to skip known inputs cleanly ([ADR-0006](adr/0006-single-node-scale-hardening.md)).
2. **Stage and index.** The [packager](../crates/docket-pipeline/src/packager.rs) evaluates exclusions, keeps the source artifacts separate (streaming oversized raw sessions through disk-spooled `.part-NNNN` chunks up to 64 GiB), orders events by parsed time, redacts text, offloads large values and distills a card. It keeps original time strings. The manifest binds logical file paths to SHA-256 and BLAKE3 digests and records the effective policy. The CLI publishes the staging directory and records the revision, effective rights and permitted search data in SQLite. Staging and SQLite are separate stores.
3. **Upload and verify.** The [CLI](../crates/docket-bin/src/commands/revision.rs) validates the staging tree and manifest against the index and streams staged files one object at a time through `StagedFileSource`. The [vault workflow](../crates/docket-vault-raw/src/workflow.rs) enforces a 128 MiB plaintext cap per staged file, verifies BLAKE3 and SHA-256 before and during per-object upload, checks existing objects before reuse, and reads back newly uploaded objects. A write-once backend can reject a conflicting existing object. The workflow publishes the encrypted reference only after verifying the objects, reads the reference back and writes the proof. The [index writer](../crates/docket-index/src/sqlite/writer.rs) then records verification in a transaction. `docket sync --upload` queries only synced cases (`list_revisions_for_case`) and runs up to 4 uploads/replications concurrently. An interrupted upload can leave objects without a published reference or a verified index entry.
4. **Read, scrub, or rebuild.** A cache miss for an authorized view fetches one sanitized object. `scrub` checks the stored manifest reference against the indexed digest and verifies every referenced object in both domains. `docket index rebuild` streams refs via paginated `list_refs_page`, verifies up to 8 cases concurrently, writes 256 cases per batched SQLite transaction (`record_rebuilt_cases_batch`), and reconstructs a standalone `index.sqlite` snapshot using only `sanitized.agekey` ([ADR-0005](adr/0005-verified-cas-index-rebuild.md), [ADR-0006](adr/0006-single-node-scale-hardening.md)). None of these steps can establish that the source application can import raw artifacts or that the user's task succeeded.
5. **Replicate.** The [CLI copier](../crates/docket-bin/src/commands/replicate_cmd.rs) accepts a verified revision, checks the reference against the indexed manifest digest, and copies both ciphertext domains, the encrypted reference, and any primary proof to a separate directory or receiver. It verifies each copy on read-back. The [server copier](../crates/docket-daemon/src/replicator.rs) returns a report and proof without advancing the workstation index. Neither path replicates the workstation keys or index.

The [Codex reader](../crates/docket-adapters/src/codex/rollout.rs) can split large raw rollouts into chunks. The [limits](../crates/docket-pipeline/src/lib.rs) apply separately to input bytes, decompressed stream, individual records, extracted events and the final staged files. Chunking the raw artifact does not remove the cap on the serialized `sanitized/events.jsonl`.

## Search, reads, and improvement

[Case and event searches](../crates/docket-index/src/sqlite/fts.rs) use SQLite. The index represents the latest collected case even if that revision has no objects in the vault yet. See [event limits and paging](working-with-data.md#find-a-case-and-open-the-right-revision). The [MCP tools](../crates/docket-gateway/src/mcp.rs) are `search_cases`, `search_events` and `read_case`.

| Consumer | Revision selection | What the check establishes |
| --- | --- | --- |
| [CLI and MCP reads](../crates/docket-gateway/src/gateway.rs) | Requested revision, otherwise `latest_verified_revision`, then `latest_revision` if no verified pointer exists | Permitted case and revision, available object and matching digest. A staged object may be unavailable. |
| [Terminal explorer](../crates/docket-bin/src/tui/detail.rs) | Current index preview while editing or when no verified revision exists. Otherwise details for the verified revision. | The preview can differ from an older verified card. |
| [Dataset export](../crates/docket-export/src/exporter.rs) | Latest verified pointer only | Requires verified state, a nonempty verification timestamp, matching contents and [export permissions](privacy-and-data-rights.md#export-authorization). RLVR adds an independent verdict. |

| View | Source file | Pagination & limits | Notes |
| --- | --- | --- | --- |
| `card` | `distilled/card.json` | Returned in full | Distilled summary and tags. |
| `outline` | `sanitized/events.jsonl` | CLI/MCP default `--limit 50`, `--offset 0`; gateway clamps to `1–200` events | Renders a short preview per event. |
| `events` | `sanitized/events.jsonl` | CLI/MCP default `--limit 50`, `--offset 0`; gateway clamps to `1–200` events | Full redacted event payloads (offloaded blobs remain previews + refs). |
| `blob` | `sanitized/blobs/<sha256>.txt` | CLI default `--limit 8192`, MCP default `65,536`; gateway clamps to `1–65,536` characters from `--offset` | Honors `--limit`; requires `--blob-ref` with the full lowercase SHA-256 digest. |

- **Prompt-injection framing and pagination attributes.** Agent-facing reads (`Gateway::read_case` and `docket read`) wrap returned payloads in `<untrusted_case_data ...>` ([`trajectory.rs`](../crates/docket-spec/src/trajectory.rs)). Paged views (`outline`, `events`, and `blob`) include `offset`, `returned`, `total`, and `has_more` attributes directly on the opening tag so agents can advance to `offset + returned`. Framing neutralizes **both opening and closing** `<untrusted_case_data` / `</untrusted_case_data` tags (case- and whitespace-insensitive) to `&lt;`.
- **Unframed human TUI.** `docket tui` calls [`AgentReadGateway::read_case_unframed`](../crates/docket-gateway/src/gateway.rs) so terminal rendering parses clean JSON and event lines directly while keeping every `vault_only`, cache-verification, and sanitized-layer guard intact.

### Task evidence

New [cards](../spec/schemas/case-card.schema.json) record the source of the outcome and a bounded history of checks. The packager correlates sanitized calls and results while the source session and the origin of each exit code are still available. Event sequence numbers point back into the stored stream. The observer never executes the command.

The optional local migration reads a checked v2 or v3 index snapshot. It validates each permitted revision against its encrypted manifest reference and the two sanitized object digests. The CLI writes a separate `evidence-v1.age` in the vault home. Old references and proofs remain valid. Existing clients can ignore this file. Rebuilding recalculates the entire set, including historical revisions.

The [assessment file](task-evidence.md) is supplied explicitly to a command. An RLVR writer uses only an independent verdict bound to the exact manifest. The local index coordinates the last rights check and publication with cooperating writers. The [decision](adr/0001-independent-task-assessments.md) also explains why the source label and human acceptance cannot supply a missing verdict.

### Improvement pipeline

The six [CLI operations](../crates/docket-bin/src/commands/improve_cmd.rs) analyze permitted cases under the active policy. `cluster`, `propose`, `eval`, and `costs` use searchable cards via [`SearchableCardSource`](../crates/docket-index/src/lib.rs) and need no object-store connection or keys. `waste` and `skill-coverage` additionally open the primary sanitized vault with `keys/sanitized.agekey` to verify encrypted manifests and stream `sanitized/events.jsonl` and `distilled/card.json` for each case's `latest_verified_revision`. `--allow-rights` can narrow analysis to `own-open` or `own-private`. `--repo` filters one repository. `client-nda` is rejected. Subagents are excluded by default. See [analysis limits](working-with-data.md#analyze-past-work).

- **Fix Ladder.** [`proposal.rs`](../crates/docket-improve/src/proposal.rs) maps a failure tag to one of five escalating intervention levels:
  1. **Test or lint check** (`TestLinterHook`)
  2. **Tool or CLI guard** (`ToolOrCliGuard`)
  3. **Project rule** (`ProjectRule`)
  4. **Shared policy change** (`SharedPolicy`)
  5. **Prompt hint** (`PromptHint`)
- **Holdout evaluation.** [`eval.rs`](../crates/docket-improve/src/eval.rs) splits case IDs with a deterministic SHA-256 partition and measures the share of tagged holdout cases with at least one tag covered by a training cluster. No proposed change executes during evaluation.

- **Offline estimates.** `improve costs` uses the [embedded catalog](../crates/docket-improve/src/catalog.rs). The terminal card shows an estimate when one is available. Model prices and recorded token counts can be incomplete.

## Artifact lifecycle

[`ArtifactLifecycle<S>`](../crates/docket-spec/src/state.rs) encodes the next allowed operation in the Rust type system, while persisted rows store `ArtifactState` with runtime transition guards.

```mermaid
flowchart LR
    s1["Discovered"] --> s2["Collected"]
    s2 --> s3["Sanitized"]
    s3 --> s4["Distilled"]
    s4 --> s5["UploadedPrimary"]
    s5 --> s6["RestoredVerified"]
    s6 --> s7["ReplicatedSecondary"]
    s7 -.->|"locked"| s8["CleanupEligible"]
    s8 -.-> s9["Quarantined"]
    s9 -.-> s10["Cleaned"]
```

- **Implemented states:** Collection first records `Distilled` in SQLite. `upload-and-verify` atomically advances through `UploadedPrimary` to `RestoredVerified` after a full round-trip check. `replicate` advances to `ReplicatedSecondary`.
- **Proof bindings:** `RestoreProof`, `SecondaryReplicationProof`, and `ExactLinkProof` bind to a `(case_id, revision)` pair. Cleanup transitions additionally require a `NativeDeleteProof` bound to the artifact ID.

> [!WARNING]
> **Native-session deletion is locked.** The CLI stops at `ReplicatedSecondary`. [Garbage collection](../crates/docket-bin/src/gc.rs) (`docket gc`) defaults to dry-run inspection (passing `--execute` exits with status `2`); no command performs `CleanupEligible`, `Quarantined`, or `Cleaned`. For [staging cleanup](working-with-data.md#manage-disk-space-and-recovery) alone use `docket purge-staging --case-id CASE_ID`.

## Workstation layout

[Path resolution](../crates/docket-bin/src/paths.rs) selects `<vault_home>` in this order:

1. `--vault-home`
2. `DOCKET_HOME`
3. `TRACEVAULT_HOME` (legacy fallback)
4. `CASE_VAULT_HOME` (legacy fallback)
5. `.local/share/docket` under the resolved home directory (falling back to an existing `.local/share/tracevault` when `.local/share/docket` does not exist yet). The CLI tries `HOME`, then on Windows `USERPROFILE`, then the current directory. Set an explicit vault home for unattended use.

User-wide defaults live at `<vault_home>/policy.toml`, and optional remote/cloud backend settings live at `<vault_home>/config.toml`. `--vault-dir` overrides the local CAS root (default `<vault_home>/vault`); `--vault-url` overrides the backend to a remote `docketd` endpoint without reusing credentials from `config.toml`.

```text
<vault_home>/
├── config.toml                               # optional backend config (local, http, s3, webdav, gdrive)
├── policy.toml                               # optional user policy
├── keys/
│   ├── sanitized.agekey                      # decrypts sanitized/, distilled/, refs/
│   └── raw.agekey                            # workstation + offline recovery only
├── index.sqlite                              # plaintext WAL database and FTS5 tables
├── index.sqlite.v2.bak                       # possible pre-migration copy (also v1)
├── evidence-v1.age                           # optional local projection, sanitized key
├── cache/<case_id>/rev-<N>/                  # read-through cache (~256 MiB mtime target)
│   ├── distilled/card.json
│   ├── sanitized/events.jsonl
│   └── sanitized/blobs/<sha256>.txt
└── staging/cases/<case_id>/rev-<N>/          # plaintext staging (removable after verification)
    ├── manifest.json
    ├── raw/<artifact_filename>
    ├── sanitized/events.jsonl
    ├── sanitized/blobs/<sha256>.txt
    └── distilled/card.json
```

- **Staging** retains plaintext after verification by default so you can inspect or re-upload locally. T3, OpenCode, Zed, and Hermes store session-specific SQLite exports. Codex, Claude Code, Gemini CLI, Pi, Copilot, Antigravity, ACP, and Grok preserve original source file bytes. Plugins save their complete `load` response. Use `docket purge-staging --case-id CASE_ID` to remove verified staging copies for one case. Omitting `--case-id` selects all cases. To purge during upload, use `docket upload-and-verify CASE_ID --purge-staging`. [Sync](working-with-data.md#collect-and-verify) can also collect new work, run plugins and upload to the configured backend.
- **Read cache** stores digest-checked `sanitized/` and `distilled/` plaintext. It targets 256 MiB and evicts older entries by modification time. That budget applies only to the cache.
- **Index upgrades** on writable open can create a [pre-migration backup](../crates/docket-index/src/sqlite/mod.rs) from v1 or v2. Protect it like the original index. A schema upgrade adds event search tables without re-indexing old event bodies. `evidence migrate` is a separate operation and leaves the index schema unchanged.
- **Digest split:** A blob filename is the **SHA-256** of its full redacted content; its CAS object path uses **BLAKE3**.

## Vault layout

[Path helpers](../crates/docket-vault/src/cas.rs) and the [daemon metadata store](../crates/docket-daemon/src/cas_store.rs) address objects relative to `<vault_dir>`:

```text
<vault_dir>/
├── vault.meta.json
├── objects/
│   ├── raw/<prefix2>/<blake3>.zst.age
│   └── sanitized/<prefix2>/<blake3>.zst.age
├── refs/<case_id>/rev-<N>.json.age
└── proofs/<case_id>/rev-<N>.proof.json
```

| Path | Format & encryption | Details & limits |
| --- | --- | --- |
| `vault.meta.json` | Plaintext JSON | Sets `format_version: "0.2"` and `hash_algorithm: "blake3"`. Stores distinct `raw_recipient` and `sanitized_recipient` public keys; initialization verifies existing recipients against local keys. |
| `objects/{raw\|sanitized}/<prefix2>/<blake3>.zst.age` | zstd level 3 + domain age ciphertext | `<prefix2>` is the first two hex digits of the plaintext BLAKE3 digest. `distilled/` shares the `sanitized` domain. Default decompressed object cap: `128 MiB`; ciphertext transfer cap: `256 MiB`. |
| `refs/<case_id>/rev-<N>.json.age` | JSON manifest encrypted to `sanitized_recipient` | `files_sha256` and `files_blake3` map the same logical paths to both digests. Persists effective classification and `allow_export`. The sanitized key holder can see source paths and raw artifact hashes in the manifest. |
| `proofs/<case_id>/rev-<N>.proof.json` | Plaintext JSON | Records `case_id`, `revision`, `snapshot_id`, `verified_files`, and `verified_at` (max `64 KiB` on `docketd`). Replication copies metadata, objects, encrypted reference, and any primary proof; the server also returns a separate proof of the copy. |

## Differences from the draft RFCs

The two drafts distinguish implementation notes from proposals. Use this checkout's code and generated schemas for interoperability.

| Draft RFC | Implemented today | Not yet wired in CLI |
| --- | --- | --- |
| [RFC-0001: Open Trajectory Format](../spec/RFC-0001-open-trajectory-format.md) | `gc` defaults to `--dry-run` (`--execute` disabled); `exclude_paths` globs and repository `allow_export = false` vetoes are enforced; `redact_extra_patterns` masks matching text without auto-escalation. | Destructive `gc` execution, OpenTelemetry export, and configurable hard-escalation rules. |
| [RFC-0002: Split-Key CAS Vault](../spec/RFC-0002-split-key-cas-vault.md) | `0600` file identities, local FS + remote HTTP `docketd` + OpenDAL cloud (`s3`, `webdav`, `gdrive`) CLI backends, write-once daemon CAS, verified staging purge, and mtime-based cache eviction. | OS keychain storage, packed CLI uploads, SFTP CLI backend selection, and restic migration. |

## Server interfaces

The [`docketd` router](../crates/docket-daemon/src/server.rs) keeps public `/healthz` outside the request limit. During shutdown it returns `503` with `"draining": true`. The router checks bearer credentials and any supplied `Origin` on protected routes. See [HTTP controls](../SECURITY.md#http-authentication-and-daemon-controls).

**Independent concurrency limits** protect daemon resources. The authenticated routes `/v1/*` and `/mcp` share a request limit of `MAX_CONCURRENCY = 64`. The blocking worker pool has its own 64 permits (`BLOCKING_QUEUE_TIMEOUT = 5s`). A separate transfer pool permits 64 simultaneous [object and ref downloads](../crates/docket-daemon/src/server/cas.rs); a transfer holds its permit until the response body is dropped. Server-side replication is additionally bounded to `MAX_CONCURRENT_REPLICATIONS = 2` (with `BLOCKING_QUEUE_TIMEOUT = 5s`, 64-stripe per-`(case_id, revision)` serialization, and `REPLICATION_OBJECT_CONCURRENCY = 4` objects in flight per replication, capping global in-flight copies at 8 objects) so replication cannot starve CAS reads or `/mcp`.

- **Scoped tokens (recommended):** Configure `--write-token-file` / `--write-token-env` for `/v1/*` and `--mcp-read-token-file` / `--mcp-read-token-env` for `/mcp` (tokens must be distinct, `>= 32` bytes, with no whitespace or control characters). Presenting a valid token to the wrong route group (such as using an MCP read token against `/v1/*`) returns HTTP **`403 Forbidden`**; missing or unrecognized credentials return **`401 Unauthorized`**. Legacy combined `--auth-token-env` / `--auth-token-file` remains supported for single-token setups.
- **Write-once streaming CAS and age framing:** `OpaqueCasStore` enables no-clobber writes on objects and refs using sharded locks: replaying byte-for-byte identical ciphertext returns `204`, while different bytes for an existing digest or `(case_id, revision)` return **`409 Conflict`**. `PUT /v1/objects/...` and `PUT /v1/refs/...` stream request bodies directly to staged temporary files while validating the `age-encryption.org/v1\n` header and enforcing both the `256 MiB` size cap and `chunk_idle_timeout` (`30s` default) against slow-body stalls.
- **Hot-reloading pooled `index.sqlite`:** When `/mcp` is enabled, [`ReloadingIndex`](../crates/docket-daemon/src/server/gateway.rs) maintains a pool of up to `16` read-only SQLite connections (`MAX_READER_CONNS`) and tracks `(device, inode, mtime)` of `index.sqlite` on Unix. Atomically replacing `index.sqlite` with a standalone snapshot (`PRAGMA journal_mode=DELETE`) advances the pool generation and reloads readers cleanly (retrying once on an in-flight clean inode swap) without restarting the daemon, while rejecting any leftover non-empty `-wal` or `-journal` sidecars on inode change.
- **Built-in health probe:** Run `docketd healthcheck [--url http://127.0.0.1:8787/healthz] [--timeout-secs 5]` to probe `/healthz` and verify a `200 OK` JSON response with `"ok": true` without requiring `curl` in containers.

| Method | Path | Auth scope | Max body | Purpose |
| --- | --- | --- | --- | --- |
| `GET` | `/healthz` | Public | — | Health and capability status (`ok`, `draining`, `format_version`, `raw_custody`, `mcp_enabled`, `secondary_configured`); returns `503` while draining. |
| `GET`, `PUT` | `/v1/vault/meta` | Write (or legacy) | `1 MiB` | Read or write-once initialize `vault.meta.json`. |
| `GET`, `HEAD`, `PUT` | `/v1/objects/{domain}/{digest}` | Write (or legacy) | `256 MiB` (streamed) | Transfer opaque `age-encryption.org/v1` objects in `raw` or `sanitized` (`409` on differing overwrite; `408` on `chunk_idle_timeout`). |
| `GET` | `/v1/refs` | Write (or legacy) | — | List stored case IDs and revisions. Supports keyset pagination via `?limit=&after=<case_id>/<rev>&case_id=` (default `1,000`, clamped to `1..=10_000`, returns `{ refs, next_cursor }`; bare `GET /v1/refs` keeps the legacy array response). |
| `GET`, `PUT` | `/v1/refs/{case_id}/{revision}` | Write (or legacy) | `256 MiB` (streamed) | Read or write-once store an encrypted manifest reference (`age-encryption.org/v1`, `409` on differing overwrite; `408` on `chunk_idle_timeout`). |
| `GET`, `PUT` | `/v1/proofs/{case_id}/{revision}` | Write (or legacy) | **`64 KiB`** | Read or store a primary verification proof (`PUT` requires valid JSON). |
| `POST` | `/v1/replicate/{case_id}/{revision}` | Write (or legacy) | — | Copy revision to configured secondary directory and verify copied ciphertext (requires sanitized key and secondary directory; bounded to `MAX_CONCURRENT_REPLICATIONS = 2`, `REPLICATION_OBJECT_CONCURRENCY = 4`). |
| Any | `/mcp` | MCP read (or legacy) | `4 MiB` | Streamable HTTP MCP when an MCP credential, sanitized key, and readable `index.sqlite` are configured at startup. Authorized requests receive HTTP `503` when disabled. |

The CAS receiver can run without a sanitized key or index. Uploads alone never enable remote search.

See [self-hosting](self-hosting.md) for deployment and [privacy and data rights](privacy-and-data-rights.md) for policy enforcement.
