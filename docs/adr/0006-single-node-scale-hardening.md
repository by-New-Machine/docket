# ADR-0006: Single-node scale hardening (100k–1M cases, 64 GiB sessions)

Status: accepted
Date: 2027-01-02 · Decided by: owner · Confidence: high

## Context

Docket is designed as a local-first single-node archive where one workstation and one optional `docketd` receiver may grow to 100k–1M indexed cases and multi-gigabyte individual agent transcripts without switching storage engines or introducing external services. Profiling and static audit of the v0.4.1 baseline identified five structural bottlenecks:

1. **Unbounded in-memory ingestion & N+1 SQLite snapshots (`docket-pipeline`, `docket-adapters`):** Adapters buffered full raw session files in RAM before staging, and SQLite-backed adapters (`t3`, `opencode`, `zed`, `codex`, `hermes`) took a fresh SQLite `.backup()` snapshot on every `load_session` call during `docket sync` (N+1 snapshots per pass), while `claude` rescanned the project directory tree per session.
2. **Full-archive O(N) SQLite scans & cache directory walks (`docket-index`, `docket-gateway`, `docket-export`, `docket-improve`):** `list_all_revisions`, `list_searchable_cards`, `list_latest_artifact_watermarks`, and `SecureCache` eviction loaded entire archive tables or recursively walked all cache directories on every operation; `index rebuild` committed one SQLite transaction per case.
3. **Buffered HTTP CAS transport & global vault locks (`docket-vault`, `docket-daemon`):** `PUT /v1/objects/...` and `PUT /v1/refs/...` buffered up to 256 MiB per request in RAM before writing to disk; `GET /v1/refs` returned the full archive ref list in one JSON array; `LocalFsVault` serialized all mutations behind a single global lock; and `docketd` MCP serialized all reads behind one `Mutex<Connection>`.
4. **Unbounded CLI orchestration (`docket-bin`):** `docket index rebuild` materialized all refs in a `BTreeMap`, processed cases serially with 1 SQLite transaction per case, and accumulated `vault_only` case IDs in a `Vec`; `docket sync` scanned `list_all_revisions` for backups and uploaded serially; `docket doctor`'s orphan check loaded every indexed revision into a `BTreeSet`; `docket improve waste` / `skill-coverage` materialized every `CaseCard` in memory and fetched sanitized streams serially.
5. **Policy and path edge cases:** `docket --json status` treated an explicit missing `--vault-dir` as an uninitialized local home (`vault_meta: null`), and manifest validation relied on implicit prefix filtering rather than explicit `domain_for_staged_path` checks across all manifest paths.

## Decision

Harden the entire ingestion, CAS transport, SQLite indexing, gateway, and CLI pipeline for single-node scale while preserving split-key custody, fail-closed security invariants, and zero new external infrastructure:

- **Disk-spooled streaming capture & shared batch handles (`docket-pipeline`, `docket-adapters`):**
  - Introduce `SpoolArtifact` (`RawArtifactData::Spool`) to stream oversized raw rollouts directly into chunked temporary files on disk up to `DEFAULT_MAX_RAW_ARTIFACT_BYTES` (64 GiB across `.part-NNNN` chunks) without buffering the full session in RAM, and defer staging `cases/` directory creation until atomic commit.
  - Add `SourceAdapter::prepare_batch()` returning a shared batch handle so `t3`, `opencode`, `zed`, `codex`, and `hermes` take one shared read-only `SharedSqliteSnapshot` per sync pass and `claude` reuses an O(1) path map.
- **Keyset pagination, batched rebuild writes & bounded cache eviction (`docket-index`, `docket-gateway`, `docket-export`, `docket-improve`):**
  - Add keyset-paginated index readers (`list_cases_after`, `list_revisions_after`, `list_revisions_for_case`, `has_revision`, `list_latest_artifact_watermarks_after`, `SearchableCardSource::list_searchable_cards_after`, `get_searchable_card_for_repo`) and batched rebuild transactions (`SqliteIndex::record_rebuilt_cases_batch`).
  - Bound `SecureCache` eviction scans and stream authorized cards via `docket_improve::for_each_authorized_card`.
- **Streaming CAS transport, paginated refs, sharded locks & pooled MCP readers (`docket-vault`, `docket-daemon`):**
  - Stream `PUT /v1/objects/...` and `PUT /v1/refs/...` directly to staged temp files while validating the `age-encryption.org/v1\n` header, enforcing `max_object_bytes` (256 MiB) and `chunk_idle_timeout` (default `30s`) to prevent slow-body exhaustion.
  - Add `SanitizedVaultReader::list_refs_page` and paginated `GET /v1/refs?limit=&after=&case_id=` (default `1,000`, `limit` clamped to `1..=10_000`, backward-compatible unpaginated array when no query parameters are passed).
  - Replace global `LocalFsVault` write locks with sharded locking, raise daemon concurrency limits to `MAX_CONCURRENCY = 64` (with `BLOCKING_QUEUE_TIMEOUT = 5s`), bound server-side `/v1/replicate` to `MAX_CONCURRENT_REPLICATIONS = 2` with `REPLICATION_OBJECT_CONCURRENCY = 4` objects per replication, and pool up to `MAX_READER_CONNS = 16` read-only SQLite connections in `docketd`'s `ReloadingIndex` while preserving generation-checked atomic inode swaps.
- **O(1)-RAM CLI orchestration & bounded concurrency (`docket-bin`):**
  - Delegate `Backend::list_refs_page`, stream `docket index rebuild` page-by-page (`1,000` refs/page), verify up to 8 cases concurrently, flush `256` cases per SQLite transaction via `record_rebuilt_cases_batch`, and purge `vault_only` `SecureCache` entries post-publish via keyset `list_cases_after`.
  - Use `adapter.prepare_batch()`, keyset-paginated watermarks, `list_revisions_for_case`, and bounded-concurrency (`<= 4`) backup upload/replication in `docket sync`.
  - Make `docket doctor` orphan detection O(staging dirs) via `has_revision`, paginate `purge-staging` and `gc` via `list_revisions_after`, stream `docket improve waste` / `skill-coverage` via `for_each_authorized_card` with bounded-concurrency (`<= 8`) event loading, and optimize `PolicyFilteredCardSource` to implement keyset pagination without redundant full-card parsing.
  - Fail `docket --json status` when `--vault-dir` or `DOCKET_VAULT_DIR` is explicitly set to a missing directory, and explicitly validate every manifest path with `domain_for_staged_path`.

## Rejected

- **Replacing SQLite with an external database (Postgres/Meilisearch/ClickHouse):** Violates Docket's local-first single-binary architecture and adds operational overhead unnecessary at 100k–1M cases when keyset pagination, batched transactions, and read connection pooling suffice.
- **Breaking `GET /v1/refs` response format for legacy clients:** Returning `{ refs, next_cursor }` unconditionally would break older clients calling bare `GET /v1/refs`; gating pagination on query parameters preserves full backward compatibility.
- **Unbounded concurrency for CAS upload/rebuild/improve:** Unbounded `join_all` over hundreds of cases would spike memory (decrypted blobs) and exhaust file descriptors or `docketd`'s `MAX_CONCURRENCY = 64` limit (`MAX_CONCURRENT_REPLICATIONS = 2` for `/v1/replicate`); fixed small concurrency caps (`4` for backup and `REPLICATION_OBJECT_CONCURRENCY`, `8` for rebuild and improve) saturate local/NVMe and HTTP I/O cleanly within bounded RAM.

## Consequences

- Peak memory during ingestion, `sync`, `index rebuild`, `purge-staging`, `gc`, `doctor`, and `improve` stays bounded independently of total archive size.
- `docket sync` on SQLite-backed clients performs 1 snapshot per adapter instead of N+1, and multi-revision uploads/replications overlap I/O safely.
- `docketd` accepts 256 MiB streaming uploads without heap buffering, serves concurrent `/mcp` queries across up to 16 pooled SQLite readers, and paginates large ref listings cleanly.

Enforced by: crates/docket-pipeline/tests/spool_and_snapshot.rs, crates/docket-adapters/tests/streaming_and_batch.rs, crates/docket-index/tests/index/pagination.rs, crates/docket-index/tests/rebuild_suite.rs, crates/docket-vault/tests/local_fs.rs, crates/docket-vault/tests/http_backend.rs, crates/docket-daemon/tests/cases/streaming.rs, crates/docket-bin/tests/scale_suite.rs
Code: crates/docket-pipeline/src/spool.rs, crates/docket-index/src/sqlite/reader.rs, crates/docket-index/src/sqlite/rebuild.rs, crates/docket-vault/src/local_fs.rs, crates/docket-daemon/src/server/cas.rs, crates/docket-daemon/src/server/gateway.rs, crates/docket-bin/src/commands/index_cmd.rs, crates/docket-bin/src/commands/sync_cmd.rs, crates/docket-bin/src/commands/improve_cmd.rs
