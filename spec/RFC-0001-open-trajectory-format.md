# RFC-0001: Open Trajectory Format (OTF)

- **Status:** Draft (Checkpoint 2 review)
- **Draft version:** `0.2.0`. [Portable fixtures](../fixtures/t3-codex-basic/README.md) include a normalized `0.1` manifest.
- **Crate:** `docket-spec`
- **License:** Apache-2.0

## 1. Motivation

This draft describes the shared case, revision and event model for client-specific SQLite and log formats. For current behavior use the [generated schemas](schemas/), [data guide](../docs/working-with-data.md) and [implementation notes](../docs/architecture.md#differences-from-the-draft-rfcs). This proposal does not authorize native file deletion.

The model supports local retrieval, verification of the bytes captured by adapters and preparation of permitted datasets. A session-specific export can preserve an artifact without preserving the entire originating application database.

## 2. Entity Model

```text
1 Case -> 1..N Revision (immutable) -> 1..N Artifact
```

- **Case (`case_id`):** Stable logical task identifier (`^[A-Za-z0-9][A-Za-z0-9._-]{2,127}$`), conventionally `<YYYY-MM-DD>_<primary_source>_<8-hex-digest>`.
- **Revision (`revision >= 1`):** Immutable snapshot of a Case. An explicit `collect` produces `rev-(N+1)` even when bytes are unchanged. Incremental [sync](../docs/working-with-data.md#collect-and-verify) may skip a session by its update timestamp or payload.
- **Artifact (`artifact_id`):** Individual client source record (`t3:<thread_id>`, `codex:<uuid>`, etc.). Source artifacts are **never** merged destructively into one raw blob.
- **Link Confidence (`link_confidence`):** Stored **per revision**:
  - `exact`: Single source or deterministic link via a native session or thread reference.
  - `heuristic`: Correlated via normalized `cwd`, overlapping timestamps, and prompt similarity. **Hard-blocked from automatic disk cleanup.**

## 3. Three-Layer Case Bundle Layout

Logical layout under `staging/cases/<case_id>/rev-<N>/`. Staging is plaintext. Encryption applies when publishing to the [vault](RFC-0002-split-key-cas-vault.md).

1. **`manifest.json`** — Authoritative metadata, provenance, signals, artifact hashes, and complete `files_sha256` / `files_blake3` integrity map.
2. **`raw/`** — Adapter exports or copies of input files. Large Codex rollouts can span multiple raw chunks. In the vault these objects use the **raw** key. **Never** accessible to `Agent Read Gateway`, FTS5, MCP, or dataset exports.
3. **`sanitized/`** — The sole dialogue/trace layer readable by agents:
   - **`events.jsonl`** — Canonical trace stream (one JSON `EventSpan` per line).
   - **`blobs/<digest>.txt`** — Offloaded event payloads exceeding `8_192` UTF-8 bytes, created after [redaction](../docs/privacy-and-data-rights.md#redaction-gate).
4. **`distilled/card.json`** — Deterministic structured summary (`CaseCard`: `goal`, `stack`, `what_worked`, `dead_ends`, `error_tags`, `verification_commands`, `metrics`). Derived exclusively from already-redacted events and metadata.

New cards may include [task evidence](../docs/task-evidence.md) with the origin of the declared outcome, check counts, and links to the most recent 16 attempts by event sequence number. Readers must accept cards without this field. A missing origin is unknown. A legacy zero correction signal does not establish that a reviewer reported zero corrections. Independent verdicts and acceptance remain outside the case bundle.

## 4. Canonical Trace Event (`EventSpan`)

Each line in `sanitized/events.jsonl` is a JSON object. The required column follows the [writer schema](schemas/event-span.schema.json). A required nullable field is emitted as `null` when unknown. Rust readers also accept missing optional values for compatibility.

| Field | Type | Required | Description |
| :--- | :--- | :---: | :--- |
| `case_id` | `string` | yes | Owning Case identifier |
| `seq` | `u64` (`>= 1`) | yes | 1-based monotonic sequence within revision |
| `span_id` | `string` | yes | Source span identifier. Use case, revision and `seq` for an event reference |
| `parent_span_id` | `string \| null` | yes | Parent span (e.g., `tool_result` -> `tool_call`) |
| `ts` | `string` | yes | Source time string. Emit RFC 3339 UTC when possible. The [packager](../crates/docket-pipeline/src/packager.rs) uses parsed time for ordering but preserves the original string, including empty or unparseable values |
| `source` | `string` | yes | Built-in adapter or plugin name. See [sources](../docs/working-with-data.md#choose-a-source) |
| `actor` | `user \| assistant \| tool \| system` | yes | Event emitter role |
| `type` | `message \| tool_call \| tool_result \| error \| compaction` | yes | Canonical event kind |
| `tool_name` | `string \| null` | yes | Tool identifier when applicable |
| `exit_code` | `i32 \| null` | yes | Process/tool exit status when known |
| `tokens` | `u64 \| null` | yes | Token count if reported by source |
| `duration_ms` | `u64 \| null` | yes | Elapsed milliseconds if reported by source |
| `content` | `string` | yes | Sanitized content or a head and tail preview of offloaded text |
| `blob_ref` | `string \| null` | yes | Lowercase 64-hex digest referencing `sanitized/blobs/<digest>.txt` |
| `reasoning` | `string \| null` | no | Optional redacted agent reasoning/scratchpad (maps cleanly to ATIF `steps[].reasoning`) |

[ATIF exports](../docs/working-with-data.md#choose-an-export-format) project selected data from a case. Validate the output against the intended consumer. OpenTelemetry export is a proposal.

## 5. Data Rights, Sensitivity, and Monotonic Ratcheting

Every Case and Revision carries two orthogonal classifications:

- **`data_rights`:** `own_open < own_private < client_nda`
- **`sensitivity`:** `normal < secret`

### Hard Policy Invariants
1. `data_rights = client_nda` **unconditionally forces** `sensitivity = secret`.
2. The draft calls for escalation on unredacted or unclosed private keys and hard-escalating rules. The current [redaction gate](../docs/privacy-and-data-rights.md#redaction-gate) escalates recognized unclosed PEM keys and excluded tool paths. Custom patterns mask matches without escalation. Detection can miss private material.
3. **Monotonic ratchet:** Classification can only move upward (`own_open -> own_private -> client_nda`, `normal -> secret`), never downward, across `cases`, **all** `revisions` of a Case, and every newly written `manifest.json`.
4. **Vault-only enforcement:** Any Case or Revision with `data_rights = client_nda` OR `sensitivity = secret` is `vault_only`:
   - Excluded from both search tables (`cases_fts` and `events_fts`). Indexed metadata and prior snapshots can remain.
   - Refused by `read_case` before any cache or vault read.
   - Refused by `docket-export` across all formats, regardless of CLI flags.
   - Immediate local cache purge is a design goal. The CLI purges separately from the index transaction. The gateway denies reads regardless of whether its best-effort cleanup succeeds.

## 6. Project Archive Policy (`.archive-policy.toml`)

Repositories may ship a `.archive-policy.toml` file (or use `<vault_home>/policy.toml`, default `~/.local/share/docket/policy.toml`, falling back to an existing `~/.local/share/tracevault`) to declare default data rights and redaction overrides before collection:

```toml
schema_version = "0.2"
data_rights = "own_private"       # own_open | own_private | client_nda
default_sensitivity = "normal"    # normal | secret
allow_export = false
redact_extra_patterns = []        # additional Rust regex patterns
exclude_paths = [".env*", "secrets/**"]
```

Each axis takes the strictest explicit classification across CLI flags, repository policy, home policy and prior indexed state. Unspecified axes fall back to `own_private` and `normal`. The example's `allow_export = false` records a lasting veto. See [export authorization](../docs/privacy-and-data-rights.md#export-authorization) for the separate grant required at export time.

## 7. Typestate Artifact Lifecycle (`ArtifactState`)

[Rust typestate markers](../crates/docket-spec/src/state.rs) describe the proposed lifecycle. The [current CLI](../docs/architecture.md#artifact-lifecycle) records states from `Distilled` through `ReplicatedSecondary`. Later states describe future cleanup gates.

```text
Discovered -> Collected -> Sanitized -> Distilled
  -> UploadedPrimary -> RestoredVerified -> ReplicatedSecondary
  -> CleanupEligible -> Quarantined -> Cleaned
```

### Mandatory Transition Gates
- `UploadedPrimary -> RestoredVerified`: requires a `RestoreProof` for the case and revision after object and manifest checks. This verifies the archive payload without restoring a client application.
- `RestoredVerified -> ReplicatedSecondary`: requires `SecondaryReplicationProof` from a distinct storage backend.
- `ReplicatedSecondary -> CleanupEligible -> Quarantined -> Cleaned`:
  - strictly linear (every artifact enters `Quarantined` before `Cleaned`);
  - requires `link_confidence == LinkConfidence::Exact` on the artifact's **own revision** (`ExactLinkProof` bound to `(case_id, revision)`);
  - requires `SecondaryReplicationProof` bound to `(case_id, revision)` from a distinct secondary backend;
  - requires `NativeDeleteProof` bound to `artifact_id` with a verified native client delete method (`storage_kind != "sqlite_export"`);
  - `gc` currently refuses **all** native deletion, even after verification and replication. `--execute` exits with status 2.

## 8. Untrusted Data Framing

Every `read_case` response wraps `sanitized/` and `distilled/` content inside an explicit untrusted-data envelope:

```xml
<untrusted_case_data case_id="..." revision="..." view="..." redacted="true">
...
</untrusted_case_data>
```

The [framing implementation](../crates/docket-spec/src/trajectory.rs) neutralizes embedded opening and closing tags, including case and whitespace variants. All returned strings remain untrusted. MCP search results are framed too. CLI search returns plain text or an unframed JSON array.

## 9. JSON Schema Generation

Authoritative JSON Schemas live under `spec/schemas/` and are generated directly from `docket-spec` Rust structs using `schemars`:
- `spec/schemas/case-manifest.schema.json`
- `spec/schemas/event-span.schema.json`
- `spec/schemas/case-card.schema.json`
- `spec/schemas/archive-policy.schema.json`

CI checks that committed schemas match `cargo run --locked -p docket-spec --bin emit-schemas -- --check`.
