# Privacy and data rights

Choose what you are allowed to collect **before** selecting a client or a plugin input. Source files can contain other people's data and confidential work. Automatic masking is incomplete. A searchable case can still identify people, organizations or projects.

| If your intent is to… | Use | Important limit |
| --- | --- | --- |
| Keep a session out of the archive | Do not select it. For known workspaces add `exclude_paths` and verify the match. | The adapter can read a source before the packager evaluates its working directory. Unknown paths or free-form prose can escape detection. |
| Archive a case without showing its content in search or MCP | Set `data_rights = "client_nda"` for client work or `default_sensitivity = "secret"` for sensitive work. | Both choices make the case `vault_only`. The archive and some plaintext metadata remain. |
| Search your own work but permanently block dataset export for the collected case | Use `own_private` with `allow_export = false`. | The veto persists across revisions. It does not block local analysis of otherwise searchable cards. |
| Require a separate export decision later | Omit `allow_export` in an existing home policy. | The export command is blocked while that file omits the grant. Omission alone records no permanent veto. |

> [!WARNING]
> **Protect the whole workstation archive.** Client databases, raw and derived staging files, `index.sqlite`, SQLite sidecars and migration backups, the read cache, assessment files, training review files, proposals and exports can all contain plaintext. An index can contain source paths, repository IDs, outcomes and event excerpts. The vault encrypts the stored payloads. Its [metadata](../SECURITY.md#split-key-custody) is still sensitive. Anyone who can read the key files can use them outside Docket.
>
> Verified staging can be [removed separately](working-with-data.md#manage-disk-space-and-recovery). This leaves native sessions and earlier disclosures intact.

## Policy files

Place `.archive-policy.toml` in a project repository for project-scoped rules, and `policy.toml` in the [vault home](architecture.md#workstation-layout) for user-wide defaults within that archive. Both use the [policy schema](../spec/schemas/archive-policy.schema.json) with scope-specific restrictions below. The following example makes new, otherwise unrestricted cases private and searchable and **persists an export veto**. Omit the `allow_export` line from the home policy if you need to keep a future export decision open.

```toml
schema_version = "0.2"
data_rights = "own_private"
default_sensitivity = "normal"
allow_export = false
redact_extra_patterns = []
exclude_paths = []
```

| Field | Accepted values | When omitted | Rules & caveats |
| --- | --- | --- | --- |
| `schema_version` | `"0.2"`, `"0.1"` | `"0.2"` | Other versions are rejected. |
| `data_rights` | `own_open`, `own_private`, `client_nda` | Unset (`None`) | Optional axis: omitting it does **not** inject `own_private` or silently veto `--data-rights own-open`. `client_nda` unconditionally forces `secret`. |
| `default_sensitivity` | `normal`, `secret` | Unset (`None`) | Optional axis: starting sensitivity before redaction or path-exclusion escalation. |
| `allow_export` | `true`, `false` | Unset (`None`) | Explicit `false` in either file vetoes export on collection. Omission in either file contributes no stored veto. At export time, an existing home policy must explicitly say `true`. Pairing `true` with `client_nda` or `secret` is rejected. |
| `pseudonymize` | `true`, `false` | `false` | Top level only. Any applicable policy can enable [per-case pseudonyms](#per-case-pseudonyms). |
| `redact_extra_patterns` | Array of Rust regex strings | `[]` | Example: `['INTERNAL-[0-9]{6}']`. Masks matching text (`[REDACTED:CUSTOM_SECRET]`) without auto-escalating sensitivity. |
| `exclude_paths` | Array of `globset` glob strings | `[]` | Relative globs match anywhere via `**/`. Refuses collection if a session `cwd` matches; replaces matching tool events with `[REDACTED:EXCLUDED_PATH]` and escalates sensitivity to `secret`. |
| `repo_rules` / `path_rules` | Array of rule tables (`<vault_home>/policy.toml` only) | `[]` | Monotonic overlays matched against normalized git remote IDs or working directories (including worktrees without `.archive-policy.toml`). `path_rules` accepts `/...`, `~/...`, or Windows forward-slash drive roots (`C:/...`); UNC/device paths and NTFS alternate data streams fail closed. Cannot set `allow_export = true`. Rejected inside `.archive-policy.toml`. |
| `unmatched_data_rights` | `"client_nda"` (`<vault_home>/policy.toml` only) | Unset (`None`) | Enables default-deny allowlist mode: every session that does not pass `allow_repos` or `allow_paths` is classified `client_nda` (`secret`, `allow_export = false`). Rejected inside `.archive-policy.toml` and rejected when combined with `data_rights = "client_nda"` or `default_sensitivity = "secret"`. |
| `allow_repos` | Array of `globset` globs (`<vault_home>/policy.toml` only) | `[]` | Requires `unmatched_data_rights = "client_nda"`. Each pattern must contain `<host>/<owner>/<repo...>` with no wildcards in `<host>` and no `.`/`..`/`\`; `*` does not cross `/`. Matched against all git remotes (not just `origin`). |
| `allow_paths` | Array of absolute `/`, `~/`, or `C:/` globs (`<vault_home>/policy.toml` only) | `[]` | Requires `unmatched_data_rights = "client_nda"`. Must include a literal directory narrower than root, drive root, and `$HOME`/`%USERPROFILE%` (and its ancestors) with forward slashes only and no `.`/`..`/`\`/UNC/ADS. Applies only when a session's `cwd` exists on a local disk with no git remotes and zero `..` segments. A path match can allow local indexing. Under this fallback, `export` and `improve` check the indexed repository ID against `allow_repos`. A path alone cannot authorize either command. |

> [!TIP]
> **Prefer explicit repository IDs over `github.com/<owner>/*` when an account hosts client forks.** Git remote URLs in `.git/config` are local metadata; Docket inspects every `[remote "..."]` section (and fails closed on symlinks or malformed configs), and pairing `allow_repos` with `path_rules` protects client worktree directories even if they share a personal remote.

The [parser](../crates/docket-spec/src/policy.rs) rejects unknown fields, unsupported schema versions, and blank or NUL-containing array entries; [`exclusions.rs`](../crates/docket-pipeline/src/packager/exclusions.rs) and `docket doctor` validate `exclude_paths` glob syntax. Policy files must be regular files; symlinks at the policy file path are rejected.

### How `exclude_paths` is enforced

During staging, [`exclusions.rs`](../crates/docket-pipeline/src/packager/exclusions.rs) compiles every glob from both the merged project `.archive-policy.toml` and `<vault_home>/policy.toml` using `globset` (normalizing relative entries with a leading `**/`):

- **Excluded workspace (`cwd`):** Before redacting or staging anything, Docket checks every linked session's `cwd`. If any matches an excluded glob, collection aborts with an `ExcludedPath` error before staging this case. Earlier steps such as initializing an archive or reading a plugin input may already have run. This refusal leaves [existing cases](#what-changes-for-existing-cases) unchanged.
- **Excluded tool paths:** For `tool_call`, `tool_result`, and `error` events, Docket inspects JSON payloads, shell commands, unified/patch diffs, and `file:` URLs (resolving relative paths against the session `cwd`). Any matching tool event — and tool events in the same source session with a directly matching `span_id` or `parent_span_id` — has its sanitized content replaced with `[REDACTED:EXCLUDED_PATH]` (clearing `reasoning`) and **escalates the case's sensitivity to `secret`**.

## Classification resolution and the monotonic ratchet

```mermaid
flowchart TD
    cwd["Linked session working directories"] --> walk["Walk up at most 16 dirs (stop after .git)"]
    walk --> proj["Merge project .archive-policy.toml files (explicit axes only)"]
    home["Vault home policy.toml"] --> combine["Monotonic combination"]
    proj --> combine
    prev["Existing indexed classification + allow_export"] --> combine
    cli["Explicit CLI flags (--data-rights, --sensitivity)"] --> combine
    combine --> gate["exclude_paths + Redaction gate (can raise sensitivity)"]
    gate --> final["Final classification + persisted allow_export"]
```

1. **Project lookup.** [Path resolution](../crates/docket-bin/src/paths.rs) inspects each distinct nonempty working directory recorded in the linked sessions. For each directory, it checks the starting path and walks up at most **16 directories**, stopping after checking the directory containing `.git`. A session with no working directory contributes no project policy.
2. **Multi-project merge.** [Collection](../crates/docket-bin/src/commands/collect_cmd.rs) merges multiple discovered project policies across their explicit (`Option`) axes: taking the strictest explicit `data_rights` and `default_sensitivity`, taking the minimum explicit `allow_export` (so any explicit `false` vetoes export while omitted fields stay neutral), and unioning `redact_extra_patterns` and `exclude_paths`. The redactor and path-exclusion matcher receive entries from both user and project policies.
3. **Monotonic combination.** The [packager](../crates/docket-pipeline/src/packager.rs) combines explicit axes from project policies, `<vault_home>/policy.toml`, any existing indexed classification/export veto, and explicit CLI flags. Values can only move right along each axis:

```text
data_rights:   own_open  <  own_private  <  client_nda
sensitivity:   normal    <  secret
allow_export:  allowed   ->  vetoed (false)
```

- A new case defaults to `own_private` and `normal` only on axes left unset by every layer. The [collector](../crates/docket-pipeline/src/packager.rs) treats omitted `allow_export` as neutral. The [export command](../crates/docket-bin/src/commands/export_cmd.rs) checks the home policy separately.
- **CLI spelling:** CLI flags use hyphens (`own-open`, `own-private`, `client-nda`), whereas TOML policies use underscores (`own_open`, `own_private`, `client_nda`).
- **No downgrades:** Once any policy, prior revision, or escalation applies, the strictest value wins. Neither `--sensitivity normal` nor editing a `.archive-policy.toml` later can downgrade a `secret` case or clear a persisted `allow_export = false` veto on recollection. `client_nda` always forces `secret`, and both unclosed PEM keys and excluded tool paths raise sensitivity to `secret`.

### What changes for existing cases

> [!WARNING]
> **Editing a project policy does not revoke access to an existing case.** If the working directory matches `exclude_paths`, collection stops before updating the index. Earlier versions can still be searched and read under their previous classification. A skipped `sync` also leaves the old classification in place.

- **Restrict access.** Only a [committed index update](../crates/docket-index/src/sqlite/writer.rs) for the **same case ID** applies stricter rights, sensitivity or an export veto across its indexed revisions. When collection is permitted, collect again and check the returned case ID. In `docket list --json`, find that ID using `--offset` if necessary. Check `data_rights` and `sensitivity`. Either `client_nda` or `secret` blocks ordinary lookup. An export veto alone still permits search.
- **Add a mask.** A new `redact_extra_patterns` rule affects newly collected content. Search can already show the updated version while `read` and export still use the last verified one. Verifying the new version does not rewrite older versions. They remain readable by revision while their classification allows it.
- **Check other copies.** Reclassification leaves encrypted bundles, prior exports, backups, drafts, open terminal text and separate server snapshots in place. Export, improvement and evidence also consult applicable current home policy rules.

## Vault-only enforcement

Any case with `client_nda` rights **or** `secret` sensitivity is [`vault_only`](../crates/docket-spec/src/classification.rs). The CLI can still archive, verify, replicate, and purge staging for it, while the ordinary content interfaces exclude it. Local administrative commands can still expose identifying metadata.

| Surface | Enforcement behavior | Operational caveat |
| --- | --- | --- |
| **[SQLite and FTS5](../crates/docket-index/src/sqlite/writer.rs)** | The write transaction masks the title, clears the card, tags, excerpt and parent session ID, and [removes search rows](../crates/docket-index/src/sqlite/fts.rs) from `cases_fts`, `case_fts_map`, `case_error_tags`, `events_fts` and `event_fts_map`. | Artifact metadata, including source paths, can remain. A reader can delay WAL truncation. Pending purges are retried on a subsequent writable open. Protect old snapshots separately. |
| **[Local listing](../crates/docket-bin/src/commands/query_cmd.rs)** | `docket list` masks titles and omits repository IDs for restricted cases. IDs, outcomes and classification can still be visible. | `--include-vault-only` is for the owner. It can show the repository ID and a [digest-checked title](../crates/docket-bin/src/commands/query_cmd/title.rs) from staging or the vault without adding it to the cache. |
| **[Gateway](../crates/docket-gateway/src/gateway.rs), TUI and [MCP](../crates/docket-gateway/src/mcp.rs)** | Both search modes exclude restricted cases. Reads check case and revision rights before using the cache. MCP hides the distinction between denied access and a missing index entry. A failed fetch of indexed content can return `gateway read failed`. | Cache cleanup on denial is best effort. The TUI filters its cleanup preview. The local owner command `docket gc` can show paths for all cases. |
| **Dataset export** ([`exporter.rs`](../crates/docket-export/src/exporter.rs)) | Excludes `vault_only` and `allow_export = false` cases, checks rights before reading, and rechecks eligibility and digest bindings before publishing output. Explicit `--case-id` fails closed; bulk selection skips ineligible cases. | Also applies `<vault_home>/policy.toml` `repo_rules` and `unmatched_data_rights` retroactively (`repo_id = None` is vetoed under `unmatched_data_rights`). |
| **Improvement** ([`cards.rs`](../crates/docket-improve/src/cards.rs)) | Reads searchable cards through `SearchableCardSource`, excluding any case with a restricted revision across clustering, proposal evidence, and holdout evaluation; supports `--allow-rights` and `--repo` filters. | Also applies `<vault_home>/policy.toml` `repo_rules` and `unmatched_data_rights` retroactively in `docket improve` (`repo_id = None` is excluded under `unmatched_data_rights`; `allow_export = false` alone does not block `improve`). Draft files for permitted cases can still disclose case IDs or project details. |

> [!WARNING]
> **Index checks are not a cryptographic wall against key holders.** Anyone holding `keys/sanitized.agekey` and access to the CAS can decrypt sanitized objects directly without going through SQLite. Restrict key distribution, purge verified plaintext staging for the chosen case with `docket purge-staging --case-id CASE_ID`, and refresh any server's `index.sqlite` snapshot promptly when tightening access.

## Redaction gate

The [redaction engine](../crates/docket-redact/src/engine.rs) runs before card distillation across event content, reasoning, tool names, titles, outcomes, repository IDs, branches, commits, and model names. An ASCII case-insensitive [prefilter](../crates/docket-redact/src/prefilter.rs) selects candidate groups of built-in rules. Custom patterns and the entropy check also run when the prefilter finds nothing.

| Stage | Mechanism & limits | Replacement & escalation |
| --- | --- | --- |
| 1. Built-in rules | Patterns cover provider tokens (age secret keys, JWTs, Anthropic, OpenAI, GitHub, AWS access/secret keys, Google API/OAuth, Slack), PEM private keys (`65,536`-byte closed body limit), HTTP secret headers (`Authorization` with `Bearer`/`Basic`/`Token`/`ApiKey`, plus `X-API-Key`, `X-Auth-Token`, `access-token`, `client-secret`), hyphenated CLI flags (`--api-key`, `--token`, `--password`, `--passwd`, `--secret`, `--auth-token`, `--access-token`, `--client-secret`, ignoring `$VAR` references), `curl -u` / `--user` `user:password` values, URL credentials, and JSON / environment secret assignments (including JSON-serialized / escaped tool-call strings). | Masks matched secrets (`[REDACTED:<KIND>]`). An unclosed PEM private-key match outputs `[REDACTED:PRIVATE_KEY_UNCLOSED]` and **escalates sensitivity to `secret`**. |
| 2. Custom patterns | `redact_extra_patterns` from user and project policies (capped at `64` patterns per engine); each Rust regex has a `1 MiB` compiled size limit (invalid patterns fail redactor creation). | Outputs `[REDACTED:CUSTOM_SECRET]`. Does **not** automatically raise sensitivity. |
| 3. Entropy & 64-hex check ([`entropy.rs`](../crates/docket-redact/src/entropy.rs)) | Evaluates tokens of `>= 32` characters containing uppercase, lowercase, and digits with Shannon entropy `>= 4.4` bits/byte. Also masks **unlabeled 64-character hex secrets** unless preceded by an explicit digest context (`sha256`, `sha-256`, `blake3`, `digest`, `blob_ref`, `commit`, `revision`, `checksum`, `tree`, `parent`, `git rev-parse HEAD`) or inside stored blob/object paths (`blobs/`, `objects/raw/`, `objects/sanitized/`). Exempts `7–40` char git hex SHAs, `[REDACTED:...]` placeholders, and safe Unix paths. | Outputs `[REDACTED:HIGH_ENTROPY]`. |
| 4. Optional [per-case pseudonyms](#per-case-pseudonyms) | Recognizes email addresses, IP addresses and usernames in home paths after secret masking. | Preserves existing masks and sensitivity. |
| 5. Blob offload ([`blobs.rs`](../crates/docket-pipeline/src/blobs.rs)) | Runs on redacted event content exceeding `8,192` UTF-8 bytes. Stores full redacted text separately under `sanitized/blobs/<sha256>.txt`. | Keeps the first `500` and last `500` characters, an offload marker, and a SHA-256 `blob_ref` in the event. |

The [regression suite](../crates/docket-redact/tests/redaction_suite.rs) exercises adversarial inputs. Test custom expressions on representative logs. [Repeated matches](https://docs.rs/regex/latest/regex/#iterating-over-matches) can be expensive.

> [!NOTE]
> **Detection can miss secrets.** Always review sanitized output before sharing it outside your trust boundary.

### Per-case pseudonyms

Set `pseudonymize = true` at the top level of `<vault_home>/policy.toml` or a project's `.archive-policy.toml` to follow repeated references without storing the matched text in sanitized messages. A `false` in another applicable file cannot turn it off. This affects new collections only. A skipped sync leaves the existing revision unchanged.

The [pseudonymizer](../crates/docket-redact/src/pseudonym.rs) processes each event's content, reasoning and tool name in chronological order, then the case title, outcome and branch. Blobs and cards use the same replacements. Each category starts at 1 for every case. For example, `Alice@corp.test` and `alice@corp.test` both become `[REDACTED:EMAIL_1]`, `10.0.0.8` becomes `[REDACTED:IP_1]`, and `/home/alice/app` becomes `/home/[REDACTED:USER_1]/app`. Email and username matching ignores ASCII case. Equivalent IP spellings share a number. The same number in another case carries no identity information.

The mapping stays in memory. Exceeding 65,536 distinct entries or 8 MiB of key bytes stops collection before staging or indexing that case. Use `sync --skip-errors` to continue with other sessions.

**Identifying information can remain.** Detection is heuristic and skips ambiguous forms such as short IPv6-like code and common system accounts. Raw artifacts, source paths in the manifest, identifiers, model names, commits and provenance hashes receive no pseudonyms. Review these fields and the remaining text before sharing.

## Export authorization

The [export command](../crates/docket-bin/src/commands/export_cmd.rs) and [exporter](../crates/docket-export/src/exporter.rs) check three conditions before publishing a dataset.

| Gate | Requirement | Behavior |
| --- | --- | --- |
| **Vault-home grant** | `<vault_home>/policy.toml` or `--allow-export` | If `<vault_home>/policy.toml` exists, it **must** explicitly set `allow_export = true` (omitting `allow_export` fails closed and `--allow-export` cannot override it). If `policy.toml` is absent, `--allow-export` grants permission for that invocation. |
| **Stored permissions** | Case and revision `allow_export` flags | Explicit `false` from either policy or a prior revision remains a veto. The current home policy's repository rules and unmatched fallback can also block export. |
| **Rights & verification gate** | `--allow-rights` (required) + `RestoredVerified` (or later) | Accepts `own-open`, `own-private`, or both (`client-nda` and empty lists are rejected). Selects each case's `latest_verified_revision` (requiring `verified_at` and state `RestoredVerified` or beyond). Bulk exports skip unverified, vetoed, or restricted cases (`skipped_cases`); explicit `--case-id` exports fail with `UnverifiedRevision`, `CaseNotFound`, or `RightsViolation`. |

The exporter writes a temporary file in the destination directory. It checks the selected cases' current indexed rights, export permissions and revision digest bindings again before publication. `rlvr`, `audit-pack` and `--training-reviews` exports also verify the encrypted vault manifest and recheck the active private input files and home policy under a publication lock. Keep the destination private, including while export is in progress.

The [available formats](working-with-data.md#choose-an-export-format) use sanitized cards and events. They can still carry conversation text, reasoning, paths, errors and model metadata. Large outputs appear as previews. No format retrieves the raw artifacts or expands offloaded blobs.

**Independent verification for RLVR.** An explicitly selected [assessment](task-evidence.md) must match the case, revision and manifest digest. A missing or unknown independent verdict skips the case. Human approval cannot grant permission or supply a reward. The local encrypted history of checks contains no imported decisions. Only the owner should control the private assessment file.

**Training-rights reviews (`--training-reviews`).** A private single-link `0600` JSONL file matching [`training-review.schema.json`](../spec/schemas/training-review.schema.json) can narrow an export to revisions explicitly marked `training_eligibility = "approved"` with a verified `(case_id, revision, manifest_sha256)` binding and optional `provider` and `terms_reference` metadata. `approved` can only narrow eligible exports: it never overrides `client_nda`, `secret`, `allow_export = false`, repository policy vetoes, `--allow-rights`, or ADR-0001 independent RLVR verification requirements. Docket defaults `content_origin` and `training_eligibility` to `unknown` and never infers `provider` from client or model names.

> [!WARNING]
> **Exports are plaintext.** `rlvr`, `audit-pack` and `--training-reviews` exports refuse an existing destination. Other formats can overwrite a regular file. Choose a private destination and try the [synthetic example](../README.md) before working with real sessions.
