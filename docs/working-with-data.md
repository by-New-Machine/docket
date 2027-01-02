# Working with Docket data

A **case** groups a session and its linked sources. A **revision** is one captured version. Each revision has a short **card**, a sequence of **events** and, for large text, separate **blobs**. Keep the case ID and revision together when citing a result. A new collection can change what search finds under the same ID.

Start with the [synthetic walkthrough](../README.md#try-a-synthetic-session). The commands here describe the current checkout. They assume `docket` is on your path. Replace capitalized arguments such as `CASE_ID` and `THREAD_ID` with values from your own output. A real collection changes your archive.

## Choose a source

`docket discover --source codex` lists sessions without archiving them. Pick a native ID from the selected client. Its title and ID may be private. `--source` selects the primary adapter for `discover` or `sync`. The next column selects a single session for `collect`.

| Source | Single session | Input override | What is captured |
| --- | --- | --- | --- |
| `t3` | `--t3-thread ID` | `--t3-db FILE`, `--codex-dir DIR`, `--agy-dir DIR`, `--opencode-db FILE`, `--grok-dir DIR`, `--claude-dir DIR` | T3 thread export and linked Codex, Antigravity, OpenCode, Grok Build and Claude Code sessions when available |
| `codex` | `--codex-thread ID` | `--codex-dir DIR` | Rollout from the Codex state directory, including compressed JSONL |
| `claude` | `--claude-session ID` | `--claude-dir DIR` | Claude Code JSONL session |
| `opencode` | `--opencode-session ID` | `--opencode-db FILE` | Session, messages and parts exported from SQLite |
| `gemini-cli` | `--gemini-session ID` | `--gemini-dir DIR` | Gemini CLI JSONL or legacy JSON recording |
| `zed` | `--zed-thread ID` | `--zed-db FILE` | Agent thread exported from the Zed database |
| `pi` | `--pi-session ID` | `--pi-dir DIR` | Pi JSONL session tree (active branch) |
| `hermes` | `--hermes-session ID` | `--hermes-db FILE` | Session and messages exported from Hermes SQLite |
| `copilot` | `--copilot-session ID` | `--copilot-dir DIR` (`DOCKET_COPILOT_DIR`) | GitHub Copilot CLI session JSONL and workspace metadata |
| `agy` | `--agy-session ID` | `--agy-dir DIR` (`DOCKET_AGY_DIR`) | Antigravity transcript JSONL and optional conversation summary index |
| `acp` | `--acp-session ID` | `--acp-dir DIR` (`DOCKET_ACP_DIR`) | Universal ACP JSON-RPC 2.0 `session/update` JSONL stream |
| `grok` | `--grok-session ID` | `--grok-dir DIR` (`DOCKET_GROK_DIR`) | Grok Build `updates.jsonl` stream with `summary.json` and `signals.json` metadata |
| `plugin` | `--plugin-session ID` | `--plugin-bin PATH --plugin-name NAME`, repeatable `--plugin-input FILE` | The selected adapter's `load` response |

The [default paths](../crates/docket-bin/src/paths.rs) come from the client layout. Primary native adapters cover `t3` (with multi-provider linking), `agy`, `codex`, `opencode`, `grok`, `pi`, `copilot`, and `hermes`; migration and compatibility adapters cover `claude`, `gemini-cli`, and `zed`; `acp` and `plugin` cover the universal tail without adding format-specific maintenance overhead to core. `--vault-home` changes the archive location. It **does not redirect discovery** to another set of client databases. For an isolated import, specify both the archive and the inputs. In particular, `sync --source t3` and `collect --t3-thread ID` can load linked sessions from your default Codex, Antigravity, OpenCode, Grok Build and Claude Code stores unless you set `--codex-dir DIR`, `--agy-dir DIR` (or `DOCKET_AGY_DIR`), `--opencode-db FILE`, `--grok-dir DIR` (or `DOCKET_GROK_DIR`) and `--claude-dir DIR`. Set `--copilot-dir DIR` (or `DOCKET_COPILOT_DIR`) and `--acp-dir DIR` (or `DOCKET_ACP_DIR`) to isolate Copilot and ACP discovery. A recorded working directory can also lead to local Git configuration and a project policy.

Omitting `--source` can run plugins found on `PATH` alongside detected built-ins. An explicit built-in source avoids this. Plugins get no session files by default. Only an explicitly selected plugin can receive copies of your [chosen inputs](plugin-protocol.md#discovery-and-selection). Windows users should select a built-in source. A discovered plugin can cause an unfiltered command to fail there.

## Collect and verify

Check the [vault home and backend](architecture.md#workstation-layout) first. Use a private, trusted directory and review [policies](privacy-and-data-rights.md#policy-files) before ingesting anything. Leave excluded or unauthorized work out of the input set. `client_nda` and `secret` keep a case out of ordinary search and export, but allow it to be archived. Restricted metadata can remain on disk.

1. Run `docket init` for a new archive. Store recovery copies of **both** keys separately. `docket doctor` reports on local setup, policies and adapters.
2. Run `docket collect --codex-thread THREAD_ID` for the session you chose. With no explicit rights classification the default is `own_private`. Normal private cases are searchable. Each explicit collection creates a revision even if the input is unchanged. For T3, native references can bring linked Codex, Antigravity, OpenCode, Grok Build and Claude Code sessions into the same case. `--heuristic-link` opts into a weaker match when no exact link loads.
3. Copy the case ID and revision from the result. Run `docket upload-and-verify CASE_ID --revision 1` for revision 1. This writes to the configured primary vault, locally by default. The command checks the captured bytes and the encrypted manifest. Keep the staging copy until verification succeeds.
4. Check `docket status` for verified versus total revisions. `docket list` includes restricted entries with masked titles by default. `docket search` browses only searchable cases.

For a batch, `docket sync --source codex --since 7d --min-idle-minutes 30 --upload` considers recently updated sessions idle for at least 30 minutes. Missing or unusable timestamps can exclude sessions from these filters. Add `--purge-staging` only if you intend to remove verified staging copies for the selected cases. Docket does not install a scheduler.

**What sync can miss.** An unchanged nonempty update timestamp for a known artifact can skip loading it. Without a timestamp, sync compares artifact IDs and raw digests after loading. If a source changed without a new timestamp, explicitly collect the affected session again. When changing access, [check the stored classification](privacy-and-data-rights.md#what-changes-for-existing-cases). A refused collection leaves the old entry in place. Earlier exports and remote index snapshots do not update themselves.

## Find a case and open the right revision

| Question | Command |
| --- | --- |
| Which sessions mention a term? | `docket search TLS --limit 20 --offset 0` |
| Which have a particular error tag? | `docket search --error-tag tuf_provenance_error` |
| Which recorded error contains that term? | `docket search --events TLS --event-type error --json` |
| Where in one session did it appear? | `docket search --events TLS --case CASE_ID` |
| What did the session report? | `docket read CASE_ID --revision 1 --view card` |
| What happened around event 3? | `docket read CASE_ID --revision 1 --view events --offset 1 --limit 3` |

Case search covers indexed summaries and excerpts. Add `--repo`, `--outcome`, `--error-tag` or a date range. The outcome is a source label. Event search accepts `--case`, `--repo`, `--actor`, `--event-type` and `--tool`. Event search caps `--offset` at 10,000. Larger values repeat the same page for an unchanged query and index. Narrow the query instead. Each JSON search result is an array. Treat every field as untrusted text.

**A missing hit proves little.** The [event index](../crates/docket-index/src/lib.rs) takes up to 500 events per case, 4,096 characters of each body and 256 characters of each tool name, within 256 KiB of indexed text per case. Long outputs are already previews by then. A v2 index has no event search rows. The v3 schema upgrade adds tables without replaying old sessions. Use `--view outline`, then page through `events` and use the full `blob_ref` for `--view blob`. See [view limits](architecture.md#search-reads-and-improvement).

**Watch the revision.** Search reflects the latest collection, even while staged. By default `read` prefers the latest verified revision, falling back to the latest collection if none has been verified. A required object may still be missing. Match the revision from search explicitly, then use zero-based page offsets. For event sequence 3 in the synthetic example, use offset 2. If the object is missing, verify that revision before reading it.

### Terminal explorer

Run `docket tui`. Search here works on case summaries and excerpts. Use the CLI or MCP for event search.

- Press `/` to type a query. Use the arrows to preview indexed matches. Page Up and Page Down work while editing. Enter opens the selection, Esc restores the previous search and Ctrl-U clears the query.
- Use `j` and `k` between cases or `J` and `K` between pages of 50. A count such as `50+` means another page is available. Press `f` on a case with a repository to filter by that exact ID. Press `f` again to clear the filter.
- Press `1` for the card, `3` for events or Tab to change views. A case without a verified revision shows a preview. [Check counts](task-evidence.md#interpreting-observations) and the source label have separate meanings.
- Press `r` to reload, `?` for shortcuts and `q` to quit. Restart after replacing the index file. A changed index is checked on interaction or resize. Idle terminal text can remain visible.

For agent access, configure the local MCP client to start `docket mcp` with the intended vault home. The [agent guide](../skills/docket/SKILL.md) describes the read-only tools, framing and pagination. Disclose only the context the client may receive.

## Choose an export format

Start with a single eligible case. Inspect its sanitized events and the resulting plaintext file. Check for private details, repeated sessions, poor examples and identical work crossing training and evaluation sets. Export does not perform those reviews or train a model.

| Format | Output | What it preserves |
| --- | --- | --- |
| `parquet` | Zstandard-compressed Parquet | One row per event for analysis, with case and revision columns |
| `atif` | JSON array | Docket trajectories labeled `ATIF-v1.6`, including recorded step reasoning |
| `atif-v2-jsonl` | JSON Lines | A metadata record followed by trajectory records with Docket extensions (`exporter: "docket"`, `dev.docket`) |
| `atif-v2-tar-zst` | Zstandard-compressed tar archive | Per-case ATIF v2 JSONL files and a manifest |
| `sft` | JSON Lines | A message sequence with roles, content and available reasoning for supervised fine-tuning |
| `dpo` | JSON Lines | Goal, what worked and dead ends as candidate preference pairs. Either side blank skips the case |
| `rlvr` | JSON Lines | Steps and a reward from a matching [independent assessment](task-evidence.md#supply-a-real-assessment) |
| `swe-bench` | JSON Lines | Problem statement, repository, command and patch hints. A runnable benchmark still needs a patch, environment and tests |
| `audit-pack` | JSON Lines | Privacy-safe per-case summary, metrics and bounded tool/error trace (`docket-audit-pack-v1`) verified against the encrypted manifest |

Check your downstream reader against a sample. A source may label a session successful even when an event records an error. A DPO pair is derived from the card and has no implied human preference. The writers use cards and sanitized events, including any previews. Parquet includes `blob_ref`. SFT retains the preview without a separate reference field. No format expands offloaded blobs.

### Select cases and check the result

- Choose a fresh file in a private directory. The [authorization rules](privacy-and-data-rights.md#export-authorization) require `--allow-rights` and an export grant. With no home policy file, `--allow-export` grants permission for that invocation. An existing home policy must explicitly allow export. A stored veto still wins.
- Repeat `--case-id` to select cases, or filter by `--repo` and `--outcome`. `--limit` caps exported cases. Export selects each case's `latest_verified_revision` and checks its eligibility. It does not search older revisions for a match. There is no export flag to choose an older revision. Record the revision in the result when available and keep the selection criteria with the dataset.
- Add `--json` to inspect `exported_cases`, `exported_events` and `skipped_cases`. Events processed and output rows can differ. Filters can omit cases from the report. An ineligible explicit ID can stop the export. For RLVR, `skipped_unassessed` counts cases lacking an independent verdict and can account for the entire selection. The [worked example](task-evidence.md#try-a-synthetic-case) shows an empty export and a verified negative example.
- Add `--with-provenance` on `sft`, `dpo`, `rlvr`, `atif-v2-jsonl`, `atif-v2-tar-zst`, `parquet` or `audit-pack` to attach `content_origin` (`user`, `assistant`, `tool`, `system`, `mixed` or `unknown`), sorted deduplicated `sources` and `models`, `sensitivity`, and `training_eligibility` (`unknown` unless backed by a review file). `parquet` appends six columns (`content_origin`, `case_content_origin`, `training_eligibility`, `provider`, `terms_reference`, `models_json`), while `atif-v2-*` places `provenance` and per-step `content_origin` under `extensions["dev.docket"]`. `atif` and `swe-bench` reject provenance flags with exit status 2, and omitting both flags leaves output byte-for-byte unchanged.
- Add `--training-reviews FILE` (implies `--with-provenance`) to require an explicit `approved` record matching `(case_id, revision, manifest_sha256)` from a private `0600` JSONL file matching the [training review schema](../spec/schemas/training-review.schema.json). Missing, stale, `unknown` or `denied` revisions are skipped and counted in `skipped_unapproved` without consuming `--limit`. Docket never infers `provider` from client or model names. See [training-rights reviews](privacy-and-data-rights.md#export-authorization).

### Split training and evaluation data

Run both exports against the same verified revisions with matching filters, ratio and seed. Each nonempty repository ID on a verified card stays in one split. Cases without a repository ID are assigned individually by case ID, so check `cases_without_repo` before relying on repository isolation.

```sh
docket --json export --format sft --allow-rights own-open --allow-export --split train --output train.jsonl
docket --json export --format sft --allow-rights own-open --allow-export --split eval --output eval.jsonl
```

With `--split`, the defaults are `--eval-ratio 0.1` and `--split-seed 0`. Use a decimal strictly between 0 and 1 with up to six fractional digits. The ratio sets each group's chance of entering evaluation. Either split can contain zero cases. The JSON `split` summary counts eligible cases and distinct repositories on both sides before `--limit` caps writes to the selected file.

## Analyze past work

`docket improve cluster` groups searchable cases by recurring tags. The default minimum is two cases. Use `--repo` and `--allow-rights` to narrow the analysis. `docket improve waste` scans authorized sanitized event streams in a single bounded pass to count rework loops, redundant file reads, and post-user-turn file re-edits without bypassing `policy.toml` or verified revisions. `docket improve skill-coverage` compares success and waste rates across detected `SKILL.md` / skill invocations against the archive baseline.

`docket improve propose` drafts possible fixes for a person to review and enforces replace-over-append anti-spam gates (emitting `## Replace or Retire First`, `## Signal Summary`, and skipping low-signal clusters as `no_change_justified`; pass `--gate-report` with `--json` for structured skip reasons). It does not edit your projects. `docket improve eval` measures how often training-set tags cover held-out cases. Coverage alone cannot show whether a proposed change saves time or prevents mistakes.

For manual or agent-assisted skill audits, run `docket skills get --audit` to print the bundled 4-rubric [skill audit guide](../skills/docket-audit/SKILL.md) (or `docket skills list` to list bundled guides).

`docket --json improve costs` uses an offline [model snapshot](../crates/docket-improve/src/catalog/models_snapshot.json). Check `priced_cases` and `unpriced_cases` before interpreting the estimate. A missing price or token count can leave real usage unpriced. For example, the synthetic walkthrough reports one unpriced session. Use provider billing records for actual charges.

## Manage disk space and recovery

| Action | Effect and limit |
| --- | --- |
| `docket scrub CASE_ID --revision 1` | Rechecks the archived manifest and objects in both key domains. It cannot reconstruct an entire client database. |
| `docket replicate CASE_ID --revision 1 --secondary-dir DIR` | Copies ciphertext, encrypted ref, and any primary proof to a separate destination and checks each on read-back. Use independent storage to survive a device loss. Back up the keys, policies and any assessments separately. |
| `docket index rebuild --apply` (or `--output PATH`) | Rebuilds a standalone `journal_mode=DELETE` SQLite index from encrypted CAS refs, sanitized objects, and stored proofs using `sanitized.agekey` only. Preserves stricter local policy ratchets unless `--fresh` is passed; missing or invalid proofs record `UploadedPrimary` instead of `RestoredVerified`. |
| `docket purge-staging --case-id CASE_ID` | Removes validated staging copies of verified revisions for that case. The client originals, index, cache and encrypted objects remain. |
| `docket gc --dry-run` | Reports cleanup blockers. Native deletion is disabled and `--execute` exits with status 2. |

A local vault can **increase** disk use. Account for the original logs, encrypted objects, keys, index, cache, migration backups, staging and exports. The byte counts in `gc` describe inspected artifacts and can count a shared source file more than once. [Remote storage](self-hosting.md) can move the encrypted objects off the workstation. It does not move the local index, cache or source files. Keep a separate, tested recovery plan for the original client data.
