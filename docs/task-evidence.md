# Task evidence and RLVR rewards

A plugin can report success when a task has no test results. A successful archive restore only establishes that the stored files can be recovered. TraceVault keeps four questions separate.

| Question | Where to look | Effect on RLVR |
| --- | --- | --- |
| What did the source report? | Card `outcome` and `evidence.outcome_origin` | None. The outcome filter still uses this label. |
| Which checks ran and how did they end? | `evidence.checks` on new cards or in the local migration | None, even after a successful retry. |
| Did an independent check verify this revision? | Explicit `verification` in a private assessment file | `passed` awards 1, `failed` awards 0, `unknown` skips the case. |
| Did a person accept the work? | Explicit `acceptance` and optional `human_corrections` | None. Acceptance also grants no access rights. |

## Try a synthetic case

[Build the CLI](../README.md#try-a-synthetic-session) first. Run this block from the repository root in Bash or Zsh with `jq` on your path. The whole example runs in a subshell with a fresh temporary home. It leaves the example files there. The tagged v0.2.3 executable predates these assessment checks.

```sh
(
  set -euo pipefail
  umask 077
  demo=$(mktemp -d "${TMPDIR:-/tmp}/tracevault-evidence.XXXXXXXX")
  export HOME="${demo:?}" TRACEVAULT_HOME="$demo/archive"
  tv="$PWD/target/debug/tracevault"
  case_id=2026-12-03_t3_c7407531
  "$tv" init
  "$tv" collect --t3-thread t3:fixture-0001 \
    --t3-db fixtures/t3-codex-basic/inputs/t3/statev2.sqlite \
    --codex-dir fixtures/t3-codex-basic/inputs/codex --data-rights own-open
  "$tv" upload-and-verify "$case_id" --purge-staging
  "$tv" --json evidence migrate
  "$tv" --json evidence migrate --apply
  "$tv" --json evidence summary
  "$tv" --json evidence show "$case_id" --revision 1 \
    | jq -ce '.assessment' > "$demo/unknown.jsonl"
  "$tv" --json export --format rlvr --allow-rights own-open --allow-export \
    --case-id "$case_id" --output "$demo/unassessed.jsonl"
  test -f "$demo/unassessed.jsonl"
  test ! -s "$demo/unassessed.jsonl"

  # Simulate an independent failure and a human acceptance for this fixture only.
  jq -c '.verification = "failed" | .acceptance = "accepted"' \
    "$demo/unknown.jsonl" > "$demo/assessments.jsonl"
  "$tv" --json evidence summary --assessments "$demo/assessments.jsonl"
  "$tv" --json export --format rlvr --allow-rights own-open --allow-export \
    --case-id "$case_id" --assessments "$demo/assessments.jsonl" \
    --output "$demo/assessed.jsonl"
  printf 'Demo directory: %s\n' "$demo"
  jq -es 'length == 1 and .[0].reward == 0' "$demo/assessed.jsonl"
)
```

The dry run finds one eligible revision. The migration stores observations, so it cannot make a case eligible for a reward. The first export reports `skipped_unassessed: 1` and writes an empty file. The second summary counts one independent failure and one acceptance. The last check prints `true`. The output is plaintext. Keep real exports private and use a new destination for each RLVR export.

## Migrate a local archive

1. Run `tracevault --json evidence migrate`. It counts revisions, including historical versions, and tests encryption and decryption in memory. Inspect `eligible`, `skipped`, `legacy` and `would_change`. The command does not publish a file.
2. Run `tracevault --json evidence migrate --apply` to publish the checked dataset next to the index. A successful change reports `changed: true`. Repeating it on the same inputs leaves the ciphertext unchanged.
3. Run `tracevault --json evidence summary` for current coverage of the saved dataset. Rebuild after collecting new revisions or revoking access. Missing, stale or disallowed records do not contribute to the summary.
4. Use `tracevault --json evidence show CASE_ID --revision N` to inspect one allowed version, including its assessment key. Without `--revision`, `evidence show` selects the newest verified revision returned by the index and then checks repository access. If that check fails, the command stops without trying an older version. An explicitly requested version must pass its own checks. If its saved observation is missing or stale, the command derives it in memory.

These commands require a local vault, its sanitized key, a private vault home and a complete v2 or v3 index. They use the current and original restrictions across the history and check the current repository policy for both the latest summary and the historical card. For each permitted index entry they verify the encrypted manifest reference with the sanitized key before using the sanitized card and event stream. A digest or identity mismatch aborts the operation. They never run commands found in a session. They use neither the raw key nor offloaded blobs. This migration supports only a local primary and does not create or populate a search index.

The separate `evidence-v1.age` holds case and revision keys, manifest and object digests, the origin of the outcome and bounded check observations. It uses the sanitized key. It contains no command strings, tool output, dialogue or imported assessments. The existing archive, index schema, settings and exports stay in place. The maximum batch is 100,000 revisions and 64 MiB of uncompressed evidence. An invalid existing file, damaged eligible object or detected source change aborts publication. Retry after resolving the error. An interrupted run can be repeated. Publication uses a short lock shared with local index writers. If another publication or update is active, rerun the command after it finishes. The archive is the source for rebuilding the file. Earlier clients can continue reading the original archive.

## Interpreting observations

In `tracevault tui`, the card shows the label and its source when recorded. **No recognized checks** means the observer found no matching attempts. **Not recorded in this card** means the card lacks that evidence. Use `tracevault evidence show CASE_ID --revision N` to inspect a specific archived version.

Tool activity and check results answer different questions. New cards count each explicit tool invocation once, even if the reply is missing. A native T3 command combines the invocation and its result in one record. A custom redaction marker in the name of this T3 record preserves the activity count without identifying a check. A separate reply adds no call. Older cards can include replies in their stored count. The outline and events views count invocations on the displayed page. ATIF v2 exports count them across the entire event stream, including for older archives. Neither operation rewrites the card.

The [card schema](../spec/schemas/case-card.schema.json) keeps `evidence` optional. For new cards the observer recognizes simple test, build and lint commands. It links matching calls and replies within their source session. A structured exit code can describe a pass or failure. A plugin's code remains a plugin observation. Missing or conflicting results, inferred tool status and text printed by a command cannot establish a pass. Unrecognized or compound commands can be absent from the counts. New observations use sanitized input before large payloads are moved to blobs.

A linked repeat of the same recognized command after a result is a retry. A failure followed by a successful retry is a recovery. Stored counts cover the full revision. The most recent 16 attempts carry event sequence numbers for the call, result and previous attempt where available. A native T3 command can put its input and result in the same event. The full sanitized history remains in the archive.

For longer histories, the explorer shows total attempts, passes, failures and unknown results for the whole revision. **Last 16** counts retries and recoveries only when both attempts are among the 16 retained checks. For example, if attempt 1 failed and attempt 2 passed on retry, that recovery drops out of the row at attempt 17. The saved observation stays unchanged.

Repeated JSON keys can hide a different command or result. A conflicting T3 or OpenCode command gets no result or retry link. A repeated Codex record type, payload or identifier could also change the meaning of an earlier or later reply. In that case all observed results in that source session stay unknown. Other linked sessions retain their own observations.

For older cards the migration replays the available sanitized events. Old native event streams can lack the origin of a status or a distinct command input. The observer leaves uncertain results unknown and can miss calls whose inputs cannot be distinguished from output. It preserves the original card and never fills in a human decision from a session.

## Supply a real assessment

Start from the `.assessment` object returned by `evidence show` for that exact revision. Record only decisions you obtained independently. A person may accept or reject a result while verification remains unknown. Preserve the three identity fields exactly. A new manifest needs its own assessment.

- `case_id`, positive `revision` and `manifest_sha256` are required.
- `verification` accepts `passed`, `failed` or `unknown`. `acceptance` accepts `accepted`, `rejected` or `unknown`. Missing decisions default to `unknown`.
- `human_corrections` is optional. Leave it absent or null for an unknown count. Zero explicitly means none.
- Use one UTF-8 JSON object per line, up to 1,024 bytes each, 16,384 records and 4 MiB total. Duplicate case and revision pairs, unexpected fields and malformed records reject the file.

Keep the file outside the session and plugin inputs. Use an owner-only directory and a regular file with mode `0600` on Unix. Links are rejected on Unix. The file is trusted on the owner's explicit selection. TraceVault checks identity and format and cannot authenticate the author's independence. Pass `--assessments FILE` each time to `evidence show`, `evidence summary` or `export --format rlvr`. No default assessment file is loaded or imported.

The [export policy](privacy-and-data-rights.md) still applies. The exporter checks the selected revision against the assessment. Missing, unknown and mismatched verdicts count towards `skipped_unassessed` within `skipped_cases` and do not consume the export limit. The export can contain zero rows. The migration file is optional for export. See [ADR-0001](adr/0001-independent-task-assessments.md) for the decision.
