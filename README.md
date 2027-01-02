# Docket

Docket (formerly TraceVault) collects work from coding agents into a local archive. Find a past error across tools, open the exact event that produced it, or select sessions for analysis, training and evaluation. You can start on one machine without a server or a model API.

**This guide matches Docket `0.4.3`.** Earlier [v0.2.x releases](https://github.com/by-New-Machine/docket/releases) predate the rename from `tracevault`, event search, ATIF v2, per-case pseudonymization, content provenance, repo-grouped splits, independent RLVR assessments, silent-waste/skill-coverage analytics, `audit-pack`, the expanded `v0.4.0` native/ACP adapters, verified CAS `index rebuild`, `v0.4.2` single-node scale hardening, and `v0.4.3` held-out evaluation gates. Check `docket --version` before using an installed binary.

## Try a synthetic session

A session ended with the label `success`. Did anything go wrong along the way? This example follows a TLS error from a T3 thread and its linked Codex session to a row in a dataset.

From the repository root, build the CLI with Rust 1.101 or newer, Cargo and a native C toolchain. Cargo may need network access for dependencies. The example uses Cargo's default target directory.

```sh
cargo build --locked -p docket-bin --bin docket
```

Run the whole block in Bash or Zsh on macOS or Linux. It uses [synthetic inputs](fixtures/t3-codex-basic/README.md), a fresh temporary home and a local vault. It leaves the demo directory in place and restores your shell's environment on exit. Use `own-open` here only because the data is synthetic.

```sh
(
  set -eu
  umask 077
  demo=$(mktemp -d "${TMPDIR:-/tmp}/docket.XXXXXXXX")
  export HOME="${demo:?}" DOCKET_HOME="$demo/archive"
  dk="$PWD/target/debug/docket"
  cd fixtures/t3-codex-basic/inputs
  case_id=2026-12-03_t3_c7407531
  "$dk" init
  "$dk" discover --source t3 --t3-db t3/statev2.sqlite
  "$dk" collect --t3-thread t3:fixture-0001 --t3-db t3/statev2.sqlite --codex-dir codex --data-rights own-open
  "$dk" upload-and-verify "$case_id" --purge-staging
  "$dk" search TLS --error-tag tuf_provenance_error
  "$dk" search --events TLS --event-type error
  "$dk" read "$case_id" --revision 1 --view events --offset 2 --limit 1
  "$dk" export --format parquet --case-id "$case_id" --allow-rights own-open --allow-export --output "$HOME/events.parquet"
  printf 'Demo directory: %s\n' "$demo"
)
```

**What to look for**

- `collect` links two artifacts into one case with seven events. `upload-and-verify` writes five encrypted objects to the local vault, checks their contents and removes the verified staging copy.
- `search` finds the successful session. `search --events` finds the error at event **#3**. `read` uses zero-based offsets, so offset 2 opens that event in revision 1. The credential in the output is masked.
- `events.parquet` in the printed directory contains seven event rows. The task has no independent verdict, so an RLVR export would contain **no rows**. The [assessment example](docs/task-evidence.md#try-a-synthetic-case) shows how a verified failure instead produces one row with reward `0`.

**Explore the result.** From the repository root, replace `DEMO_DIR` in `./target/debug/docket --vault-home "DEMO_DIR/archive" tui` with the printed directory. Press `/` to search, Enter to open a result, `?` for help and `q` to quit.

If you have DuckDB, open it in the printed directory and run this query. The single matching row is event 3 from the tool, with exit code 1.

```sql
SELECT seq, actor, exit_code
FROM read_parquet('events.parquet')
WHERE event_type = 'error';
```

## Before collecting real work

1. **Decide what may enter the archive.** Review [classification and exclusions](docs/privacy-and-data-rights.md) first. Even restricted sessions can be stored. For `discover` and `sync`, choose a [built-in source](docs/working-with-data.md#choose-a-source) to skip plugins. A T3 import can still load linked Codex, Antigravity, OpenCode, Grok Build or Claude Code sessions from their default directories unless overridden. To run one plugin, specify `--plugin-bin PATH --plugin-name NAME`. Using `--source plugin` alone selects all eligible plugins on `PATH`.
2. **Protect the local files.** Collection writes plaintext staging and a searchable SQLite index. The vault encrypts raw artifacts and sanitized views under separate keys. The index, cache and exports remain readable on disk. Redaction can miss names, secrets and identifying context. Review each dataset before sharing or training.
3. **Plan recovery and storage.** Verification covers the artifacts captured by each adapter. A replica alone lacks the workstation keys and index. Docket can [clear verified staging copies](docs/working-with-data.md#manage-disk-space-and-recovery). It leaves the original client sessions in place.

## Find the right guide

| I want to… | Start here |
| --- | --- |
| Collect one session, sync a source, search or use the terminal explorer | [Working with data](docs/working-with-data.md) and [demo recording script](docs/demo.tape) |
| Choose a dataset format or understand skipped cases | [Export formats](docs/working-with-data.md#choose-an-export-format) and [export authorization](docs/privacy-and-data-rights.md#export-authorization) |
| Separate a reported result, a recorded check, a verifier's decision and a person's acceptance | [Task evidence](docs/task-evidence.md) |
| Investigate recurring errors, silent waste, skill coverage and model costs | [Analyze past work](docs/working-with-data.md#analyze-past-work) |
| Let an agent search through MCP or audit skills | [Read-only agent guide](skills/docket/SKILL.md) (`docket skills get`) and [skill audit guide](skills/docket-audit/SKILL.md) (`docket skills get --audit`) |
| Connect a new source | [Plugin protocol](docs/plugin-protocol.md) and [sample adapter](examples/plugins/docket-adapter-sample) |
| Check a release, protect keys or report a security issue | [Security](SECURITY.md) |
| Run a storage receiver, replicate or enable remote MCP | [Self-hosting](docs/self-hosting.md) |
| Understand storage, limits, crate boundaries and draft formats | [Architecture](docs/architecture.md) and [design decisions](docs/adr/README.md) |
| See what changed, what is planned or how to contribute | [Changelog](CHANGELOG.md), [roadmap](docs/roadmap.md) and [contributing](CONTRIBUTING.md) |

## Builds and releases

Use [release assets](https://github.com/by-New-Machine/docket/releases) for a tagged version. Read the documentation for that tag and [verify the exact archive](SECURITY.md#release-attestation-verification) before installation. The CLI and the optional server are separate downloads.

For local release builds, run `cargo build --release --locked -p docket-bin`. Build the server separately with `cargo build --release --locked -p docket-daemon`. A combined build can link raw-key operations into the daemon through Cargo feature unification. Follow the [release isolation checks](SECURITY.md#release-isolation) before distribution.

Licensed under [Apache License 2.0](LICENSE).
