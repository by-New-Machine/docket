# Adapter plugin protocol

Write a standalone executable plugin to ingest coding-agent sessions from any custom tool into Docket. Read this guide when implementing a plugin adapter or wiring one into `docket discover`, `docket sync`, or `docket collect`.

> [!IMPORTANT]
> Docket requires OS isolation for every plugin launch. A plugin that looked for sessions under the user's home directory now needs explicit input files. Windows can list plugin names with `docket doctor` but refuses execution. If a plugin is on `PATH`, even an unfiltered `discover` or `sync` can fail there. Select one built-in source, for example `docket discover --source codex`. There is no flag to bypass isolation.

The [adapter](../crates/docket-pipeline/src/plugin.rs) starts a separate process for each operation. The [sample plugin](../examples/plugins/docket-adapter-sample) emits synthetic data and needs no input files. Use Docket for both operations so that the isolation policy applies.

## Protocol overview

| Subcommand | Purpose | Stdout format | Invoked by |
| --- | --- | --- | --- |
| `discover` | Enumerate available sessions | UTF-8 NDJSON (one object per nonblank line) | `docket discover`, `docket sync`, and `SourceAdapter::discover` |
| `load <native_id>` | Return one complete session | Single UTF-8 JSON object | `docket collect`, `docket sync`, and `SourceAdapter::load_session` |

## Discovery and selection

Name the executable `docket-adapter-<name>`. Names match `^[a-z0-9_-]{1,48}$`. The CLI reserves `t3`, `codex`, `claude`, `opencode`, `gemini-cli`, `zed`, `pi`, `hermes`, `copilot`, `agy`, `acp`, and `grok` for built-in adapters. Use a stable, distinct name and `native_id`, since both affect the [case ID](../crates/docket-pipeline/src/linker.rs).

- [Automatic discovery](../crates/docket-pipeline/src/plugin.rs) searches absolute local `PATH` entries in order and keeps the first executable per name. It sorts results by name. Windows recognizes `.exe`, `.cmd` and `.bat` in that priority order within each directory.
- [Doctor](../crates/docket-bin/src/doctor.rs) reports non-reserved plugin names. It checks files and execute access without invoking any plugin.
- [Discover](../crates/docket-bin/src/commands/discover_cmd.rs) and [sync](../crates/docket-bin/src/commands/sync_cmd.rs) scan `PATH` unless a specific source or plugin was selected. Use `--source plugin` for all plugins. Automatically selected plugins receive **zero input files**. For eligible sessions, [sync](../crates/docket-bin/src/commands/sync_cmd.rs) can skip `load` when the artifact ID and nonempty `updated_at` match a known record. Change `updated_at` whenever the payload changes. If you omit the timestamp and no time filter excludes the session, sync loads the payload and compares artifact IDs and raw digests.
- To select exactly one executable, pass `--plugin-bin` and `--plugin-name` together. An explicit name can differ from the filename. A bare program name resolves on `PATH` only without file grants. Do not mix a plugin selection with a built-in source.
- [Collect](../crates/docket-bin/src/commands/collect_cmd.rs) also requires `--plugin-session`. It calls `load` directly.

[Build the CLI](../README.md#try-a-synthetic-session) first. Run the entire sample from the repository root in Bash or Zsh on a supported host with the required [runtime and isolation](#execution-requirements). This uses a fresh temporary archive.

```sh
(
  set -eu
  umask 077
  demo=$(mktemp -d "${TMPDIR:-/tmp}/docket-plugin.XXXXXXXX")
  export HOME="${demo:?}" DOCKET_HOME="$demo/archive"
  dk="$PWD/target/debug/docket"
  "$dk" discover --plugin-bin examples/plugins/docket-adapter-sample --plugin-name sample
  "$dk" collect --plugin-bin examples/plugins/docket-adapter-sample \
    --plugin-name sample --plugin-session sample-001
  printf 'Demo directory: %s\n' "$demo"
)
```

The sample advertises `sample-001`. The second command stages that session and prints its case ID. The example leaves the staged data in the printed directory.

## Explicit inputs

Choose the executable by path (for example `./my-adapter`) and repeat `--plugin-input FILE` for each selected session file. This works with `discover`, `sync` and `collect`. An adapter that expects two JSONL files could be invoked as follows.

```sh
docket sync --plugin-bin ./my-adapter --plugin-name my-tool \
  --plugin-input ./first.jsonl --plugin-input ./second.jsonl
```

The child receives `DOCKET_PLUGIN_INPUT_COUNT=2`, `DOCKET_PLUGIN_INPUT_0=./input-0` and `DOCKET_PLUGIN_INPUT_1=./input-1`. Read these paths relative to the initial working directory. The launcher passes no original filename, sibling directory or host working directory. All selected files are available to **every operation on this adapter**, including discovery. Use separate invocations to keep sets of files apart. A plugin can return anything it reads in its protocol output. Grant only data it may process and archive.

The [snapshot code](../crates/docket-pipeline/src/plugin/sandbox/snapshot.rs) accepts up to 16 regular inputs totaling at most 128 MiB. The executable has a separate 128 MiB limit. Discovery checks the caller's execute access. Staging checks the opened executable again. Linux uses `/proc/self/fd/0` in a trusted process. macOS checks the file descriptor and verifies the named file in a pinned working directory before asking the OS to evaluate access, including ACLs. An executable symlink is allowed only without input grants.

The launcher rejects directories, final input symlinks, multiply linked files, parent traversal in inputs, virtual device paths, protected vault paths (both `docket` and legacy `tracevault` paths, such as `~/.local/share/docket` and `~/.local/share/tracevault`) and the two case-insensitive filenames `raw.agekey` and `sanitized.agekey`. It checks the identity of protected files and directories as well as their paths. The CLI excludes configured bearer token files and secondary paths supplied for this sync from input grants. Other credential filenames are not automatically recognized. Keep secrets outside the system runtime.

The first operation makes private plaintext copies under the system temporary directory. Operations and clones on the same adapter reuse that snapshot. Create a new adapter to read updates. Rust callers can grant files with `PluginSandboxConfig::with_input_files` and add protected paths with `with_deny_read_paths`. Normal cleanup runs when the last clone drops. A machine crash or failure of the cleanup process can leave private copies behind. The boundary assumes a trusted OS, runtime installation and owner account.

## Execution requirements

- **macOS** uses [Seatbelt](../crates/docket-pipeline/src/plugin/sandbox/macos.sb) through `/usr/bin/sandbox-exec`. A fixed [system Perl launcher](../crates/docket-pipeline/src/plugin/sandbox/macos.pl) closes inherited descriptors. A watcher stops the active process group if the CLI disappears during execution. Runtime access covers system binaries, libraries and the Command Line Tools Python runtime. The system loader must open `/`, so the plugin can see top-level names. This does not grant access to the contents of those entries.
- **Linux** uses [bubblewrap, seccomp and Landlock](../crates/docket-pipeline/src/plugin/sandbox/linux.rs) through a fixed [system Perl launcher](../crates/docket-pipeline/src/plugin/sandbox/linux.pl) that closes inherited descriptors. It requires little-endian 64-bit x86 or ARM, a merged `/usr`, `/usr/bin/perl`, `/usr/bin/bwrap`, a `setpriv` supporting the required Landlock rules (including TCP), user and other namespaces, and a working executable `/tmp`. The launcher refuses nested mounts in the runtime trees and failed isolation probes. Only the staged files, `/usr/bin`, `/usr/lib` and optional `/usr/lib64` are bound read-only. Bubblewrap terminates the worker on parent death. Restrictive outer containers can prevent launch.
- **macOS and Linux cleanup** uses a [fixed helper](../crates/docket-pipeline/src/plugin/sandbox/cleanup.rs) with the system shell, `/bin/rm` and `/bin/rmdir`. It must signal readiness before copying starts. The helper owns one snapshot across calls and clones. When its private connection to the caller closes, it removes only generated names from its working directory and attempts to remove the empty directory. It never removes a directory tree recursively. This assumes other processes running as the same user do not race the final empty-directory removal.
- **Windows and other targets** refuse execution. Built-in adapters remain independent of the plugin launcher.

Standard input is empty. The launcher clears the parent environment and sets the runtime search path, locale, Python safety options and input variables. The OS policy denies network access, new child processes and writes to host files. Use a single-process plugin. Scripts must use an interpreter available in the runtime. An `exec` can replace the process. Commands that fork helpers or start worker threads may fail. Plugin arguments are passed as separate values, never interpolated into launcher code.

## `discover`

Write UTF-8 newline-delimited JSON (NDJSON) to stdout, one object per nonblank line. An empty stream means zero sessions; any malformed record fails the entire call.

```jsonl
{"native_id":"p1","title":"Check parser output","updated_at":"2026-12-03T08:55:02Z"}
{"native_id":"p2","title":"Review logging","cwd":null}
```

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `native_id` | `string` | Yes | Session identifier (`1–256` bytes from `[A-Za-z0-9._:@+-]`, not starting with `-` or `/`). Enforced in both `discover` and `load`. |
| `title` | `string` | Yes | Session title. |
| `cwd` | `string \| null` | No | Working directory path string or `null`. |
| `updated_at` | `string` | No | Defaults to `""` when omitted; must be a string (not `null`) when supplied. |

## `load <native_id>`

The adapter passes `<native_id>` as a single argument and enforces the strict `[A-Za-z0-9._:@+-]` allowlist (`1–256` bytes, no leading `-` or `/`) before spawning the executable.

Return one UTF-8 JSON object (compact or pretty-printed) whose `native_id` exactly equals that argument:

```json
{
  "native_id": "p1",
  "title": "Check parser output",
  "repo_id": "https://example.org/team/parser.git",
  "created_at": "2026-12-03T08:55:00Z",
  "updated_at": "2026-12-03T08:55:02Z",
  "events": [
    {
      "span_id": "s1",
      "ts": "2026-12-03T08:55:00Z",
      "actor": "user",
      "type": "message",
      "content": "Check the parser output."
    },
    {
      "span_id": "s2",
      "parent_span_id": "s1",
      "ts": "2026-12-03T08:55:02Z",
      "actor": "tool",
      "type": "tool_result",
      "tool_name": "parser",
      "exit_code": 0,
      "duration_ms": 32,
      "content": "Two records parsed."
    }
  ]
}
```

### Session fields

| Field | Type | Requirement | Default / behavior |
| --- | --- | --- | --- |
| `native_id` | `string` | Required | Must exactly equal the `<native_id>` argument. |
| `title` | `string` | Required | Session title. |
| `events` | `array<Event>` | Required | Array of event objects (empty array `[]` is accepted). |
| `created_at` | `string` | Optional, non-null | Defaults to `""`. |
| `updated_at` | `string` | Optional, non-null | Defaults to `""`. |
| `models` | `array<string>` | Optional, non-null | Defaults to `[]`. |
| `cwd` | `string \| null` | Optional, nullable | Working directory path. |
| `repo_id` | `string \| null` | Optional, nullable | Remote URL or SCP-style address (normalized below). |
| `branch` | `string \| null` | Optional, nullable | Git branch name. |
| `base_commit` | `string \| null` | Optional, nullable | Starting commit hash. |
| `final_commit` | `string \| null` | Optional, nullable | Ending commit hash. |
| `outcome` | `string \| null` | Optional, nullable | Missing or `null` becomes `"success"`. New cards distinguish the default from an explicit report. Neither grants an [RLVR reward](task-evidence.md). |
| `source_path` | `string \| null` | Optional, nullable | Missing or `null` becomes the executable path supplied to the adapter. |

> [!NOTE]
> - **Project policy lookup:** Set `cwd` to the session's actual working directory—Docket uses it to walk for a [project policy](privacy-and-data-rights.md) and enforce `exclude_paths`.
> - **UTC timestamps:** Emit consistent RFC 3339 UTC timestamps with uniform precision. The plugin decoder accepts timestamp strings without rejecting unknown layouts; event ordering parses RFC 3339 timestamps into UTC instants (sorting chronologically even across mixed fractional-second precisions or offsets), and a missing or malformed date prefix in `created_at` gives the case ID a `1970-01-01` prefix.

### Event fields

| Field | Type | Requirement | Allowed values / notes |
| --- | --- | --- | --- |
| `span_id` | `string` | Required | Span identifier within the session. |
| `ts` | `string` | Required | Event timestamp string (UTC, uniform precision). |
| `actor` | `string` | Required | [Fixed enum](../crates/docket-spec/src/trajectory.rs): `user`, `assistant`, `tool`, or `system`. |
| `type` | `string` | Required | [Fixed enum](../crates/docket-spec/src/trajectory.rs): `message`, `tool_call`, `tool_result`, `error`, or `compaction`. |
| `content` | `string` | Required | Event text content. |
| `parent_span_id` | `string \| null` | Optional, nullable | Parent span identifier. |
| `tool_name` | `string \| null` | Optional, nullable | Invoked tool name. |
| `exit_code` | `i32 \| null` | Optional, nullable | Signed 32-bit integer. |
| `tokens` | `u64 \| null` | Optional, nullable | Unsigned 64-bit integer. |
| `duration_ms` | `u64 \| null` | Optional, nullable | Unsigned 64-bit integer. |
| `reasoning` | `string \| null` | Optional, nullable | Model reasoning text. |

The adapter sets `source` from the plugin name. The packager assigns case and sequence information and handles path exclusions, redaction, and blob references.

## Repository identifiers and raw artifacts

### `repo_id` normalization

The adapter [normalizes](../crates/docket-pipeline/src/repo_id.rs) `repo_id` from a remote URL or an SCP-style address. It trims surrounding whitespace and discards empty values or any value containing internal whitespace or control characters.

- **URLs** (such as `https://example.org/team/parser.git`) must include a host. The parser strips userinfo, rejects residual `@` characters, drops ports, queries, and fragments, and keeps the host plus trimmed path without a trailing `.git` (an empty path yields the host alone).
- **SCP-style addresses** (`git@example.org:team/parser.git` and `example.org:team/parser.git`) both normalize to `example.org/team/parser`, matching the URL above. Hosts allow ASCII letters, digits, dots, and hyphens; the path must be nonempty and cannot contain whitespace, `@`, `?`, or `#`.
- **Unrecognized values** (including bare `example.org/team/parser`) yield no repository ID, and the session still loads.

### Raw artifact retention

> [!IMPORTANT]
> The typed decoder ignores unknown JSON fields, but Docket keeps the **entire original `load` response** in the raw artifact—including unknown fields and any credentials present before normalization.

| Property | Value / rule |
| --- | --- |
| **Storage kind** | `plugin_export` |
| **Artifact ID** | `<name>:<native_id>` |
| **Staged filename** | `<name>_<safe-id>.json` |
| **ID sanitizer** | [`safe_id_part`](../crates/docket-pipeline/src/hash.rs): keeps ASCII letters, digits, dots, underscores, and hyphens; replaces runs of other characters with `_`; trims leading/trailing `_`; keeps at most 96 characters; falls back to `thread` if empty. |

## Process limits and failures

| Constraint | Limit / default | Behavior |
| --- | --- | --- |
| **stdout** | `32 MiB` per invocation | Hard cap across the entire response. Exceeding it terminates the plugin and fails the call, including for multi-line `discover` output. |
| **stderr** | No retained bytes | The adapter drains and discards diagnostics. The library and CLI report a safe error category for invalid output or a nonzero exit. Never put secrets in either stream. |
| **Timeout** | 30 seconds per operation | The deadline starts before preparation and covers both pipes and process exit. Blocking filesystem preparation and cleanup can extend elapsed time. Rust callers can use `PluginAdapter::with_timeout`. |

On failure with a live process, the adapter sends `SIGTERM` to the private Unix process group. After up to 100 ms of grace it sends `SIGKILL`, reaps the direct child and bounds the wait for pipe readers. Isolation setup failures never trigger a retry with fewer restrictions. A refused input or unavailable sandbox is distinct from a malformed plugin response.
