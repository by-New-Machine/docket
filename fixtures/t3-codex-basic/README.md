# Synthetic T3 and Codex session

Use the [README walkthrough](../../README.md#try-a-synthetic-session) to create one searchable case without access to a real client account. The fixture intentionally contains fake credentials to exercise redaction. Its session, repository and model are synthetic. The recorded working directories are empty so discovery and collection do not consult a real project's Git metadata or `.archive-policy.toml`.

## What the inputs exercise

- `inputs/t3/statev2.sqlite` contains the completed thread `t3:fixture-0001`. Its native thread reference links to a Codex session. An event contains a TLS failure and a synthetic key.
- `inputs/codex/state_5.sqlite` contains metadata for a compressed rollout under `inputs/codex/archived_sessions/`. The repository URL has fake credentials. A tool output larger than 8 KiB contains another credential that must be masked before the output is moved to a blob.

## Expected result

The [adapter suite](../../crates/docket-adapters/tests/adapters_suite.rs) checks that neither source provides a working directory and compares the staged case to the files under `expected/`. The [CLI walkthrough test](../../crates/docket-bin/tests/documentation/mod.rs) uses the same inputs.

| Check | Expected value |
| --- | --- |
| Identity | `2026-12-03_t3_c7407531`, revision 1 in an empty archive, `exact` link |
| Contents | Two source artifacts, seven events, two tool invocations and one separate sanitized blob |
| Interpretation | The source reports `success`. Event 3 records an error. The card contains no recognized check attempts. Neither fact supplies an independent verdict. |
| Redaction | One `OPENAI_KEY` and one `URL_CRED` replacement. The normalized repository ID is `github.com/acme/demo-repo`. |
| Archive | Five files verified. `expected/manifest.json` is a portable comparison fixture marked `0.1`. Use the [current manifest schema](../../spec/schemas/case-manifest.schema.json) for new integrations. |

The expected card reflects the current collector. Recollecting with a different build can produce different derived fields. An upgrade does not rewrite old cards.
