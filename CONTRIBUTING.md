# Contributing to Docket

This guide covers contributor policy, Rust coding standards, local verification gates, and release-isolation checks for changes to Docket. All participants are expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

> [!IMPORTANT]
> **Human contributors only.** Using LLMs and coding agents as development tools is completely welcome, but only human contributors may appear as commit authors, co-authors, reviewers, or pull request submitters. Do not add AI or LLM `Co-Authored-By:` trailers or bot accounts to commits — you are personally responsible for understanding, testing, and standing behind every change you submit.

Before making changes, read the [architecture guide](docs/architecture.md) and reproduce behavior against the [synthetic T3 + Codex fixture](fixtures/t3-codex-basic/README.md). For security bugs, follow the [private reporting process](SECURITY.md#reporting-a-vulnerability) instead of opening a public issue.

---

## Issue and PR workflow

Small bug fixes, documentation typos, and mechanical cleanup can go straight to a pull request. Non-trivial changes — new features, coding-agent adapters, schema or export changes, and anything touching key custody, redaction, or policy enforcement — follow a two-stage workflow:

1. **`ready-to-spec`:** Open an issue using the matching form under [`.github/ISSUE_TEMPLATE/`](.github/ISSUE_TEMPLATE/). Maintainers align on scope, threat model, storage/privacy implications, and compatibility constraints before implementation starts.
2. **`ready-to-implement`:** Once the design and acceptance criteria are agreed, maintainers mark the issue `ready-to-implement`. Open pull requests against accepted specs rather than jumping straight to large unreviewed diffs.

### AI-assisted contributions

You may use LLMs or coding agents as local development tools, subject to these rules:

- **Human accountability:** Only humans may appear as commit authors, co-authors, reviewers, or PR submitters. Do not add AI `Co-Authored-By:` trailers or bot accounts.
- **Explainable diffs:** You must understand and be able to explain every changed line, invariant, and trade-off during review.
- **Synthetic fixtures only:** Tests, logs, screenshots, and PR descriptions must contain only synthetic, non-identifying inputs (assemble synthetic secret patterns with `concat!`).
- **No unverified drive-by LLM PRs:** Reproduce the problem, run the checks in [Verify the workspace](#verify-the-workspace), and review your own diff before submitting. Unverified, bulk-generated pull requests will be closed without review.

## Community data and no-training guarantee

Public issues, pull requests, and discussions in this repository are **never** scraped into Docket training corpora or evaluation datasets. Even so, contributors must never paste real session transcripts, client databases, vault keys, bearer tokens, API keys, private exports, or identifying local paths into public issues, pull requests, or discussions.

---

## Prerequisites

- **Rust 1.101 or newer** (Edition 2024; CI tests MSRV `1.101.0` and the pinned toolchain), Cargo, `rustfmt`, Clippy, and a native C toolchain / linker.
- For feature and binary isolation checks on Unix: Bash, `awk`, `nm`, and `strings`.
- Optional local assurance tools used on security-sensitive changes: [`cargo-deny`](https://embarkstudios.github.io/cargo-deny/), [`kani-verifier`](https://model-checking.github.io/kani/), [`cargo-mutants`](https://mutants.rs/), and [`cargo-insta`](https://insta.rs/).
- The [workspace manifest](Cargo.toml) commits [`Cargo.lock`](Cargo.lock) — pass `--locked` on checks and builds.

Always test manually against a fresh temporary `DOCKET_HOME` and synthetic inputs. Never commit real transcripts, client databases, key files, bearer tokens, exports, or identifying local paths in fixtures, screenshots, logs, or pull requests.

---

## Rust conventions

| Rule | Expectation |
| :--- | :--- |
| **Memory safety** | `0 unsafe` across the entire workspace (`unsafe_code = "forbid"` in [`Cargo.toml`](Cargo.toml) and checked in CI hygiene). |
| **Strict lints** | Workspace enables `clippy::pedantic` and warns on missing `Debug`; CI runs with `-D warnings`. |
| **No lint suppressions** | `0` `#[allow(...)]` or `#[expect(...)]` attributes anywhere in source or tests (enforced by CI hygiene) — fix the underlying issue instead. |
| **No panics in code or tests** | `0` `.unwrap()`, `.expect()`, `panic!`, or `dbg!` (`unwrap_used`, `expect_used`, `panic`, and `dbg_macro` are denied at the workspace level). Propagate errors with actionable context and never echo secrets or private input. |
| **File size cap** | Keep every Rust source file under `crates/*/src/` at `<= 1000` lines (enforced by CI hygiene). Split modules cleanly along responsibilities. |
| **Purposeful comments only** | Concise `///` doc comments on public items and brief `//` comments explaining non-obvious security invariants or design constraints are welcome; omit filler or line-by-line narration. |
| **Deterministic tests** | Cover failure paths cleanly without flaky timing assumptions or real user state. Assemble synthetic secret patterns with `concat!` so CI hygiene and static secret scanners stay clean. |
| **Raw-custody isolation** | Keep raw key operations in the dedicated [`docket-vault-raw`](crates/docket-vault-raw/Cargo.toml) crate. Only `docket-bin` depends on it; `docket-vault`, `docket-daemon`, and agent-facing crates use `SanitizedVaultReader`. |

---

## Verify the workspace

Run [`./scripts/check`](scripts/check) from the repository root before a pull request. It uses Bash, Python 3.11 or newer (for `tomllib`), Ruby, Git and the Rust toolchain. It prefers nextest, checks doctests and Markdown links, and reports unavailable optional tools. Check the log for skips. DuckDB, when installed, independently reads the synthetic Parquet export. The [CI workflow](.github/workflows/ci.yml) selects jobs by changed paths. A docs-only pull request can skip Rust tests.

For deep local assurance, `./scripts/check --deep` adds available checks such as mutation testing, coverage and a container smoke test. Review the script before running it. Some steps need network access and a local container engine.

To reproduce the core Rust steps individually, use the commands below. Workspace checks and tests cover `docket-vault-raw` directly alongside all other crates.

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo run --locked -p docket-spec --bin emit-schemas -- --check
cargo test --locked --workspace
cargo test --locked --workspace --doc
```

### Verify user documentation

Use the help text from a standalone build of the CLI in this checkout. Matching version strings alone do not prove that two binaries expose the same commands. Keep release history in the [changelog](CHANGELOG.md), user procedures in the [data guide](docs/working-with-data.md), policy in [privacy and data rights](docs/privacy-and-data-rights.md) and proposals in the [roadmap](docs/roadmap.md).

```sh
cargo test --locked -p docket-bin --test cli_suite -- documentation:: skills::skills_get
```

The [documentation tests](crates/docket-bin/tests/documentation/mod.rs) compare the guide's source and export tables to CLI choices. They run fixed arguments from the test on the [synthetic session](fixtures/t3-codex-basic/README.md) and compare the command sequence with the README. No shell code is executed from Markdown. The [skill test](crates/docket-bin/tests/skills/mod.rs) checks the embedded agent guide. Rehearse the [whole shell example](README.md#try-a-synthetic-session) separately after changes to quoting, paths or setup. Check that selecting a new vault never silently redirects a test to real client inputs.

### Supply-chain, formal verification, mutation, and snapshot checks

Run these additional checks locally whenever you touch dependencies, `docket-spec`, redaction/gateway logic, or formatted CLI/TUI/export/proposal output:

```sh
# Advisories, bans, licenses, and sources (configured in deny.toml)
cargo deny --locked --all-features check advisories bans licenses sources

# Formal verification of classification ratchet, export veto, and GC transition invariants
cargo kani -p docket-spec

# Mutation testing on core policy, redaction, and gateway crates
cargo mutants -p docket-spec -p docket-redact -p docket-gateway
```

### Snapshot testing (`insta`)

CLI help, terminal views, dataset exports and proposals have [Insta](https://insta.rs/docs/advanced/) snapshots under `crates/*/tests/snapshots/`. The project script sets `INSTA_UPDATE=no`. Bare `cargo test` can behave differently. To review an intentional change, generate pending snapshots, inspect the diff and accept only the changes you intended.

```sh
INSTA_UPDATE=new cargo test --locked --workspace
cargo insta review
```

Rerun the affected tests with `INSTA_UPDATE=no` after review.

### Updating JSON Schemas

[`emit-schemas`](crates/docket-spec/src/bin/emit_schemas.rs) verifies that committed schemas match the Rust types in `docket-spec`:

- [`spec/schemas/case-manifest.schema.json`](spec/schemas/case-manifest.schema.json)
- [`spec/schemas/case-card.schema.json`](spec/schemas/case-card.schema.json)
- [`spec/schemas/event-span.schema.json`](spec/schemas/event-span.schema.json)
- [`spec/schemas/archive-policy.schema.json`](spec/schemas/archive-policy.schema.json)

When making an intentional schema change, regenerate them, review the diff, and re-run the full verification suite:

```sh
cargo run --locked -p docket-spec --bin emit-schemas
```

---

## Verify release isolation

Check that none of the five non-raw crates depend on `docket-vault-raw` (or legacy `raw-custody`), and that `docket-daemon` never pulls in cloud or SSH transport crates (every invocation must print a non-empty tree with zero forbidden matches):

```bash
(
  set -euo pipefail
  for package in docket-vault docket-gateway docket-export docket-improve docket-daemon; do
    echo "Checking $package"
    cargo tree --locked -p "$package" -e features -f '{p} {f}' |
      awk -v package="$package" '
        /docket-vault-raw|raw-custody/ { print; bad = 1 }
        package == "docket-daemon" && /russh|ssh-key|services-sftp|services-s3|aws-lc/ { print; bad = 1 }
        END { exit bad || !NR }
      '
  done
)
```

> [!IMPORTANT]
> **Raw custody is isolated structurally via `docket-vault-raw`, and release packaging keeps separate `docket-bin` and `docket-daemon` builds as defense in depth.** Only `docket-bin` depends on `docket-vault-raw`, so Cargo feature unification cannot link raw-key code into `docketd`. Release workflows ([`.github/workflows/release.yml`](.github/workflows/release.yml)) still build each binary separately and run unstripped symbol checks.

```sh
cargo build --release --locked -p docket-bin
cargo build --release --locked -p docket-daemon
```

Then run the [`nm -C` and `strings` checks](SECURITY.md#release-isolation) on the unstripped `target/release/docketd` binary before any `strip` step — a dependency tree check alone cannot verify what was compiled into a binary artifact.

---

## Pull request checklist

- [ ] Describe a reproducible input, expected result, and observed behavior.
- [ ] Add focused regression tests (and review any `insta` snapshot diffs) for behavior changes, noting platform limits.
- [ ] Run `./scripts/check` and record any skipped checks. Include the documentation tests when changing commands, examples or the bundled guide.
- [ ] Run `cargo kani -p docket-spec` and/or `cargo mutants -p docket-spec -p docket-redact -p docket-gateway` when modifying policy, state transitions, redaction, or gateway code.
- [ ] Verify `0 unsafe`, `0 #[allow]`/`#[expect]`, `0` `.unwrap()`/`.expect()`/`panic!`/`dbg!`, and `<= 1000` LOC per source file under `crates/*/src/`.
- [ ] Verify all five non-raw dependency trees (`docket-vault`, `docket-gateway`, `docket-export`, `docket-improve`, `docket-daemon`) and inspect the unstripped `docketd` binary.
- [ ] Confirm fixtures, tests, and diagnostics contain only synthetic, non-identifying data (assemble synthetic token patterns with `concat!`).
- [ ] Update affected docs, JSON schemas, and [`CHANGELOG.md`](CHANGELOG.md).
- [ ] Call out compatibility, migration, key-custody, or [data-rights](docs/privacy-and-data-rights.md) impacts.
