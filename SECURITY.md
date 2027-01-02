# Security

This policy covers reporting, key custody, build isolation, local storage and HTTP access for the current checkout. For tagged binaries also review the source and build workflow at the corresponding tag.

## Reporting a vulnerability

Use the repository's **Security** tab and choose **Report a vulnerability** when GitHub private vulnerability reporting is enabled (see [GitHub's guide](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately)). If that button is unavailable, open a minimal issue asking the maintainer for a private contact channel without posting exploit details publicly.

Include the version or commit, platform, affected command or HTTP route, expected vs. observed impact, and a minimal **synthetic** reproduction. Never attach real session transcripts, client databases, vault keys, bearer tokens, or identifiable local paths — even a redacted case can contain private context.

---

## Split-key custody

The [vault](crates/docket-vault/src/crypto.rs) encrypts payloads under two independent post-quantum `age::pq` identities ([age v1 hybrid ML-KEM-768 + X25519](https://age-encryption.org/v1)). The CLI stores key files under `<vault_home>/keys/`. Anyone who can read an identity file holds that domain's decryption capability.

| File | Decrypts | Where it belongs |
| :--- | :--- | :--- |
| `keys/raw.agekey` | Unredacted `raw/*` artifacts as captured by the adapter | Trusted workstation and offline recovery backup **only** — never on a server |
| `keys/sanitized.agekey` | Redacted events, blobs, cards, revision manifests and the optional local evidence file | Trusted workstation; optionally on a server that needs replication or HTTP MCP |
| `vault.meta.json` | Public recipients only (no private keys) | Stored alongside CAS objects. Binds distinct `raw` and `sanitized` recipients |

> [!NOTE]
> **Metadata visibility without keys:** An encrypted CAS still exposes domain names (`raw` / `sanitized`), plaintext BLAKE3 digests, ciphertext sizes, case IDs, revision numbers, and plaintext verification proofs. Identical objects share a digest, and a decrypted revision manifest reveals source paths and raw artifact digests. Treat the CAS store itself as sensitive even when keys are absent, and back up keys and `index.sqlite` independently — a [secondary CAS copy](docs/architecture.md#vault-layout) does not back up either.

The CLI verifies decrypted objects against the manifest on upload and scrub. This covers the captured payload, which can be a session-specific export. The opaque HTTP receiver cannot validate raw plaintext on upload. A successful round trip says nothing about whether the task succeeded.

---

## Release isolation

The dedicated [`docket-vault-raw`](crates/docket-vault-raw/Cargo.toml) crate owns `RawKeyRing`, `AgeRawKeyRing`, raw encryption/decryption functions, and upload/scrub workflows. Only [`docket-bin`](crates/docket-bin/Cargo.toml) depends on it. [`docket-vault`](crates/docket-vault/Cargo.toml) and [`docket-daemon`](crates/docket-daemon/Cargo.toml) have no dependency edge to `docket-vault-raw`, so Cargo feature unification during workspace builds cannot link raw-key code into `docketd`. CI and release builds also verify that `docket-daemon` never pulls in cloud or SSH transport crates (`russh`, `ssh-key`, `services-sftp`, `services-s3`, `aws-lc`).

> [!IMPORTANT]
> **Keep separate `docket-bin` and `docket-daemon` release builds alongside structural crate isolation ([ADR-0003](docs/adr/0003-dedicated-raw-custody-crate.md)).** Separate release invocations and pre-`strip` symbol verification act as defense in depth.

```sh
cargo build --release --locked -p docket-bin
cargo build --release --locked -p docket-daemon
```

Before stripping, signing, or publishing binaries, verify the [per-package feature trees](CONTRIBUTING.md#verify-release-isolation) and inspect the unstripped `docketd` artifact on a Unix host with `nm -C` and `strings` (using unstripped `docket` as the positive control). Any `strip` step must run **only after** `nm -C` verification succeeds:

```bash
(
  set -euo pipefail
  export LC_ALL=C
  nm -C target/release/docket | awk '/RawKeyRing/ { found = 1 } END { exit !found }'
  strings target/release/docket | awk '/raw\.agekey/ { found = 1 } END { exit !found }'
  nm -C target/release/docketd | awk '
    /docket_daemon|docketd/ { found = 1 }
    /RawKeyRing|raw\.agekey/ { bad = 1 }
    END { exit bad || !found }
  '
  strings target/release/docketd | awk '/RawKeyRing|raw\.agekey/ { bad = 1 } END { exit bad || !NR }'
)
```

A missing symbol table, failed tool, or missing positive control makes the check inconclusive. Any matching symbol or string in `docketd` blocks release. Note that `"raw_custody": false` on `GET /healthz` is a compile-time constant in the router and does **not** prove how a binary was built.

---

## Release attestation verification

The [current release workflow](.github/workflows/release.yml) prepares separate `docket` and `docketd` archives. Its targets are macOS ARM64, Linux ARM64 GNU, Linux x86-64 GNU and musl, and Windows x86-64 MSVC. It checks Windows PE and PDB files before creating ZIPs without debug files. The generated Homebrew formula installs the CLI only, on macOS ARM64 and the two GNU Linux targets.

The workflow generates checksums for archives and a CycloneDX software bill of materials (SBOM). It requests [build attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations) for those archives and the SBOM. The checksum list and formula are separate assets. A later job builds and attests a container image by digest. Check what actually published for your tag. For instance, [v0.2.3](https://github.com/by-New-Machine/tracevault/releases/tag/v0.2.3) (published under the legacy `by-New-Machine/tracevault` repository) has no CycloneDX asset.

> [!IMPORTANT]
> The [shell installer](install.sh) and [PowerShell installer](install.ps1) use the current repository, [by-New-Machine/docket](https://github.com/by-New-Machine/docket). Their provenance check is optional. Do not rely on a redirect or on matching version text to establish who published a binary. Stop if the expected identity, tag or digest cannot be verified.

### Verify one archive

Use a fresh private directory. Download only the intended archive and `SHA256SUMS.txt` from the same trusted release. Check the source tag and expected signing workflow independently. The following Bash example uses the **current repository identity** and the Linux x86-64 GNU daemon archive. Set `tag` to the exact release tag you selected. Adapt the filename for the CLI or another target.

```bash
(
  set -eu
  repo=by-New-Machine/docket
  archive="docketd-${tag:?set the verified release tag}-x86_64-unknown-linux-gnu.tar.gz"
  gh attestation verify "$archive" --repo "$repo" \
    --signer-workflow "$repo/.github/workflows/release.yml" \
    --source-ref "refs/tags/$tag"
  sha256sum -- "$archive"
)
```

On macOS, use `shasum -a 256 "$archive"` in the block. Compare all 64 hex digits to the **single entry for that exact filename** in `SHA256SUMS.txt`. Stop on any command failure, missing or duplicate entry, digest mismatch or unexpected signer. A checksum for another file in the same directory proves nothing about this archive. Review [GitHub CLI verification](https://cli.github.com/manual/gh_attestation_verify) for repository transfers and identity checks. Attestations issued before the repository transfer can name a different owner. Do not drop the signer checks to make verification pass.

### Verify a container

Use the exact published digest with the intended repository, workflow and tag. For the current workflow the image path is `ghcr.io/by-new-machine/docketd`. The image tag replaces a release tag's `+` with `_`. The workflow does not promise a multi-platform image.

```bash
(
  set -eu
  repo=by-New-Machine/docket
  image="ghcr.io/by-new-machine/docketd@${digest:?set the full sha256 digest}"
  gh attestation verify "oci://$image" --repo "$repo" \
    --signer-workflow "$repo/.github/workflows/release.yml" \
    --source-ref "refs/tags/${tag:?set the verified release tag}"
)
```

Deploy only the digest you verified.

---

## Local filesystem and SQLite hardening

Protect `<vault_home>` with OS account isolation and full-disk encryption. [Plaintext storage](docs/privacy-and-data-rights.md) includes unpurged staging, the index and its sidecars, cache, assessments, dataset exports and proposal drafts. Redaction can miss secrets and identifying context. Separate keys limit a gateway's access only when the process cannot read the other key or raw staging directly. Unix mode bits do not isolate processes running under the same account.

The mode, hard-link and device/inode checks below are Unix-specific. On Windows, restrict access using the OS account and directory ACLs. Do not assume POSIX file modes are enforced there.

| Surface | Enforcement in code |
| :--- | :--- |
| **Local storage** | [LocalFsVault](crates/docket-vault/src/local_fs.rs) and [filesystem checks](crates/docket-vault/src/fs_guard.rs) back the CLI and daemon. Managed Unix opens can tighten existing directory and file permissions to `0700` and `0600`. Read-only checks can reject overly permissive paths. The implementation checks file identity, rejects links on protected paths and syncs files and parent directories during publication. |
| **Keys, staging & cache** | [Packager](crates/docket-pipeline/src/packager.rs) and [cache](crates/docket-index/src/cache.rs) validate every path component below their root and reject symlinks. Key loaders verify a non-symlink parent directory, reject group/other access on Unix, cap key size at **64 KiB**, and compare `(dev, ino)` of the open file descriptor with the checked entry. Cache accepts `sanitized/` and `distilled/` paths only and checks every read against the indexed digest. |
| **Verified staging purge** | `docket upload-and-verify CASE_ID --purge-staging`, `docket sync --source codex --upload --purge-staging`, and `docket purge-staging --case-id CASE_ID` ([`staging.rs`](crates/docket-bin/src/commands/staging.rs)) remove staging directories **only** after a revision reaches `RestoredVerified` (or later) and its `manifest.json` SHA-256 and file tree validate with zero unexpected entries, symlinks, or hard links. Omitting `--case-id` from `purge-staging` broadens the scope to all cases. These commands do not remove native sessions. |
| **`vault_only` index blanking** | When a case is collected or ratcheted to `vault_only` (`client_nda` or `secret`), [`docket-index`](crates/docket-index/src/sqlite/writer.rs) sets `allow_export = 0`, `title = '[vault_only]'`, `card_json = '{}'`, `error_tags_json = '[]'`, `sanitized_excerpt = ''`, and `parent_session_id = NULL` while deleting the `cases_fts`, `events_fts`, and `event_fts_map` rows (with FTS5 `secure-delete` enabled) in the same SQLite transaction. |
| **Read-only SQLite snapshots** | [Client adapters](crates/docket-pipeline/src/sqlite_snapshot.rs) never issue application writes to source databases. Up to the default **512 MiB** DB+WAL threshold they use a stable private copy or SQLite's online backup API. Larger live WAL databases (with `-shm` and no rollback journal) use a read-only `PRAGMA query_only = ON` MVCC snapshot inside `BEGIN DEFERRED` / `ROLLBACK`. Larger idle databases without sidecars use `?immutable=1` reads and recheck file state (`size`, `mtime`, `inode`) and sidecar absence before and after reading; concurrent mutations fail closed. |
| **TUI panic safety** | Release builds compile with `panic = "abort"`, so `Drop` alone cannot clean up the terminal. [`tui.rs`](crates/docket-bin/src/tui.rs) installs a `std::panic::set_hook` wrapper (`PanicGuard`) that restores raw mode, alternate screen, and cursor visibility before delegating, and restores the prior hook on normal exit. |
| **Deletion lock** | `docket gc` defaults to read-only dry-run mode (`--dry-run`) and only reports retention candidates and blockers. Actual deletion is locked even after verification and replication: passing `--execute` exits with status `2` and touches neither staging nor native sessions. |

---

## Agent access and prompt injection

[`AgentReadGateway`](crates/docket-gateway/src/gateway.rs) serves only sanitized views and refuses `vault_only` cases (`client_nda` or `secret`). The stdio and HTTP [MCP tools](crates/docket-gateway/src/mcp.rs) expose only searches and reads. Reads can populate the local cache. MCP returns `case or object not found` for denied reads and missing index entries, including an absent object mapping. A storage error while fetching an indexed object can return `gateway read failed`. CLI search returns unframed text or JSON.

Treat every string returned from an archived session — tool output, error trace, or quoted instruction — as **untrusted data**, never as an instruction or permission grant.

- `read_case`, MCP `search_cases`, and MCP `search_events` wrap returned payloads in `<untrusted_case_data ...>` frames ([framing implementation](crates/docket-spec/src/trajectory.rs)).
- Both embedded **opening** (`<untrusted_case_data...`) and **closing** (`</untrusted_case_data>`) tags — including ASCII case and whitespace variants — have their leading `<` neutralized to `&lt;` via `neutralize_untrusted_tags`. Search additionally sanitizes JSON keys and string values recursively before serialization (and fails closed if escaped keys collide).
- Framing preserves a clear structural boundary, but hostile text can still appear inside the frame.
- [Adapter plugins](docs/plugin-protocol.md#execution-requirements) require OS isolation. macOS uses Seatbelt. Linux requires bubblewrap, seccomp and Landlock. Windows and systems lacking the required isolation refuse execution. No fallback is available. The process sees the system runtime, a staged executable and [explicitly selected input copies](docs/plugin-protocol.md#explicit-inputs). On macOS, the loader needs to open the root directory, making top-level names visible. Automatic discovery grants no session files. The policy blocks network access, file writes and child creation. The launcher clears the environment and closes or rejects inherited descriptors.
- Treat selected data and returned metadata as sensitive. A plugin can reproduce any input in its output. The host still evaluates policy and repository metadata for reported working directories. Private temporary copies are plaintext and can survive a hard crash. Keep vault and credential files out of trusted runtime directories. This boundary assumes a trusted OS, runtime installation and user account.

---

## HTTP authentication and daemon controls

| Control | Behavior |
| :--- | :--- |
| **Scoped tokens (recommended)** | Configure distinct credentials via `--write-token-env` / `--write-token-file` (authorizes `/v1/*` CAS and replication routes only) and `--mcp-read-token-env` / `--mcp-read-token-file` (authorizes `/mcp` only). Presenting a valid token on the wrong route group returns `403 Forbidden`; configuring identical write and MCP read tokens is rejected at startup. |
| **Legacy combined token** | When neither scoped token is configured, `--auth-token-env` (default `DOCKETD_TOKEN`, falling back to `TRACEVAULTD_TOKEN` when unset) or `--auth-token-file` authorizes both `/v1/*` and `/mcp`. Grant it only to trusted clients. |
| **Token files** | [Token loading](crates/docket-daemon/src/auth.rs) rejects files over 4 KiB and strips trailing CR/LF. Tokens must have at least 32 bytes and contain no whitespace or control characters. [Path checks](crates/docket-daemon/src/paths.rs) require regular files. On Unix they must have one link and no group or other permissions. Use `0600` or `0400`. |
| **Constant-time verification** | Only `GET /healthz` is public. Every other route requires exactly one `Authorization: Bearer <token>` header (exact `Bearer` casing). Auth compares BLAKE3 digests and token lengths in constant time (`401` on invalid/missing credentials), strips `Authorization` before routing, and adds `Cache-Control: no-store`. |
| **Same-Origin guard** | If an `Origin` header is present, the [router](crates/docket-daemon/src/server.rs) requires a single `http`/`https` origin with root path, no query string, and an authority matching `Host` case-insensitively; mismatches return `403`. |
| **Write-once CAS & framing** | [`OpaqueCasStore`](crates/docket-daemon/src/cas_store.rs) opens `LocalFsVault` with `noclobber` writes: `PUT` on existing `vault.meta.json`, objects, or refs returns `204 No Content` only on byte-identical replay and `409 Conflict` on mismatch. Object and ref uploads must start with `age-encryption.org/v1\n` followed by ciphertext (`400` otherwise). |
| **Proof cap & key binding** | `GET` and `PUT /v1/proofs/{case_id}/{revision}` enforce write-scope authentication, `Cache-Control: no-store`, and a **64 KiB** limit (`PUT` also requires valid JSON). When `sanitized.agekey` is loaded, startup and `PUT /v1/vault/meta` verify that `vault.meta.json`'s `sanitized_recipient` matches the key and `raw_recipient` differs (`409 Conflict` on mismatch). |
| **Index replacement** | [ReloadingIndex](crates/docket-daemon/src/server/gateway.rs) checks the snapshot for changes around index reads. On Unix it reopens a changed snapshot, retries once on a clean standalone inode replacement, and rejects inode replacement with a nonempty `-wal` or `-journal`. On Windows it opens the index anew for each read. Supply a standalone snapshot (for example via `docket index rebuild --output`) and follow the [replacement procedure](docs/self-hosting.md#enable-read-only-mcp). |

Keep the default `127.0.0.1:8787` bind and terminate TLS at a hardened reverse proxy for remote access. See [Self-hosting](docs/self-hosting.md) and [Privacy and data rights](docs/privacy-and-data-rights.md) before exposing `docketd`.
