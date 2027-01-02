# Self-hosting `docketd`

Use `docketd` to store encrypted objects away from your workstation. The workstation still collects, redacts, indexes and verifies the data. A receiver does not discover sessions or maintain a search index for you.

These Linux instructions assume Bash with tracing disabled, a trusted checkout matching the daemon, a new dedicated data directory and administrator access. The service and storage commands change the host. For a local-only archive, use the [CLI guide](working-with-data.md) instead.

> [!WARNING]
> **Keep raw keys and workstation state off the server. Use scoped bearer tokens.**
>
> - **Never copy or mount `raw.agekey` on the server.** Keep it on the ingest workstation and in offline recovery storage. Never share the workstation's home directory, `keys/` directory, or plaintext staging area with a server, container, or build context—use a dedicated server data directory and a trusted local builder.
> - **Treat the server store as sensitive.** The receiver stores both `raw` and `sanitized` ciphertext; a sanitized key unlocks manifests and sanitized content, so protect the index, cache, and backups accordingly.
> - **Use scoped tokens whenever you enable `/mcp`.** Pass distinct `--write-token-file` (for `/v1/*` CAS uploads and replication) and `--mcp-read-token-file` (for read-only `/mcp` tools; returns `403` on `/v1/*`). The legacy single `--auth-token-env` / `--auth-token-file` authorizes **all** protected routes, so keep it away from untrusted agents and restrict access to the host, Docker socket, and reverse proxy.

## Deployment modes

Start with a keyless receiver on loopback. Add `sanitized.agekey` only when you need [replication](#replicate-a-revision) or [read-only MCP](#enable-read-only-mcp); the two optional modes can be enabled independently or together.

| Mode | Required files on server | Active routes | `/healthz` flags |
| --- | --- | --- | --- |
| **Keyless CAS receiver** (default) | Primary CAS store (`vault/`) and write token file (`write_token`) or legacy env file | `GET /healthz`; write-authenticated `/v1/vault/meta`, `/v1/objects/{domain}/{digest}`, `/v1/refs`, `/v1/refs/{case_id}/{revision}`, `/v1/proofs/{case_id}/{revision}` | `"ok": true`, `"raw_custody": false`, `"secondary_configured": false`, `"mcp_enabled": false` |
| **Receiver with replication** ([setup](#replicate-a-revision)) | Above + `keys/sanitized.agekey` (`0600`) + distinct secondary directory (`0700`); no index needed | Above + write-authenticated `POST /v1/replicate/{case_id}/{revision}` | `"secondary_configured": true` |
| **Receiver with HTTP MCP** ([setup](#enable-read-only-mcp)) | Keyless receiver setup plus `keys/sanitized.agekey` (`0600`) + `index.sqlite` snapshot (`0600`) + MCP read token (`mcp_read_token`) or legacy token | Receiver routes plus MCP-authenticated Streamable HTTP at `/mcp` | `"mcp_enabled": true` |

## Create scoped tokens

On the server, generate a different 32-byte random value per scope and encode it as 64 hex characters. The [token reader](../crates/docket-daemon/src/auth.rs) strips trailing line endings from files, requires at least 32 bytes per token, rejects whitespace and control characters and caps a file at 4,096 bytes. On Unix use a regular file with one link and no group or other permissions. Keep credentials outside the checkout. The commands below refuse to overwrite existing files.

The examples below use two scoped token files. For a receiver without MCP credentials, create only `write_token` and omit the read token wherever specified below.

```bash
sudo install -d -o root -g root -m 0700 /etc/docket
sudo sh -ec '
  umask 077
  set -C
  openssl rand -hex 32 > /etc/docket/write_token
  chmod 0400 /etc/docket/write_token
'
```

When configuring the MCP read scope, also create its independent credential.

```bash
sudo sh -ec '
  umask 077
  set -C
  openssl rand -hex 32 > /etc/docket/mcp_read_token
  chmod 0400 /etc/docket/mcp_read_token
'
```

- For **Docker Compose** on a rootful Linux engine without user namespace remapping, set the owner of the selected files to UID and GID `10001`. For just the write token run `sudo chown 10001:10001 /etc/docket/write_token`. For both tokens run `sudo chown 10001:10001 /etc/docket/write_token /etc/docket/mcp_read_token`. Compose mounts the file-backed [secrets](https://docs.docker.com/compose/how-tos/use-secrets/) in `/run/secrets/`. Check the effective UID mapping on other setups.
- For **systemd**, keep the files root-owned (`0400`) and deliver them via [`LoadCredential=`](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html) so systemd passes them to the unprivileged `docket` user under `%d/`.

**Legacy single-token mode** grants both scopes to one client. Use the following alternative only with the unmodified service unit or Compose environment. The daemon also supports `--auth-token-file PATH`, and the default env var `DOCKETD_TOKEN` falls back to `TRACEVAULTD_TOKEN` when unset. Do not mix scoped and legacy options.

```bash
sudo install -d -o root -g root -m 0700 /etc/docket
sudo sh -ec '
  umask 077
  set -C
  token=$(openssl rand -hex 32)
  printf "DOCKETD_TOKEN=%s\n" "$token" > /etc/docket/docketd.env
'
```

Choose **one** deployment below. Both bind only `127.0.0.1:8787` on the host.

## Option A — systemd

### 1. Install `docketd`

Choose either a verified GitHub release binary or a source build.

**Prebuilt release (Linux x86-64):**

1. Download `docketd-<tag>-x86_64-unknown-linux-gnu.tar.gz` and `SHA256SUMS.txt` from the trusted GitHub release into an empty directory.
2. Follow [Verify one archive](../SECURITY.md#verify-one-archive). Stop unless the exact binary archive's digest, signing workflow, repository and source tag check out.
3. Extract and install the binary from that directory, then use the matching tag's [systemd unit](../deploy/docketd.service):
   ```bash
   sudo install -o root -g root -m 0755 docketd /usr/local/bin/docketd
   ```

**Build from source (Linux):**

Use Rust 1.101 or newer, a native C toolchain, `pkg-config` and `binutils`. Run the [dependency checks](../CONTRIBUTING.md#verify-release-isolation) and [separate builds and binary checks](../SECURITY.md#release-isolation) on the trusted build machine. Keep the unstripped CLI as a positive control there. Copy only the checked daemon to the server and install it from your protected transfer directory.

```bash
sudo install -o root -g root -m 0755 docketd /usr/local/bin/docketd
```

### 2. Create the service account

Create the dedicated `docket` system user and state directory once on local NVMe or a mounted NAS dataset. The unit runs as `docket:docket` with `UMask=0077` and restricts writes to its state directory and private temporary space.

```bash
sudo useradd --system --user-group --no-create-home --home-dir /var/lib/docket \
  --shell /usr/sbin/nologin docket
sudo install -d -o docket -g docket -m 0700 /var/lib/docket
```

### Optional ZFS layout

Create a fresh dataset for the ciphertext store (replace `tank` with your NVMe pool) after confirming the mount point is empty. Keep `index.sqlite`, `cache/`, and `keys/` outside this dataset. Because objects are already zstd-compressed and age-encrypted, disable ZFS compression and access-time updates.

```bash
sudo zfs create -o mountpoint=/var/lib/docket/vault \
  -o recordsize=128K -o compression=off -o atime=off tank/docket
sudo install -d -o docket -g docket -m 0700 /var/lib/docket/vault
mountpoint /var/lib/docket/vault
```

> [!TIP]
> Ensure the dataset mounts before the service starts. For a required ZFS mount, add `AssertPathIsMountPoint=/var/lib/docket/vault` to the `[Unit]` section of a systemd drop-in so the daemon cannot write into the underlying filesystem when the dataset is unmounted.

### 3. Configure and start the unit

Return to the checkout. The shipped [systemd unit](../deploy/docketd.service) passes `--vault-home /var/lib/docket`, placing the CAS under `vault/`. Pass `--vault-dir` if you want to override only the CAS path, and give any external store its own `ReadWritePaths=` entry and mount dependency.

On a fresh systemd host install the unit first. Keep any existing local customizations when upgrading.

```bash
sudo install -m 0644 deploy/docketd.service /etc/systemd/system/docketd.service
sudo systemctl daemon-reload
```

For scoped tokens, run `sudo systemctl edit docketd.service` and enter this drop-in. Legacy users with `docketd.env` keep the base unit.

```ini
[Service]
EnvironmentFile=
LoadCredential=write_token:/etc/docket/write_token
LoadCredential=mcp_read_token:/etc/docket/mcp_read_token
ExecStart=
ExecStart=/usr/local/bin/docketd --bind 127.0.0.1:8787 --vault-home /var/lib/docket --write-token-file %d/write_token --mcp-read-token-file %d/mcp_read_token
```

For the write scope alone remove both `LoadCredential=mcp_read_token:…` and the **argument pair** `--mcp-read-token-file %d/mcp_read_token`. Keep `ExecStart=` and the write credential. Verify and start the service.

```bash
sudo systemd-analyze verify /etc/systemd/system/docketd.service
sudo systemctl daemon-reload
sudo systemctl enable --now docketd.service
sudo systemctl is-active docketd.service
```

## Option B — Docker Compose

Requires Docker Engine 28 or newer for [loopback port publishing](https://docs.docker.com/engine/network/port-publishing/) and a recent Docker Compose with BuildKit.

- The [Dockerfile](../deploy/Dockerfile) builds only `docketd`, verifies its dependency tree, symbols (before `strip`), and strings, and uses an entrypoint that sets `umask 0077` before replacing itself with the daemon.
- The runtime image contains **no `curl`**—its `HEALTHCHECK` runs the built-in `/usr/local/bin/docketd healthcheck` probe.
- The container runs with a read-only root filesystem and listens on `0.0.0.0:8787` internally. Keep other containers off its network and preserve the `127.0.0.1:8787` loopback port mapping in [Compose](../deploy/docker-compose.yml).

For **scoped Docker secrets**, use a deployment copy of [the Compose file](../deploy/docker-compose.yml) in `deploy/`. Remove the `environment:` block in that copy. The required legacy variable is expanded before overrides merge. Enable its `secrets:` and `command:` blocks as shown here, keeping the other settings. The commands assume the resulting file is named `deploy/docker-compose.yml`.

```yaml
services:
  docketd:
    secrets: [write_token, mcp_read_token]
    command:
      - --bind
      - 0.0.0.0:8787
      - --vault-home
      - /var/lib/docket
      - --write-token-file
      - /run/secrets/write_token
      - --mcp-read-token-file
      - /run/secrets/mcp_read_token

secrets:
  write_token:
    file: /etc/docket/write_token
  mcp_read_token:
    file: /etc/docket/mcp_read_token
```

For the write scope alone remove `mcp_read_token` from the service secrets and top-level definitions, and remove both `--mcp-read-token-file` and its value from `command`.

Choose the helper that matches your setup and keep the same shell. **Scoped secrets** use no legacy environment file.

```bash
vault_compose() {
  sudo env -u DOCKETD_TOKEN docker compose -p docket \
    -f deploy/docker-compose.yml "$@"
}
```

**Legacy only** uses the unmodified Compose file and the combined token.

```bash
vault_compose() {
  sudo env -u DOCKETD_TOKEN docker compose -p docket \
    --env-file /etc/docket/docketd.env -f deploy/docker-compose.yml "$@"
}
```

Check the selected configuration and start the stack only on success.

```bash
vault_compose config --quiet && vault_compose up --build --detach --wait
```

> [!NOTE]
> - Use `config --quiet`. Plain `config` can print credentials.
> - Named volumes back `/var/lib/docket` and `/var/lib/docket-secondary`; the second volume stays idle until replication is configured.
> - If you use host bind mounts instead of named volumes, create fresh dedicated directories owned by UID and GID `10001` with mode `0700`. Never mount an existing client archive.

## Check the receiver

Run the checks on the host. For Compose, replace the first command with `vault_compose exec -T docketd /usr/local/bin/docketd healthcheck`. The remaining probes use the host's `curl`. For a write scope alone, skip the read-token probe.

```bash
# Built-in probe (exits 0 only on HTTP 200 JSON with "ok": true)
docketd healthcheck --url http://127.0.0.1:8787/healthz --timeout-secs 5

# Inspect capability flags and confirm unauthenticated /v1/refs returns 401
curl -q --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8787/healthz
curl -q --noproxy '*' -sS --max-time 5 -o /dev/null -w '%{http_code}\n' \
  http://127.0.0.1:8787/v1/refs

# Write token succeeds on /v1/refs (200)
sudo awk '{print "Authorization: Bearer " $0}' /etc/docket/write_token |
  curl -q --noproxy '*' -fsS --max-time 5 -H @- -o /dev/null -w '%{http_code}\n' \
    http://127.0.0.1:8787/v1/refs

# Scoped MCP read token is forbidden on /v1/refs (403)
sudo awk '{print "Authorization: Bearer " $0}' /etc/docket/mcp_read_token |
  curl -q --noproxy '*' -sS --max-time 5 -H @- -o /dev/null -w '%{http_code}\n' \
    http://127.0.0.1:8787/v1/refs
```

For legacy mode, skip the read-token probe. Use this complete pipeline for the successful request.

```bash
sudo sed -n 's/^DOCKETD_TOKEN=/Authorization: Bearer /p' /etc/docket/docketd.env |
  curl -q --noproxy '*' -fsS --max-time 5 -H @- -o /dev/null -w '%{http_code}\n' \
    http://127.0.0.1:8787/v1/refs
```

Expected results on a fresh keyless receiver:

1. `docketd healthcheck` exits `0`, and `GET /healthz` returns JSON with `"ok": true`, `"raw_custody": false`, `"mcp_enabled": false`, and `"secondary_configured": false`.
2. Unauthenticated `GET /v1/refs` returns `401`.
3. Write-token `GET /v1/refs` returns `200`.
4. If configured, the scoped MCP read token gets `403` on `GET /v1/refs`.

> [!NOTE]
> `raw_custody` is a static constant in the [router](../crates/docket-daemon/src/server.rs); it does not scan the filesystem or binary at runtime.

See [HTTP routes and body limits](architecture.md#server-interfaces) for object framing, retry behavior and request sizes. The write scope also permits reading ciphertext. An accepted upload alone does not prove that the bytes decrypt. See the [security policy](../SECURITY.md#http-authentication-and-daemon-controls) for the combined token and scoped route groups.

### Populate a receiver

**From the trusted workstation**

For a new remote primary, configure [TLS](#terminate-tls-at-nginx) and deliver the write token to a private, single-link file on the workstation. Use a dedicated `--vault-home` for the new archive. Switching an existing primary URL does not transfer its objects. For a copy of an existing local vault, use `replicate` instead.

Set the backend in that archive's `config.toml`. Replace the sample hostname with your receiver.

```toml
# <vault_home>/config.toml
backend = "http"
url = "https://vault.example.com"
token_file = "keys/write_token" # relative to <vault_home>, or absolute path
```

With `DOCKET_HOME` set to that private directory, use `docket init`, [collect a session](working-with-data.md#collect-and-verify) and run `docket upload-and-verify CASE_ID`. Check `docket scrub CASE_ID` before removing any verified staging files. For a one-command backend selection, supply both `--vault-url https://vault.example.com` and `--vault-token-file /private/path/write_token` on **each** operation using that backend. CLI URL overrides do not inherit credentials from the configured backend.

To copy a verified revision to a second receiver from the workstation, use `docket replicate CASE_ID --revision 1 --secondary-url https://backup.example.com --secondary-token-file /private/path/secondary_write_token`. Replace the example revision, destination and token path.

**Manual HTTP transfer (custom clients or troubleshooting):**

If you upload without the CLI, use a trusted client over TLS or a private tunnel and send one vault's data in this order with the write bearer header on every request:

1. **`PUT /v1/vault/meta`** — Upload `vault.meta.json`. Verify the recipients match the trusted workstation before uploading objects.
2. **`PUT /v1/objects/{domain}/{digest}`** — Stream each age-encrypted object using `raw` or `sanitized` as `{domain}` and the filename without `.zst.age` as `{digest}`. The receiver streams directly to temporary files on disk (enforcing the `256 MiB` limit and a `30s` `chunk_idle_timeout` between body chunks so stalled transfers return `408`). Read each object back with `GET` and compare the ciphertext.
3. **`PUT /v1/refs/{case_id}/{revision}`** — Stream the encrypted reference last (atomic commit point). Read its bytes back with `GET` and confirm the revision appears in `GET /v1/refs` (for large archives, paginate with `GET /v1/refs?limit=1000&after=<case_id>/<revision>&case_id=<optional>`, which returns `{ "refs": [...], "next_cursor": ... }`; omitting all query parameters preserves the unpaginated JSON array). A successful `PUT` returns `204`.
4. **`GET` / `PUT /v1/proofs/{case_id}/{revision}`** — Optionally store or retrieve the `<= 64 KiB` JSON verification proof.

## Enable read-only MCP

### 1. Snapshot `index.sqlite` on the workstation

A live SQLite database can have **committed** changes that exist only in the [write-ahead log](https://www.sqlite.org/wal.html). Copying the main database file alone can miss them. The snapshot can disclose source paths and restricted metadata. Share it only with a trusted host. On the trusted workstation, set `DOCKET_HOME` to the absolute vault home and create a standalone [SQLite backup](https://www.sqlite.org/cli.html) in an empty private staging directory outside it:

```bash
(
  set -e
  umask 077
  db="${DOCKET_HOME:?set the workstation vault home}/index.sqlite"
  test -f "$db"
  test ! -e index.sqlite
  test ! -L index.sqlite
  sqlite3 -batch -init /dev/null "$db" '.backup index.sqlite'
  sqlite3 -batch -init /dev/null index.sqlite 'PRAGMA journal_mode=DELETE; PRAGMA quick_check;'
)
```

Expect `delete` and `ok` (this changes only the snapshot's journal mode). Refresh the snapshot whenever classifications or indexed cases change, and remove or replace any stale snapshot before tightening access.

### 2. Install `sanitized.agekey` and `index.sqlite`

> [!WARNING]
> Transfer **only `sanitized.agekey`** from the workstation's keys over a secure channel—never `raw.agekey`. Install both files as regular files with mode `0600` inside `0700` parent directories.

**systemd (initial setup):** Stop the unit with `sudo systemctl stop docketd`, install the files as `docket:docket` from a protected staging directory on the server (skip the last line for replication alone), and start with `sudo systemctl start docketd`:

```bash
sudo install -d -o docket -g docket -m 0700 /var/lib/docket/keys
sudo install -o docket -g docket -m 0600 sanitized.agekey /var/lib/docket/keys/
sudo install -o docket -g docket -m 0600 index.sqlite /var/lib/docket/
```

**Hot-reloading `index.sqlite` without restart (systemd):** Once MCP is active, `docketd` pools up to `16` read-only SQLite connections (`MAX_READER_CONNS`) for concurrent `/mcp` queries and tracks `(device, inode, mtime)` of `index.sqlite`, automatically reloading a fresh standalone snapshot (`PRAGMA journal_mode=DELETE`, such as one built with `docket index rebuild --output index.sqlite`) when replaced atomically by rename—with no service restart and a clean single retry if a swap occurs mid-read:

```bash
sudo install -o docket -g docket -m 0600 index.sqlite /var/lib/docket/index.sqlite.next
sudo mv /var/lib/docket/index.sqlite.next /var/lib/docket/index.sqlite
```

Make sure no non-empty `index.sqlite-wal` or `index.sqlite-journal` sidecars exist alongside `index.sqlite`; `docketd` rejects them on inode replacement so stale journal frames can never overlay a new snapshot.

**Compose:** Place the individual files in `/etc/docket/` owned by `10001:10001` (mode `0600`) and create `/etc/docket/compose.yml` (omit the `index.sqlite` mount for replication alone). Long bind syntax with `create_host_path: false` prevents Docker from creating a directory if a file is missing:

```yaml
services:
  docketd:
    volumes:
      - type: bind
        source: /etc/docket/sanitized.agekey
        target: /var/lib/docket/keys/sanitized.agekey
        read_only: true
        bind:
          create_host_path: false
      - type: bind
        source: /etc/docket/index.sqlite
        target: /var/lib/docket/index.sqlite
        read_only: true
        bind:
          create_host_path: false
```

Recreate the container after changes (Docker single-file bind mounts pin the host inode, so replacing `/etc/docket/index.sqlite` by `mv` requires recreating the container unless you bind-mount a directory instead) and pass `-f /etc/docket/compose.yml` on every subsequent `vault_compose` command:

```bash
vault_compose -f /etc/docket/compose.yml up --detach --force-recreate --wait
```

### 3. Verify startup

`docketd` checks the MCP credential (`--mcp-read-token-*` or legacy token), sanitized key, and index at startup. Confirm `"mcp_enabled": true` on `GET /healthz`, then connect MCP clients using Streamable HTTP at `/mcp` with the **MCP read token**. Authenticated requests to `/mcp` return `503` when the gateway is disabled; a malformed key or invalid index selected for MCP can prevent startup. If credentials, the key or the index were missing at startup, install them and restart the daemon. A write-only token cannot authorize `/mcp`.

## Replicate a revision

Replication copies and verifies a revision from the primary CAS to a distinct secondary directory, ideally on another device or NAS.

- Use mode `0700` and the same owner as the primary store. Never nest either store inside the other or alias the same storage through two mounts.
- Server-side replication needs the matching [sanitized key](#enable-read-only-mcp) to decrypt the manifest. **No index or MCP credential is required.** The examples below use a write token only. To keep MCP active too, retain the read credential and its `--mcp-read-token-file` argument pair. A combined legacy token can enable MCP if the index and key are present.
- `--secondary-backend-id` defaults to `secondary` and cannot be blank or `primary`.

**systemd.** Create the secondary directory on the server. Edit the scoped-token drop-in from option A, retaining its `EnvironmentFile=` reset and `LoadCredential=write_token:…` entry. Replace its `ExecStart` settings with the ones below. Reload systemd and restart the service.

```bash
sudo install -d -o docket -g docket -m 0700 /var/lib/docket-secondary
```

```ini
[Unit]
RequiresMountsFor=/var/lib/docket-secondary

[Service]
ReadWritePaths=/var/lib/docket-secondary
ExecStart=
ExecStart=/usr/local/bin/docketd --bind 127.0.0.1:8787 --vault-home /var/lib/docket --write-token-file %d/write_token --secondary-dir /var/lib/docket-secondary --secondary-backend-id secondary
```

**Compose:** Add `--secondary-dir` and `--secondary-backend-id` to `command:` under `services.docketd` in `/etc/docket/compose.yml` and recreate the container. Named volumes on the same disk share a failure domain—mount a separate device for an independent copy:

```yaml
command:
  - --bind
  - 0.0.0.0:8787
  - --vault-home
  - /var/lib/docket
  - --write-token-file
  - /run/secrets/write_token
  - --secondary-dir
  - /var/lib/docket-secondary
  - --secondary-backend-id
  - secondary
```

After restarting, confirm `"secondary_configured": true` on `GET /healthz`. This confirms a secondary directory was configured. It does not check the key or copy any data. Replication runs on demand via `POST /v1/replicate/{case_id}/{revision}` using the **write token** (replace the example with an existing encrypted revision from `GET /v1/refs`):

```bash
sudo awk '{print "Authorization: Bearer " $0}' /etc/docket/write_token |
  curl -q --noproxy '*' -fsS --max-time 300 -H @- -X POST \
    http://127.0.0.1:8787/v1/replicate/2026-12-03_t3_c7407531/1
```

Expect `200` with `report` and `proof`, and check `case_id`, `revision`, `secondary_backend_id`, and `verified_objects`. The daemon verifies vault metadata and reads back both domains' ciphertext plus the encrypted reference. Test decryption and recovery separately on the trusted workstation. A missing key or secondary returns `503`; on conflicts, check recipient bindings and path separation.

## Terminate TLS at Nginx

Keep port `8787` bound to loopback. For trusted non-browser clients, place Nginx on the same host, restrict network access, replace `vault.example.com` and the certificate paths with valid values, and keep access logs free of tokens and case IDs. This configuration restricts `/healthz` to local loopback checks only.

```nginx
server {
    listen 443 ssl;
    server_name vault.example.com;
    ssl_certificate /etc/nginx/tls/fullchain.pem;
    ssl_certificate_key /etc/nginx/tls/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    client_max_body_size 256m;
    access_log off;

    if ($host != vault.example.com) { return 421; }
    if ($http_origin != "") { return 403; }
    location = /healthz { return 404; }
    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_http_version 1.1;
        proxy_set_header Host 127.0.0.1:8787;
        proxy_set_header Authorization $http_authorization;
        proxy_set_header Connection "";
        proxy_request_buffering off;
        proxy_buffering off;
        proxy_read_timeout 1h;
    }
}
```

Validate the configuration with `sudo nginx -t` before reloading Nginx. This example rejects all requests with a nonempty `Origin` header, including legitimate browser requests. See [Nginx proxy behavior](https://nginx.org/en/docs/http/ngx_http_proxy_module.html) when adapting it. Verify over HTTPS that `GET /v1/refs` returns `401` without credentials, `403` with a configured MCP read token, and `200` with the write token.

## Rotate tokens

Rotate `write_token` and `mcp_read_token` independently (or rotate `docketd.env` in legacy mode):

1. Generate the replacement token file with mode `0400` using the command in [Create scoped tokens](#create-scoped-tokens), writing to `/etc/docket/<token_file>.next` (ensure ownership is `10001:10001` for Docker secrets).
2. Atomically replace the active file:
   ```bash
   sudo mv /etc/docket/write_token.next /etc/docket/write_token
   ```
3. Restart `docketd.service` (systemd), or run Compose `up --detach --force-recreate --wait` with the same override files.
4. Update trusted clients over a secure channel, repeat the [receiver checks](#check-the-receiver), and confirm the old token now returns `401`.

## macOS `launchd` background sync

This applies to the workstation collector (`docket sync`), not the Linux `docketd` server.

When scheduling `docket sync` from a `LaunchAgent` via a `mise` or Homebrew shim (unsigned or ad-hoc signed binary), macOS Background Task Management identifies the job by `ProgramArguments[0]`. Updating the tool replaces that binary and can re-trigger the "App Background Activity" notification on every upgrade. Wrapping the invocation with `/bin/sh -c 'exec ...'` keeps `ProgramArguments[0]` pinned to an Apple-signed system binary while replacing the shell process with `docket`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>dev.docket.sync</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>-c</string>
    <string>exec "$HOME/.local/share/mise/shims/docket" sync --min-idle-minutes 10 --skip-errors</string>
  </array>
  <key>StartInterval</key>
  <integer>1800</integer>
  <key>ProcessType</key>
  <string>Background</string>
</dict>
</plist>
```

Save the file under `~/Library/LaunchAgents/dev.docket.sync.plist`, adjust the `docket` path (for example `/opt/homebrew/bin/docket` for Homebrew) and add `--upload` or an explicit `DOCKET_HOME` entry under `EnvironmentVariables` if needed. Validate and load it with:

```sh
plutil -lint ~/Library/LaunchAgents/dev.docket.sync.plist
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/dev.docket.sync.plist
```
