# syntax=docker/dockerfile:1
FROM rust:1.101-slim-bookworm AS builder
WORKDIR /build
RUN --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    apt-get update --error-on=any && apt-get install -y --no-install-recommends pkg-config binutils build-essential
COPY Cargo.toml Cargo.lock ./
COPY --exclude=** --exclude=!**/Cargo.toml --exclude=!**/src/**/*.rs crates/ crates/

SHELL ["/bin/bash", "-eo", "pipefail", "-c"]
RUN <<'BUILD'
cargo tree --locked -p docket-daemon -e features -f '{p} {f}' |
    awk '/docket-vault-raw|raw-custody|russh|ssh-key|services-sftp|services-s3|aws-lc/ { print; bad = 1 } END { exit bad || !NR }'
CARGO_PROFILE_RELEASE_TRIM_PATHS=object cargo build --release --locked -p docket-daemon --bin docketd
export LC_ALL=C
nm -C target/release/docketd | awk '
    /docket_daemon|docketd/ { found = 1 }
    /RawKeyRing|raw\.agekey/ { bad = 1 }
    END { exit bad || !found }
'
strings target/release/docketd | awk '/RawKeyRing|raw\.agekey/ { bad = 1 } END { exit bad || !NR }'
strip target/release/docketd
BUILD

FROM debian:bookworm-slim
RUN --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    apt-get update --error-on=any && apt-get install -y --no-install-recommends ca-certificates \
    && groupadd --system --gid 10001 docket \
    && useradd --system --uid 10001 --gid docket --home-dir /var/lib/docket \
        --no-create-home --shell /usr/sbin/nologin docket \
    && install -d -o docket -g docket -m 0700 /var/lib/docket \
        /var/lib/docket/keys /var/lib/docket-secondary
COPY --from=builder /build/target/release/docketd /usr/local/libexec/docketd
COPY --chmod=0755 <<'ENTRY' /usr/local/bin/docketd
#!/bin/sh
umask 0077
exec /usr/local/libexec/docketd "$@"
ENTRY
USER 10001:10001
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/docketd", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/docketd"]
CMD ["--bind", "0.0.0.0:8787", "--vault-home", "/var/lib/docket"]
