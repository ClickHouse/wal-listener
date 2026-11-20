# wal-listener receiver image — the Rust synchronous WAL receiver.
##
# Build from the repo root (native arm64 on a Graviton/aarch64 host):
#   docker build --platform linux/arm64 -f docker/Dockerfile -t walg-receive:wal-listener .
#
# Runs as uid 10001, WORKDIR + partials at /var/lib/walg/partials, mTLS material
# mounted at /etc/walg/tls. See entrypoint.sh for the env contract.

# Builder stage: the official Rust toolchain image (current 1.x) on Debian 12
# "bookworm". Paired with the bookworm-slim runtime below so the dynamically-linked
# binary's glibc matches.
FROM rust:1-bookworm AS builder
# aws-lc-rs builds AWS-LC via cmake (+ clang/libclang for its bindgen); the
# bundled zstd/lz4 *-sys crates need a C compiler (gcc ships in the base image).
RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake clang libclang-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release --bin wal-listener

# Runtime stage: minimal Debian 12 "bookworm" (just the binary + ca-certificates);
# same glibc as the builder above.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/target/release/wal-listener /usr/bin/wal-listener
COPY docker/entrypoint.sh /usr/local/bin/wal-receive-entrypoint
RUN chmod +x /usr/local/bin/wal-receive-entrypoint \
    && useradd --uid 10001 --create-home --shell /usr/sbin/nologin wallistener \
    && mkdir -p /var/lib/walg/partials \
    && chown 10001:10001 /var/lib/walg/partials
WORKDIR /var/lib/walg/partials

# Least-privilege: run as the unprivileged wallistener user (uid 10001; pin the same
# uid in the pod's securityContext, and the partials dir is chowned to it).
USER wallistener

# Cap glibc to one malloc arena so VSZ stays bounded (kept at the image level, not the
# entrypoint, so it applies even when the binary is run directly / the entrypoint is
# bypassed, e.g. the E2E receiver).
ENV MALLOC_ARENA_MAX=1

# No ANSI colour: logs go verbatim to the log store, where escape codes break search.
ENV NO_COLOR=1

ENTRYPOINT ["/usr/local/bin/wal-receive-entrypoint"]
