# PostgreSQL 18 + the walrus CLI, for the E2E primary/standby (archive_command /
# restore_command). The walrus CLI is installed from crates.io (wal-rus 0.3.7) — the
# same version the receiver links as a lib dep, so both writers of the archive agree on
# object layout — and the E2E needs no wal-rus checkout.
# The receiver image is NOT built here: the E2E reuses the production docker/Dockerfile
# for it (a procps overlay lives in receiver.Dockerfile).

FROM rust:1-bookworm AS builder
# aws-lc-rs builds AWS-LC via cmake (+clang/libclang for bindgen); the bundled
# zstd/lz4 *-sys crates need a C compiler (gcc ships in the base image).
RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake clang libclang-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*
RUN cargo install wal-rus --version 0.3.7 --bin walrus --root /usr/local

# ---- pg: PostgreSQL 18 + the walrus archiver (archive_command / restore_command) ----
FROM postgres:18-bookworm AS pg
COPY --from=builder /usr/local/bin/walrus /usr/local/bin/walrus
# Bake the initdb hooks + standby entrypoint into the image. They're baked (not
# bind-mounted) because this CI Docker daemon is a VM that won't share host paths
# ("mounts denied"); baking also keeps the image self-contained. The initdb scripts
# run only on a fresh primary initdb — the standby overrides the entrypoint and never
# initdb's, so they're inert there.
COPY pg-assets/initdb/ /docker-entrypoint-initdb.d/
COPY pg-assets/standby-entrypoint.sh /opt/e2e/standby-entrypoint.sh
RUN chmod +x /opt/e2e/standby-entrypoint.sh /docker-entrypoint-initdb.d/*.sh
# TLS material (baked — this daemon can't bind-mount). The server cert secures the
# primary; the repl client cert is the standby's identity. libpq refuses a key that is
# group/world-readable, so keys are 0600 owned by the postgres user.
COPY certs/ca.crt certs/server.crt certs/server.key certs/repl.crt certs/repl.key /etc/pg-tls/
RUN chown postgres:postgres /etc/pg-tls/* && chmod 600 /etc/pg-tls/*.key
