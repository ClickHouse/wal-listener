# E2E receiver image = the PRODUCTION receiver plus the one test-only need.
#
# run.sh builds the production docker/Dockerfile first and tags it
# `walg-e2e/receiver-base:test`; the `receiver` target below layers on `procps` so the
# crash test can `pkill` the receiver from inside the container (the pure production
# image has no pkill). The binary + docker/entrypoint.sh come from the base unchanged,
# so the E2E exercises the real production env contract.
#
# TLS certs are NOT baked here: this daemon can't bind-mount host paths, so the
# `cert-seed` stage carries the test PKI and the compose `cert-init` service copies it
# into a shared named volume the receiver mounts at /etc/walg/tls.

# cert-seed: carries the test PKI so cert-init can seed the shared volume at runtime.
FROM busybox AS cert-seed
COPY certs /seed

# receiver: the production image + procps (crash test). Restore the base's unprivileged
# runtime user (uid 10001) after the root apt step.
FROM walg-e2e/receiver-base:test AS receiver
USER root
RUN apt-get update && apt-get install -y --no-install-recommends procps \
    && rm -rf /var/lib/apt/lists/*
USER wallistener

# receiver-cov: receiver running run.sh's E2E_COV_BIN. %m merges profiles across restarts
FROM receiver AS receiver-cov
COPY wal-listener /usr/bin/wal-listener
ENV LLVM_PROFILE_FILE=/tmp/cov/%m.profraw
