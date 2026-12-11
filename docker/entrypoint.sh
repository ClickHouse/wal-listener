#!/bin/bash
# wal-listener container entrypoint.
#
# Maps the parameters passed from the orchestrator to the libpq + walrus vars the binary
# reads, then execs `wal-listener` as PID 1 (the partial dir comes from
# WAL_LISTENER_PARTIAL_DIR, not an argument).
#
# ENV (required):
#   WAL_LISTENER_PRIMARY_HOST, WAL_LISTENER_PRIMARY_USER, WAL_LISTENER_SLOT_NAME
#   Exactly one of WALG_S3_PREFIX / WALG_GS_PREFIX — the receiver's archive +
#     dr-tail storage (enforced below).
#   S3 auth: AWS_REGION + either AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY or an
#     instance/IRSA role (read by walrus / the AWS SDK, unchanged).
#   GCS auth: GOOGLE_APPLICATION_CREDENTIALS, or leave it unset on GCE/GKE to use
#     the node's own service account via the metadata server.
# ENV (optional):
#   WAL_LISTENER_PRIMARY_PORT (5432), WAL_LISTENER_PRIMARY_DB (postgres),
#   WAL_LISTENER_APPLICATION_NAME (defaults to the slot name),
#   WAL_LISTENER_PARTIAL_DIR (/var/lib/walg/partials),
#   WAL_LISTENER_MAX_RETAINED_BYTES (10 GiB; the back-pressure budget),
#   WAL_LISTENER_PRIMARY_SERVER_NAME — the DNS name the primary's server cert must
#     carry (wildcard SANs match); turns on verify-full. Required when server-ca.crt
#     is absent (publicly signed cert); otherwise verify-ca is kept and logged.
#   WAL_LISTENER_CONTROL_PORT (8444),
#   WAL_LISTENER_CONTROL_INSECURE=1 — serve the control API in the clear (tests only;
#     without it the binary refuses to start unless control mTLS is configured),
#   WAL_LISTENER_PG_INSECURE=1 — passed through to the binary (tests only); unused
#     here, since this script always sets verify-ca or verify-full,
#   WALG_LOG_LEVEL (NORMAL),
#   AWS_ENDPOINT / AWS_S3_FORCE_PATH_STYLE (non-AWS S3; read by walrus directly),
#   WALG_GS_ENDPOINT (fake-gcs-server; read by walrus directly).
#
# Mounted (ro) under /etc/walg/tls (from a K8s Secret):
#   Replication mTLS (required; checked below): client.crt, client.key — the identity
#     the receiver presents to stream from the primary (-> PGSSLCERT/PGSSLKEY).
#   server-ca.crt (optional): the primary's internal server CA (-> PGSSLROOTCERT).
#     Missing or empty means a publicly signed server cert: PGSSLROOTCERT=system.
#   Control-API mTLS (required unless WAL_LISTENER_CONTROL_INSECURE=1): the control
#     server cert/key + client CA. Consumed directly by the binary via
#     WAL_LISTENER_CONTROL_TLS_CERT/_TLS_KEY/_CLIENT_CA/_CLIENT_CN — not by this
#     script — and hot-reloaded when the Secret is rewritten.

set -euo pipefail

die() { echo "wal-listener-entrypoint: ERROR: $*" >&2; exit 1; }
log() { echo "wal-listener-entrypoint: $*"; }

# 1) Required env
for var in WAL_LISTENER_PRIMARY_HOST WAL_LISTENER_PRIMARY_USER WAL_LISTENER_SLOT_NAME; do
  [ -n "${!var:-}" ] || die "$var is required"
done

# 2) Required certs (the replication client identity)
for f in /etc/walg/tls/client.crt /etc/walg/tls/client.key; do
  [ -r "$f" ] || die "expected mounted secret at $f (mount it from a K8s Secret)"
done

# 3) Map the WAL_LISTENER_PRIMARY_* env onto libpq + walrus vars
export PGHOST="$WAL_LISTENER_PRIMARY_HOST"
export PGPORT="${WAL_LISTENER_PRIMARY_PORT:-5432}"
export PGUSER="$WAL_LISTENER_PRIMARY_USER"
export PGDATABASE="${WAL_LISTENER_PRIMARY_DB:-postgres}"
export PGSSLCERT=/etc/walg/tls/client.crt
export PGSSLKEY=/etc/walg/tls/client.key

# Trust root for the primary's server cert. A non-empty server-ca.crt is the
# resource's internal CA; without one the server cert is publicly signed (ACME), so
# trust the bundled public roots — PGSSLROOTCERT=system, which also forces verify-full.
SERVER_CA=/etc/walg/tls/server-ca.crt
if [ -s "$SERVER_CA" ]; then
  export PGSSLROOTCERT="$SERVER_CA"
  trust="internal CA $SERVER_CA"
else
  export PGSSLROOTCERT=system
  trust="public roots (no $SERVER_CA)"
fi

# Server-name check. WAL_LISTENER_PRIMARY_SERVER_NAME is the DNS name the server
# cert must carry (a wildcard SAN may cover it); the dial host stays PGHOST, usually
# an IP. Without it, keep verify-ca (chain only) for older deployments — unless the
# trust root is public, where a chain check alone would trust any public cert.
if [ -n "${WAL_LISTENER_PRIMARY_SERVER_NAME:-}" ]; then
  export PGSSLMODE=verify-full
  log "pg tls: verify-full name=$WAL_LISTENER_PRIMARY_SERVER_NAME trust=$trust"
elif [ "$PGSSLROOTCERT" = system ]; then
  die "WAL_LISTENER_PRIMARY_SERVER_NAME is required when $SERVER_CA is absent (publicly signed server cert)"
else
  export PGSSLMODE=verify-ca
  log "pg tls: verify-ca (chain only; set WAL_LISTENER_PRIMARY_SERVER_NAME for verify-full) trust=$trust"
fi

# wal-listener reads WAL_LISTENER_PARTIAL_DIR (inherited from the env); 
PARTIAL_DIR="${WAL_LISTENER_PARTIAL_DIR:-/var/lib/walg/partials}"

# walrus uses WALG_LOG_LEVEL as a tracing EnvFilter directive
case "${WALG_LOG_LEVEL:-NORMAL}" in
  DEVEL | DEBUG | debug | trace) export WALG_LOG_LEVEL="debug" ;;
  ERROR | error) export WALG_LOG_LEVEL="error" ;;
  *) export WALG_LOG_LEVEL="info" ;;
esac

# Object-store env passes through unchanged: walrus resolves these names from the
# process env itself, so nothing here needs translating.
#   S3  — WALG_S3_PREFIX, AWS_REGION, AWS_ENDPOINT, AWS_S3_FORCE_PATH_STYLE, credentials
#   GCS — WALG_GS_PREFIX, GOOGLE_APPLICATION_CREDENTIALS, WALG_GS_ENDPOINT
# On GCE/GKE, leaving GOOGLE_APPLICATION_CREDENTIALS unset is the supported keyless
# setup: walrus mints the token from the metadata server, i.e. the node's attached
# service account, so no key file has to be mounted (needs wal-rus >= 0.3.6).

# The receiver needs one object store for its archive + dr-tail.
if [ -n "${WALG_S3_PREFIX:-}" ] && [ -n "${WALG_GS_PREFIX:-}" ]; then
  log "FATAL: set only one of WALG_S3_PREFIX / WALG_GS_PREFIX (walrus would pick S3)"
  exit 1
fi
if [ -z "${WALG_S3_PREFIX:-}" ] && [ -z "${WALG_GS_PREFIX:-}" ]; then
  log "FATAL: one of WALG_S3_PREFIX / WALG_GS_PREFIX is required (the receiver's archive + dr-tail storage)"
  exit 1
fi

mkdir -p "$PARTIAL_DIR"

# 4) Hand off to wal-listener as PID 1 ---------------------------------------
log "primary=$PGHOST:$PGPORT slot=$WAL_LISTENER_SLOT_NAME partial_dir=$PARTIAL_DIR"
log "control_port=${WAL_LISTENER_CONTROL_PORT:-<disabled>} log=$WALG_LOG_LEVEL"
if [ -n "${WALG_S3_PREFIX:-}" ]; then
  log "storage=s3 prefix=$WALG_S3_PREFIX endpoint=${AWS_ENDPOINT_URL:-${AWS_ENDPOINT:-<default>}}"
else
  log "storage=gcs prefix=$WALG_GS_PREFIX endpoint=${WALG_GS_ENDPOINT:-<default>}" \
      "credentials=${GOOGLE_APPLICATION_CREDENTIALS:-<node identity>}"
fi

exec /usr/bin/wal-listener
