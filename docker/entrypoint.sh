#!/bin/bash
# wal-listener container entrypoint.
#
# Maps the parameters passed from the orchestrator to the libpq + walrus vars the binary
# reads, then execs `wal-listener` as PID 1 (the partial dir comes from
# WAL_LISTENER_PARTIAL_DIR, not an argument).
#
# ENV (required):
#   WAL_LISTENER_PRIMARY_HOST, WAL_LISTENER_PRIMARY_USER, WAL_LISTENER_SLOT_NAME
#   WALG_S3_PREFIX  — the receiver's archive + dr-tail storage (enforced below)
#   S3 auth: AWS_REGION + either AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY or an
#     instance/IRSA role (read by walrus / the AWS SDK, unchanged).
# ENV (optional):
#   WAL_LISTENER_PRIMARY_PORT (5432), WAL_LISTENER_PRIMARY_DB (postgres),
#   WAL_LISTENER_APPLICATION_NAME (defaults to the slot name),
#   WAL_LISTENER_PARTIAL_DIR (/var/lib/walg/partials),
#   WAL_LISTENER_MAX_RETAINED_BYTES (10 GiB; the back-pressure budget),
#   WAL_LISTENER_CONTROL_PORT (8444),
#   WALG_LOG_LEVEL (NORMAL),
#   AWS_ENDPOINT / AWS_S3_FORCE_PATH_STYLE (non-AWS S3; read by walrus directly).
#
# Mounted (ro) under /etc/walg/tls (from a K8s Secret):
#   Replication mTLS (required; checked below): client.crt, client.key, server-ca.crt —
#     the identity the receiver presents to stream from the primary (-> PGSSL*).
#   Control-API mTLS (optional): the control server cert/key + client CA. Consumed
#     directly by the binary via WAL_LISTENER_CONTROL_TLS_CERT/_TLS_KEY/_CLIENT_CA/
#     _CLIENT_CN — not by this script.

set -euo pipefail

die() { echo "wal-listener-entrypoint: ERROR: $*" >&2; exit 1; }
log() { echo "wal-listener-entrypoint: $*"; }

# 1) Required env
for var in WAL_LISTENER_PRIMARY_HOST WAL_LISTENER_PRIMARY_USER WAL_LISTENER_SLOT_NAME; do
  [ -n "${!var:-}" ] || die "$var is required"
done

# 2) Required certs
for f in /etc/walg/tls/client.crt /etc/walg/tls/client.key \
         /etc/walg/tls/server-ca.crt; do
  [ -r "$f" ] || die "expected mounted secret at $f (mount it from a K8s Secret)"
done

# 3) Map operator env onto libpq + walrus vars
export PGHOST="$WAL_LISTENER_PRIMARY_HOST"
export PGPORT="${WAL_LISTENER_PRIMARY_PORT:-5432}"
export PGUSER="$WAL_LISTENER_PRIMARY_USER"
export PGDATABASE="${WAL_LISTENER_PRIMARY_DB:-postgres}"
export PGSSLMODE=verify-ca
export PGSSLCERT=/etc/walg/tls/client.crt
export PGSSLKEY=/etc/walg/tls/client.key
export PGSSLROOTCERT=/etc/walg/tls/server-ca.crt

# wal-listener reads WAL_LISTENER_PARTIAL_DIR (inherited from the env); 
PARTIAL_DIR="${WAL_LISTENER_PARTIAL_DIR:-/var/lib/walg/partials}"

# walrus uses WALG_LOG_LEVEL as a tracing EnvFilter directive
case "${WALG_LOG_LEVEL:-NORMAL}" in
  DEVEL | DEBUG | debug | trace) export WALG_LOG_LEVEL="debug" ;;
  ERROR | error) export WALG_LOG_LEVEL="error" ;;
  *) export WALG_LOG_LEVEL="info" ;;
esac

# S3 storage env (WALG_S3_PREFIX, AWS_REGION, AWS_ENDPOINT, AWS_S3_FORCE_PATH_STYLE,
# credentials) passes through unchanged: walrus reads those names directly (AWS_ENDPOINT
# and AWS_S3_FORCE_PATH_STYLE included), so no translation is needed here.

# WALG_S3_PREFIX is the receiver's primary storage now (detect_storage bails
# without it); fail fast with a clear message rather than a cryptic startup error.
if [ -z "${WALG_S3_PREFIX:-}" ]; then
  log "FATAL: WALG_S3_PREFIX is required (the receiver's archive + dr-tail storage)"
  exit 1
fi

mkdir -p "$PARTIAL_DIR"

# 4) Hand off to wal-listener as PID 1 ---------------------------------------
log "primary=$PGHOST:$PGPORT slot=$WAL_LISTENER_SLOT_NAME partial_dir=$PARTIAL_DIR"
log "control_port=${WAL_LISTENER_CONTROL_PORT:-<disabled>} log=$WALG_LOG_LEVEL"
log "s3_prefix=${WALG_S3_PREFIX:-<none>} s3_endpoint=${AWS_ENDPOINT_URL:-${AWS_ENDPOINT:-<default>}}"

exec /usr/bin/wal-listener
