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
#   WAL_LISTENER_CONTROL_PORT (8444),
#   PGSSLCERT / PGSSLKEY / PGSSLROOTCERT — paths to the replication client cert, key
#     and the primary's server CA. Default to /etc/walg/tls/client.crt, client.key
#     and server-ca.crt.
#   WAL_LISTENER_PGSSL_SUBJECT_NAME (required) — the DNS name the primary's server
#     cert. The primary connection always runs verify-full against it.
#   WAL_LISTENER_CONTROL_CLIENT_SUBJECT_NAME — the name the control plane's client cert
#     will be checked against; only logged for now (not enforced yet).
#   WALG_LOG_LEVEL (NORMAL),
#   AWS_ENDPOINT / AWS_S3_FORCE_PATH_STYLE (non-AWS S3; read by walrus directly),
#   WALG_GS_ENDPOINT (fake-gcs-server; read by walrus directly).
#
# Mounted (ro) under /etc/walg/tls (from a K8s Secret) unless PGSSL* point elsewhere:
#   Replication mTLS (required; checked below): client.crt, client.key, server-ca.crt —
#     the identity the receiver presents to stream from the primary (-> PGSSL*).
#   Control-API mTLS (optional): the control server cert/key + client CA, by default
#     control-server.crt, control-server.key and control-client.ca. Consumed directly
#     by the binary via WAL_LISTENER_CONTROL_TLS_CERT/_TLS_KEY/_CLIENT_CA/_CLIENT_CN
#     (their paths come from those vars) — not by this script.

set -euo pipefail

die() { echo "wal-listener-entrypoint: ERROR: $*" >&2; exit 1; }
log() { echo "wal-listener-entrypoint: $*"; }

# 1) Required env
for var in WAL_LISTENER_PRIMARY_HOST WAL_LISTENER_PRIMARY_USER WAL_LISTENER_SLOT_NAME; do
  [ -n "${!var:-}" ] || die "$var is required"
done

# 2) Required certs: from PGSSLCERT/PGSSLKEY/PGSSLROOTCERT, else the default mount.
PGSSLCERT="${PGSSLCERT:-/etc/walg/tls/client.crt}"
PGSSLKEY="${PGSSLKEY:-/etc/walg/tls/client.key}"
PGSSLROOTCERT="${PGSSLROOTCERT:-/etc/walg/tls/server-ca.crt}"
for f in "$PGSSLCERT" "$PGSSLKEY" "$PGSSLROOTCERT"; do
  [ -r "$f" ] || die "expected mounted secret at $f (mount it from a K8s Secret)"
done

# The trust root for the primary's server cert.
[ -s "$PGSSLROOTCERT" ] || die "PGSSLROOTCERT=$PGSSLROOTCERT is empty (it must hold the CA(s) the primary's server cert chains to)"

# 3) Map the WAL_LISTENER_PRIMARY_* env onto libpq + walrus vars
export PGHOST="$WAL_LISTENER_PRIMARY_HOST"
export PGPORT="${WAL_LISTENER_PRIMARY_PORT:-5432}"
export PGUSER="$WAL_LISTENER_PRIMARY_USER"
export PGDATABASE="${WAL_LISTENER_PRIMARY_DB:-postgres}"
export PGSSLCERT PGSSLKEY PGSSLROOTCERT

# Server-name check: verify-full against WAL_LISTENER_PGSSL_SUBJECT_NAME.
[ -n "${WAL_LISTENER_PGSSL_SUBJECT_NAME:-}" ] || die "WAL_LISTENER_PGSSL_SUBJECT_NAME is required (the DNS name the primary's server cert must carry)"
export PGSSLMODE=verify-full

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
log "pg tls: sslmode=$PGSSLMODE cert=$PGSSLCERT key=$PGSSLKEY rootcert=$PGSSLROOTCERT"
log "WAL_LISTENER_PGSSL_SUBJECT_NAME=$WAL_LISTENER_PGSSL_SUBJECT_NAME (verify-full)"
if [ -n "${WAL_LISTENER_CONTROL_CLIENT_SUBJECT_NAME:-}" ]; then
  log "WAL_LISTENER_CONTROL_CLIENT_SUBJECT_NAME=$WAL_LISTENER_CONTROL_CLIENT_SUBJECT_NAME (not enforced yet)"
else
  log "WAL_LISTENER_CONTROL_CLIENT_SUBJECT_NAME unset"
fi
if [ -n "${WALG_S3_PREFIX:-}" ]; then
  log "storage=s3 prefix=$WALG_S3_PREFIX endpoint=${AWS_ENDPOINT_URL:-${AWS_ENDPOINT:-<default>}}"
else
  log "storage=gcs prefix=$WALG_GS_PREFIX endpoint=${WALG_GS_ENDPOINT:-<default>}" \
      "credentials=${GOOGLE_APPLICATION_CREDENTIALS:-<node identity>}"
fi

exec /usr/bin/wal-listener
