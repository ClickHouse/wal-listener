#!/usr/bin/env bash
# Generate the E2E TLS material: a throwaway root CA, one PostgreSQL server cert
# (shared by the primary + standby), one replication client cert (CN=repl, which
# PostgreSQL `cert` auth maps to the repl role), the control API's server cert, and a
# separate control CA whose only leaf is the control-plane client cert (the control
# API trusts that CA alone). Output goes to ./out (gitignored).
#
# Idempotent: reuses existing material unless FORCE=1, so re-runs don't churn the
# Docker build cache. Everything here is TEST-ONLY — the CA key is unencrypted;
# never reuse it for anything real.
#
# Usage: gen-certs.sh [OUTDIR]   (env: FORCE=1 to regenerate, DAYS=N validity)
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${1:-$HERE/out}"
CNF="$HERE/openssl"
DAYS="${DAYS:-3650}"

if [[ "${FORCE:-0}" != "1" && -f "$OUT/ca.crt" && -f "$OUT/server.crt" \
      && -f "$OUT/repl.crt" && -f "$OUT/control.crt" && -f "$OUT/cp.crt" \
      && -f "$OUT/control-ca.crt" ]]; then
  echo "cert: reusing existing material in $OUT (FORCE=1 to regenerate)"
  exit 0
fi

mkdir -p "$OUT"
echo "cert: generating root CA + server + repl client certs in $OUT"

# Self-signed CA: $1=name  $2=subject
make_ca() {
  openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days "$DAYS" \
    -keyout "$OUT/$1.key" -out "$OUT/$1.crt" -subj "$2" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"
}
make_ca ca         "/CN=wal-listener-e2e root CA"
make_ca control-ca "/CN=wal-listener-e2e control CA"  # trusted by the control API only

# Sign a leaf: $1=name  $2=subject  $3=<cnf-basename>:<ext-section>  $4=CA name (ca)
sign() {
  local ca="${4:-ca}"
  openssl req -newkey rsa:2048 -nodes -sha256 \
    -keyout "$OUT/$1.key" -out "$OUT/$1.csr" -subj "$2"
  openssl x509 -req -sha256 -days "$DAYS" -in "$OUT/$1.csr" \
    -CA "$OUT/$ca.crt" -CAkey "$OUT/$ca.key" -CAcreateserial \
    -extfile "$CNF/${3%%:*}.cnf" -extensions "${3##*:}" \
    -out "$OUT/$1.crt"
  rm -f "$OUT/$1.csr"
}

sign server  "/CN=wal-listener-e2e-pg"      "server:v3_server"  # primary/standby TLS
sign repl    "/CN=repl"                     "client:v3_client"  # replication client (CN→role)
sign control "/CN=wal-listener-e2e-control" "server:v3_server"  # receiver control API :8444
sign cp      "/CN=wal-listener-cp"          "client:v3_client" control-ca  # control-API client

rm -f "$OUT/ca.srl" "$OUT/control-ca.srl"
chmod 600 "$OUT"/*.key
echo "cert: done -> $(ls "$OUT" | tr '\n' ' ')"
