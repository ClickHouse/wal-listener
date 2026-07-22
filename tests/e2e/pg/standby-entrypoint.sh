#!/bin/bash
# Streaming-standby entrypoint: on first boot, base-backup from the primary and come
# up in standby mode reporting application_name=standby (so PG counts it in
# `synchronous_standby_names = ANY 1 (standby, receiver)`);

set -euo pipefail

if [ ! -s "$PGDATA/PG_VERSION" ]; then
  echo "standby: waiting for primary to accept connections..."

  # As postgres: with PGSSL* set, libpq reads the client key and requires it be owned
  # by the current user (it's postgres-owned, 0600) — a root probe would be rejected.
  # TODO - what is this waiting for?
  until gosu postgres pg_isready -h primary -p 5432 -U repl -d postgres >/dev/null 2>&1; do
    sleep 1
  done

  echo "standby: base backup from primary"
  mkdir -p "$PGDATA"
  chown postgres:postgres "$PGDATA"
  chmod 700 "$PGDATA"
  # -R writes primary_conninfo + standby.signal; PGAPPNAME records our quorum name.
  gosu postgres bash -c 'PGAPPNAME=standby pg_basebackup -h primary -p 5432 -U repl \
      -D "$PGDATA" -R -X stream -c fast -P'

  # Configure primary connection
  printf "%s\n" \
    "primary_conninfo = 'host=primary port=5432 user=repl application_name=standby sslmode=verify-ca sslrootcert=/etc/pg-tls/ca.crt sslcert=/etc/pg-tls/repl.crt sslkey=/etc/pg-tls/repl.key'" \
    >> "$PGDATA/postgresql.auto.conf"
fi

# Start postgres. Serve SSL from the baked server cert (mirroring the primary's ssl
# flags) so that after promotion the wal-listener can re-target here over verify-ca mTLS.
exec docker-entrypoint.sh postgres \
  -c ssl=on \
  -c ssl_cert_file=/etc/pg-tls/server.crt \
  -c ssl_key_file=/etc/pg-tls/server.key \
  -c ssl_ca_file=/etc/pg-tls/ca.crt
