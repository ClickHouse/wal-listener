#!/bin/bash
# Runs once during the primary's initdb (as postgres, temp server up). Creates the
# role the standby + receiver connect as, and opens pg_hba for them.
#
# For simplicity: `repl` is SUPERUSER.
set -euo pipefail

echo "10-ha.sh: creating repl role + arming the ANY-1 quorum"

# Setup replication role and standby names
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -c "CREATE ROLE repl WITH LOGIN REPLICATION SUPERUSER;" \
  -c "ALTER SYSTEM SET synchronous_standby_names = 'ANY 1 (standby, receiver)';"

echo "10-ha.sh: opening pg_hba for repl over TLS (PREPEND so these win over the image's"
echo "         default 'host all all all scram-sha-256' — pg_hba is first-match-wins)"

hba="$PGDATA/pg_hba.conf"
{
  echo "# E2E: standby + receiver stream as repl over mTLS (client-cert auth, top priority)."
  echo "hostssl all          repl   0.0.0.0/0   cert"
  echo "hostssl replication  repl   0.0.0.0/0   cert"
  cat "$hba"
} > "$hba.new" && mv "$hba.new" "$hba"

echo "10-ha.sh: done"
