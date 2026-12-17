#!/bin/sh
# DR-tail request promotes backlog into main archive. Control plane only pushes a DR-tail
# when the primary is unavailable or being promoted away from, so the primary will not
# archive that backlog. dr-tail/ is read only by the promoting candidate, without a copy
# in wal_005/ every later replacement standby, PITR or clone hits a permanent hole
#
# Staging: stop store so `walrus wal-push` fails, churn a small backlog, pause primary so
# it never archives it, start store. Any new main archive object is then the receiver's.
# Pause rather than stop: a SIGSTOPped primary keeps TCP open and never answers, which
# regression-tests the poller's CONTROL_QUERY_TIMEOUT bound
#
# ALTER SYSTEM SET archive_command does not work here: compose passes it on command line,
# which wins over postgresql.auto.conf. Own stack keeps the receiver's backlog empty, the
# other archive tests churn enough to trip the stall heuristic

# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

# One sweep interval (DISK_MANAGER_INTERVAL 30s) plus margin
QUIET_WINDOW_S=38

archiver_failed() {
  [ "$(sql primary 'SELECT failed_count FROM pg_stat_archiver')" -gt 0 ]
}

# Main archive gained keys beyond $TMP/before. Not dr-tail/, that lane already worked
archive_grew() {
  s3_keys cluster/wal_ >"$TMP/now" || return
  [ -n "$(comm -13 "$TMP/before" "$TMP/now")" ]
}

restore() {
  if $paused; then unpause primary; fi
  start minio
}

test_dr_tail_request_promotes_the_backlog_into_the_main_archive() {
  paused=false
  defer restore
  stop minio
  # Small inserts so pg_switch_wal controls segment count exactly. Backlog must stay well
  # under the stall trigger (~5 of 8 segments) or the stall heuristic archives it alone
  churn primary churn_archive_request 2000 512 2

  # Archiver picks up .ready asynchronously
  poll 60 2 archiver_failed || fail "primary's archiver never failed with S3 down, no backlog staged"

  pause primary
  paused=true
  start minio

  s3_keys cluster/wal_ >"$TMP/before"
  mark=$(($(logs receiver | wc -c)))

  # Precondition: nothing else writes main archive for longer than a sweep. Necessity of
  # the signal rests on backlog staying under stall trigger, checked by disarming the
  # signal and confirming this test then fails
  if poll $QUIET_WINDOW_S 3 archive_grew; then
    fail "main archive grew before any DR-tail request:
$(comm -13 "$TMP/before" "$TMP/now")
$(logs_since "$mark" | tail -c 2000)"
  fi

  to_lsn=$(status_lsn)
  code=$(ctl_post /v1/upload "$(lsn_json "$to_lsn")")
  [ "$code" = 200 ] || fail "$(cat "$BODY")"
  [ "$(jbody .archiveRequested)" = true ] || fail "$(cat "$BODY")"

  # Poller consumes the flag on its next 500ms tick, no full sweep interval needed
  poll 90 2 archive_grew || fail "DR-tail request did not promote backlog into main archive:
$(logs_since "$mark" | tail -c 3000)"

  # Disk manager tags the sweep with its reason, so the request drove it, not the stall
  # heuristic
  logs_since "$mark" | grep -qF 'fallback archival (DR-tail request)' ||
    fail "archival was not attributed to DR-tail request:
$(logs_since "$mark" | tail -c 3000)"

  poll 60 2 eval 'logs_since "$mark" | grep -qF "DR-tail archive request satisfied"' ||
    fail "DR-tail archive request was never retired:
$(logs_since "$mark" | tail -c 3000)"
  undefer
}

run_tests test_dr_tail_request_promotes_the_backlog_into_the_main_archive
