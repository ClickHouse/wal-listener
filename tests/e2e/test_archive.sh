#!/bin/sh
# Object store down. Retention budget is 128 MiB, 8 segments (see compose). Store is
# stopped rather than paused so fallback archive attempts fail fast instead of hanging
# the sweep

# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

bp_is() {
  [ "$(logs receiver | awk '
    /back-pressure ENGAGED/ { s = "engaged" }
    /back-pressure released/ { s = "released" }
    END { print s }')" = "$1" ]
}

# Receiver can neither prune nor fallback-upload, so past budget it pins ACK. Once
# store returns, primary drains its backlog, receiver prunes and releases
test_backpressure_engages_when_object_store_down_and_releases_after() {
  defer 'start minio'
  stop minio
  churn primary churn_bp 16000 1024 12
  poll 150 3 bp_is engaged || fail "receiver did not engage back-pressure while over budget with S3 down"
  undefer

  churn primary churn_bp 16000 1024 2
  poll 210 3 bp_is released || fail "back-pressure did not release after S3 returned and backlog drained"
}

# Stalled primary archiver freezes last_archived_wal, receiver sees stall and backlog
# past ~2/3 of budget and fallback-archives. With primary archiver off, new archive
# objects can only be the receiver's
test_fallback_archival_uploads_when_primary_archiver_stalls() {
  before=$(s3_count cluster/wal_)
  # RESET restores command line `walrus wal-push %p`
  defer 'sql primary "ALTER SYSTEM RESET archive_command" "SELECT pg_reload_conf()" >/dev/null'
  sql primary "ALTER SYSTEM SET archive_command = 'false'" "SELECT pg_reload_conf()" >/dev/null
  churn primary churn_fallback 16000 1024 7
  poll 180 5 s3_has cluster/wal_ $((before + 1)) ||
    fail "receiver did not fallback-archive backlog while primary archiver was stalled"
  undefer
}

run_tests \
  test_backpressure_engages_when_object_store_down_and_releases_after \
  test_fallback_archival_uploads_when_primary_archiver_stalls
