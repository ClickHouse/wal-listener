#!/bin/sh
# Substrate before fault scenarios: receiver joins a PG18 ANY-1 sync quorum, primary
# archives via `walrus wal-push`, store honors `If-None-Match: *`, frontier advances

# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

test_stack_reaches_any1_quorum() {
  for name in standby receiver; do
    st=$(sql primary "SELECT state || ' ' || sync_state FROM pg_stat_replication WHERE application_name = '$name'")
    case $st in
      # ANY N reports quorum, guard against an accidental async config
      'streaming sync' | 'streaming quorum') ;;
      '') fail "$name not streaming" ;;
      *) fail "$name state sync_state=$st" ;;
    esac
  done
}

test_primary_archives_to_s3() {
  sql primary "CREATE TABLE IF NOT EXISTS t (i int)" \
    "INSERT INTO t SELECT generate_series(1, 20000)" "SELECT pg_switch_wal()" >/dev/null
  poll 90 1 s3_has cluster/wal_005/ ||
    fail "no WAL segments archived to s3://walg/cluster/wal_005/, check primary's archive_command (walrus wal-push) and object store"
}

# Hard gate for fallback lane: wal-rus put_if_absent sends `If-None-Match: *`
test_minio_supports_conditional_put() {
  key=/conditional-put-probe/obj
  code=$(s3 PUT $key -H 'If-None-Match: *' --data-binary first)
  [ "$code" = 200 ] || fail "first conditional PUT returned $code: $(cat "$BODY")"
  code=$(s3 PUT $key -H 'If-None-Match: *' --data-binary second)
  [ "$code" = 412 ] || fail "second conditional PUT returned $code, store lacks wildcard conditional PUT: $(cat "$BODY")"
  [ "$(s3 GET $key)" = 200 ] && [ "$(cat "$BODY")" = first ] || fail "probe object overwritten: $(cat "$BODY")"
}

# Prometheus sample $1 compared with awk expression "$2 $3"
sample() {
  awk -v n="$1" -v op="$2" -v b="$3" '
    $1 == n { found = 1; a = $2 + 0 }
    END {
      if (!found) exit 1
      exit !((op == ">" && a > b) || (op == "<" && a < b))
    }' "$BODY" || fail "$1 not $2 $3 in:
$(cat "$BODY")"
}

test_admin_metrics_expose_receiver_state() {
  sql primary "CREATE TABLE IF NOT EXISTS m (i int)" "INSERT INTO m SELECT generate_series(1, 20000)" >/dev/null

  code=$(adm /metrics -D "$TMP/headers")
  [ "$code" = 200 ] || fail "metrics returned $code: $(cat "$BODY")"
  grep -qi '^content-type: *text/plain' "$TMP/headers" || fail "$(cat "$TMP/headers")"

  for name in \
    wal_listener_fsynced_lsn_bytes \
    wal_listener_archived_lsn_bytes \
    wal_listener_sole_acker_ms_total \
    wal_listener_back_pressure_engaged \
    wal_listener_heartbeat_age_ms \
    wal_listener_fsyncs_total \
    wal_listener_fsync_us_total; do
    grep -q "^# TYPE $name " "$BODY" || fail "$name missing from /metrics:
$(cat "$BODY")"
  done

  sample wal_listener_fsynced_lsn_bytes '>' 0
  sample wal_listener_fsyncs_total '>' 0
  sample wal_listener_fsync_us_total '>' 0
  # Streaming, so well inside 50s liveness window
  sample wal_listener_heartbeat_age_ms '<' 50000
}

test_control_status_frontier_advances() {
  before=$(frontier)
  churn primary churn 50000 512
  poll 30 1 frontier_past "$before" || fail "receiver frontier did not advance past $(printf '%#x' "$before")"
}

run_tests \
  test_stack_reaches_any1_quorum \
  test_primary_archives_to_s3 \
  test_minio_supports_conditional_put \
  test_admin_metrics_expose_receiver_state \
  test_control_status_frontier_advances
