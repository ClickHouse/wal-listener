#!/bin/sh
# Listener stamps how far it acked in object storage when it loses the primary. A dead
# host is a network cut: no FIN and no ACKs. A paused container still ACKs

# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

PARTIAL_DIR=/var/lib/walg/partials

KEY=/cluster/listener-state.json
NET=walg-e2e_default
PRIMARY=walg-e2e-primary-1

vanish() { docker network disconnect "$NET" "$PRIMARY"; }
come_back() { docker network connect --alias primary "$NET" "$PRIMARY"; }

# Stamp JSON, exit 1 when absent, 2 on any other failure
stamp() {
  _st=$(s3 GET "$KEY") || return 2
  case $_st in
    200) cat "$BODY" ;;
    404) grep -q '<Code>NoSuchKey</Code>' "$BODY" && return 1 || return 2 ;;
    *) return 2 ;;
  esac
}

wait_stamp() {
  poll 90 1 stamp >/dev/null || fail "no stamp"
  stamp | jq -cS .
}

unstamped() {
  if stamp >/dev/null; then return 1; else [ $? -eq 1 ]; fi
}

# Removed once acks resume. On return the old walsender must time out first
wait_unstamped() { poll 120 1 unstamped || fail "still stamped: $(stamp)"; }

flushed_past() {
  _fl=$(sql "$1" "SELECT flush_lsn - '0/0' FROM pg_stat_replication WHERE application_name = 'receiver' AND flush_lsn IS NOT NULL")
  [ "${_fl:-0}" -gt "$2" ]
}

write() {
  sql "$1" "CREATE TABLE IF NOT EXISTS stamp_probe (n int, pad text)" \
    "INSERT INTO stamp_probe SELECT g, repeat('x', 256) FROM generate_series(1, 5000) g" >/dev/null
}

test_stamps_when_the_primary_vanishes_and_unstamps_on_return() {
  write primary
  poll 60 1 flushed_past primary 0 || fail "receiver never flushed"
  acked=$(sql primary "SELECT flush_lsn - '0/0' FROM pg_stat_replication WHERE application_name = 'receiver'")

  defer come_back
  vanish
  s=$(wait_stamp)
  [ "$(echo "$s" | jq .timeline)" -ge 1 ] || fail "$s"
  stamped=$(echo "$s" | jq -r .frontier)
  [ "$(lsn_int "$stamped")" -ge "$acked" ] || fail "stamp must cover every ack: $s, acked $acked"
  s3_has cluster/dr-tail/ || fail "no dr-tail objects in S3: $(cat "$BODY")"
  undefer

  wait_unstamped
  write primary
  poll 60 1 flushed_past primary "$(lsn_int "$stamped")" || fail "receiver did not flush past stamp $stamped"
}

# New process holds nothing, so it vouches for the stamp instead of 0/0: that lets the
# control plane fail over without reaching the old listener
test_an_empty_disk_restart_keeps_and_serves_the_dead_primarys_stamp() {
  write primary
  restarts=$(restart_count receiver)
  defer come_back
  vanish
  s=$(wait_stamp)
  stamped=$(echo "$s" | jq -r .frontier)
  exec_in receiver sh -c "rm -rf $PARTIAL_DIR/*"
  crash receiver
  poll 60 1 restarted "$restarts" || fail "receiver never went down"
  # Past TCP user timeout
  sleep 30
  [ "$(stamp | jq -cS .)" = "$s" ] || fail "process holding nothing overwrote stamp: $(stamp)"
  [ "$(status_lsn)" = "$stamped" ] || fail "status does not serve stamp: $(cat "$BODY")"
  code=$(ctl_post /v1/upload "$(lsn_json "$stamped")")
  [ "$code" = 200 ] || fail "$(cat "$BODY")"
  [ "$(jbody .pushedThroughLsn)" = "$stamped" ] || fail "$(cat "$BODY")"
  undefer
  wait_unstamped
}

# Test only: every PUT then fails at once with NoSuchBucket
drop_bucket() {
  s3_keys "" >"$TMP/keys"
  while IFS= read -r k; do
    s3 DELETE "/$k" >/dev/null
  done <"$TMP/keys"
  [ "$(s3 DELETE "")" = 204 ] || fail "bucket delete: $(cat "$BODY")"
}

# Every stamp fails while primary is gone. A re-target to a primary not yet reachable
# must not stamp the old primary's WAL under the new name. Runs last, drops bucket
test_a_retarget_while_unstamped_never_stamps_the_new_primary() {
  write primary
  drop_bucket
  defer 'ctl_post /v1/connect "{\"host\":\"primary\",\"port\":\"5432\"}" >/dev/null || :; come_back'
  vanish
  # Past TCP user timeout, stamps failing
  sleep 35
  code=$(ctl_post /v1/connect '{"host":"10.255.255.1","port":"5432"}')
  [ "$code" = 200 ] || fail "$(cat "$BODY")"
  [ "$(s3 PUT "")" = 200 ] || fail "bucket create: $(cat "$BODY")"
  sleep 15
  unstamped || fail "stamped: $(stamp)"
  undefer
}

run_tests \
  test_stamps_when_the_primary_vanishes_and_unstamps_on_return \
  test_an_empty_disk_restart_keeps_and_serves_the_dead_primarys_stamp \
  test_a_retarget_while_unstamped_never_stamps_the_new_primary
