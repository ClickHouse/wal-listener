#!/bin/sh
# Receiver comes up, serves its frontier, and delivers DR-tail with no primary reachable

# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

PARTIAL_DIR=/var/lib/walg/partials

# Frontier once it stops moving for 6s. Losing primary makes receiver finalize its
# in-flight partial, raising it one last time
settled_status() {
  last=$(status_lsn || :)
  since=$(now)
  end=$((since + 90))
  while [ "$(now)" -lt "$end" ]; do
    sleep 1
    cur=$(status_lsn || :)
    if [ "$cur" != "$last" ]; then
      last=$cur
      since=$(now)
    elif [ $(($(now) - since)) -ge 6 ]; then
      break
    fi
  done
  echo "$last"
}

restore_primary() {
  start primary
  wait_streaming 180 || fail "stack did not recover after primary came back"
}

# Receiver holds acked WAL, primary is gone, receiver restarts. It must bind :8444,
# report a frontier recovered from its own disk, and push its tail, that push is the
# failover path
test_receiver_restarts_and_serves_dr_tail_with_the_primary_down() {
  churn primary churn_noprimary 8000 512
  defer restore_primary
  stop primary
  before=$(settled_status)
  [ -n "$before" ] && [ "$(lsn_int "$before")" -gt 0 ] || fail "no frontier held before restart: $before"

  restarts=$(restart_count receiver)
  crash receiver
  poll 60 1 restarted "$restarts" || fail "receiver never went down, scenario did not run"

  poll 90 1 status_lsn >/dev/null ||
    fail "control API never bound with primary down, receiver unreachable exactly when control plane needs its frontier"

  # A crash loop would pass a single probe
  settled=$(restart_count receiver)
  sleep 20
  after_restarts=$(restart_count receiver)
  [ "$after_restarts" = "$settled" ] ||
    fail "receiver is crash-looping with primary down (restarts $settled -> $after_restarts)"
  after=$(status_lsn) || fail "control API dropped after settling"

  # Losing primary stamped recovery.mark, so in-flight partial's fsynced LSN survives
  # restart instead of rounding down to segment boundary
  [ "$after" = "$before" ] || fail "recovered frontier $after does not match frontier held at $before"

  code=$(ctl_post /v1/upload "$(lsn_json "$after")")
  [ "$code" = 200 ] || fail "$(cat "$BODY")"
  [ "$(jbody .segments)" -ge 1 ] || fail "nothing delivered to DR-tail lane: $(cat "$BODY")"
  [ "$(lsn_int "$(jbody .pushedThroughLsn)")" -le "$(lsn_int "$after")" ] ||
    fail "pushed past $after: $(cat "$BODY")"

  s3_has cluster/dr-tail/ || fail "no dr-tail objects in S3: $(cat "$BODY")"
  undefer
}

# Receiver holding nothing answers 0/0 rather than inventing a frontier from primary's
# position, so a promote cannot be gated on WAL it lacks
test_cold_start_with_no_primary_binds_and_advertises_no_frontier() {
  restarts=$(restart_count receiver)
  defer restore_primary
  # Stop primary first so no WAL arrives between wipe and kill. Settle so the
  # in-flight partial's finalize does not land after the wipe
  stop primary
  sleep 5
  exec_in receiver sh -c "rm -rf $PARTIAL_DIR/*" || fail "could not wipe retained WAL"
  # No stamp either, a stamp is served instead (test_stamp.sh)
  code=$(s3 DELETE /cluster/listener-state.json)
  case $code in 2??) ;; *) fail "stamp delete returned $code: $(cat "$BODY")" ;; esac
  crash receiver
  poll 60 1 restarted "$restarts" || fail "receiver never went down, scenario did not run"

  poll 90 1 status_lsn >/dev/null || fail "control API never bound on a cold start with no primary"
  lsn=$(status_lsn)
  [ "$lsn" = 0/0 ] || fail "cold start must advertise no frontier, got $lsn"

  code=$(ctl_post /v1/upload "$(lsn_json 0/1000000)")
  [ "$code" = 409 ] || fail "$code $(cat "$BODY")"
  [ "$(jbody .lastAcceptedLsn)" = 0/0 ] || fail "$(cat "$BODY")"
  undefer
}

run_tests \
  test_receiver_restarts_and_serves_dr_tail_with_the_primary_down \
  test_cold_start_with_no_primary_binds_and_advertises_no_frontier
