#!/bin/sh
# Disruption gating. Receiver is a synchronous quorum acker: removing it while it is the
# sole live acker leaves primary nobody to satisfy synchronous_commit. `GET
# /validate-shutdown` on admin port is the pod's fail-closed veto, orchestrator ANDs it
# with its own verdict before evicting
#
# Credit back to non-sole-acker needs peer flush LSN to advance on PEER_CREDIT_POLLS
# consecutive 500ms polls, so waits on a movable verdict keep writing

# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

# Receiver's compiled-in stability window, no knob shortens it
STABLE_S=15
WRITE="INSERT INTO churn_disruption SELECT g, repeat('x', 512) FROM generate_series(1, 200) g;"
RESTORE='writer_stop; start standby; wait_streaming 180 || :'

verdict() { [ "$(adm /validate-shutdown 2>/dev/null)" = 200 ]; }
allowed() { verdict && [ "$(jbody .allowed)" = true ]; }
blocked() { verdict && [ "$(jbody .allowed)" = false ]; }

test_receiver_permits_a_move_only_when_a_peer_covers_the_quorum() {
  sql primary "CREATE TABLE IF NOT EXISTS churn_disruption (i int, pad text)" >/dev/null
  defer "$RESTORE"

  writer_start primary "$WRITE"
  poll 120 0.3 allowed || fail "healthy stack never became movable: $(cat "$BODY")"
  writer_stop

  stop standby
  poll 60 1 blocked || fail "receiver still permits a move after losing its only peer acker"
  [ "$(jbody .reason)" = sole-sync-acker ] || fail "$(cat "$BODY")"
  [ "$(jbody .retryAfterSeconds)" -gt 0 ] || fail "blocked verdict must say when to retry: $(cat "$BODY")"
  undefer
}

# AZ move: control plane provisions standby and immediately wants the pod moved. Receiver
# must not consent the instant the peer reappears, it serves the remaining window so
# caller can requeue precisely
test_a_returned_standby_must_hold_before_the_receiver_is_movable() {
  sql primary "CREATE TABLE IF NOT EXISTS churn_disruption (i int, pad text)" >/dev/null
  defer "$RESTORE"

  stop standby
  poll 60 1 blocked || fail "receiver still permits a move after losing its only peer acker"
  start standby
  wait_streaming 180 || fail "standby did not rejoin"

  writer_start primary "$WRITE"
  saw_countdown=false
  end=$(($(now) + 120))
  while [ "$(now)" -lt "$end" ]; do
    if verdict; then
      [ "$(jbody .allowed)" = true ] && break
      case $(jbody .reason) in
        sole-sync-acker-recent | stream-change-recent)
          saw_countdown=true
          retry=$(jbody .retryAfterSeconds)
          [ "$retry" -gt 0 ] && [ "$retry" -le $STABLE_S ] || fail "$(cat "$BODY")"
          ;;
      esac
    fi
    sleep 0.3
  done
  writer_stop

  allowed || fail "receiver never became movable after standby returned: $(cat "$BODY")"
  $saw_countdown || fail "never observed stability window served as a countdown"
  undefer
}

run_tests \
  test_receiver_permits_a_move_only_when_a_peer_covers_the_quorum \
  test_a_returned_standby_must_hold_before_the_receiver_is_movable
