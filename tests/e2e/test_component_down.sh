#!/bin/sh
# Core faults, the receiver's headline HA guarantees. Each test restores the stack

# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

sole_is() {
  _sole=$(logs receiver | sed -n 's/.*sole_acker [A-Za-z0-9_]* -> \([A-Za-z0-9_]*\).*/\1/p' | tail -n 1)
  # Poller starts in batch mode and logs only changes
  [ "${_sole:-false}" = "$1" ]
}

# Verdict only changes after ~3 consecutive 500ms polls see the peer advance, so each
# phase keeps writing
test_standby_loss_keeps_quorum_and_flips_receiver_to_sole_acker() {
  # Stalled commit errors instead of hanging, a stall means quorum did not survive
  export PGOPTIONS='-c statement_timeout=15s'

  churn_for primary churn_sole 6
  poll 40 1 sole_is false || fail "receiver never reached batch mode with standby streaming and writes flowing"

  defer 'unpause standby'
  pause standby
  churn_for primary churn_sole 5
  poll 40 1 sole_is true || fail "receiver did not flip to sole-acker after standby was paused"
  undefer

  wait_streaming 90 || fail "standby did not rejoin"
  churn_for primary churn_sole 8
  poll 40 1 sole_is false || fail "receiver was not credited back to batch mode after standby returned"
}

# Standby covers ANY-1 meanwhile, receiver resumes from its slot's restart_lsn
test_receiver_crash_rejoins_from_slot() {
  before=$(frontier)
  restarts=$(restart_count receiver)

  crash receiver
  poll 60 1 restarted "$restarts" || fail "receiver container did not restart, crash was a no-op"
  wait_streaming 120 || fail "receiver did not rejoin pg_stat_replication after crashing"

  churn primary churn_crash 20000 256
  poll 60 1 frontier_past "$before" || fail "receiver frontier did not advance past $(printf '%#x' "$before") after rejoin"
}

run_tests \
  test_standby_loss_keeps_quorum_and_flips_receiver_to_sole_acker \
  test_receiver_crash_rejoins_from_slot
