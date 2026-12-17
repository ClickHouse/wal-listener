#!/bin/sh
# Primary failover with RPO=0, no control plane. Destructive: stops primary and promotes
# standby, own stack keeps that from leaking. Standby is a synchronous quorum member so
# holds every committed row. Receiver is re-targeted via `POST /v1/connect` without
# restart and resumes over verify-ca mTLS, which needs promoted node serving SSL (see
# pg/standby-entrypoint.sh)

# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

not_in_recovery() { [ "$(sql "$1" 'SELECT pg_is_in_recovery()')" = f ]; }

receiver_streams_from() {
  [ -n "$(sql "$1" "SELECT 1 FROM pg_stat_replication WHERE state = 'streaming' AND application_name = 'receiver'")" ]
}

# A control loop still dialling the demoted host shows in /v1/status instead of
# silently degrading sole-acker and retention
targets() {
  _h=$(ip_of "$1") && [ "$(ctl GET /v1/status)" = 200 ] || return
  case $(jbody '.targetPrimary // ""') in "$_h"*) ;; *) return 1 ;; esac
}

test_failover_promote_standby_retarget_receiver_rpo_zero() {
  committed=$(sql primary "CREATE TABLE IF NOT EXISTS rpo_probe (n int PRIMARY KEY)" \
    "INSERT INTO rpo_probe SELECT g FROM generate_series(1, 500) g ON CONFLICT DO NOTHING" \
    "SELECT max(n) FROM rpo_probe")
  [ "$committed" = 500 ] || fail "committed=$committed"

  stop primary
  sql standby "SELECT pg_promote(wait => true, wait_seconds => 60)" >/dev/null
  poll 60 1 not_in_recovery standby || fail "standby did not leave recovery after pg_promote"

  recovered=$(sql standby "SELECT max(n) FROM rpo_probe")
  [ "$recovered" = "$committed" ] || fail "RPO breach: promoted primary has max(n)=$recovered, committed=$committed"

  code=$(ctl_post /v1/connect "$(jq -nc --arg h "$(ip_of standby)" '{host: $h}')")
  [ "$code" = 200 ] || fail "$(cat "$BODY")"
  poll 120 1 receiver_streams_from standby ||
    fail "receiver did not resume streaming from promoted primary after /v1/connect"
  poll 60 1 targets standby || fail "status still reports old target: $(cat "$BODY")"

  before=$(frontier)
  sql standby "INSERT INTO rpo_probe SELECT g FROM generate_series(501, 4000) g ON CONFLICT DO NOTHING" \
    "SELECT pg_switch_wal()" >/dev/null
  poll 90 1 frontier_past "$before" ||
    fail "receiver frontier did not advance past $(printf '%#x' "$before") after re-targeting"
}

run_tests test_failover_promote_standby_retarget_receiver_rpo_zero
