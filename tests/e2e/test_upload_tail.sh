#!/bin/sh
# DR-tail, standby-behind lane: control plane drives `POST /v1/upload` so a promotion
# candidate can fetch the gap

# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

restore_standby() {
  unpause standby
  wait_streaming 90 || fail "standby did not rejoin"
}

test_standby_behind_receiver_uploads_dr_tail() {
  defer restore_standby
  pause standby
  churn primary churn_drtail 8000 512

  to_lsn=$(status_lsn)
  code=$(ctl_post /v1/upload "$(lsn_json "$to_lsn")")
  [ "$code" = 200 ] || fail "$(cat "$BODY")"
  [ "$(jbody .segments)" -ge 1 ] || fail "expected DR-tail segments uploaded, got $(cat "$BODY")"
  [ "$(lsn_int "$(jbody .pushedThroughLsn)")" -le "$(lsn_int "$to_lsn")" ] ||
    fail "pushed past requested $to_lsn: $(cat "$BODY")"

  s3_has cluster/dr-tail/ || fail "no dr-tail objects in S3: $(cat "$BODY")"
  undefer
}

run_tests test_standby_behind_receiver_uploads_dr_tail
