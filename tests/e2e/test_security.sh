#!/bin/sh
# Control API refuses any client cert lacking pinned DNS SAN
# (WAL_LISTENER_CONTROL_CLIENT_SUBJECT_NAME), even one from trusted CA. Chain, clientAuth
# and SAN pin all fail before any HTTP, so rejection is a curl error, not a status

# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

refused() {
  ip_of receiver >/dev/null
  if ctl_as "$1" GET /v1/status 2>/dev/null; then
    fail "status served to cert $1: $(cat "$BODY")"
  fi
}

# repl is a clientAuth cert from same CA without the SAN
test_control_rejects_a_trusted_cert_without_the_pinned_san() { refused repl; }

test_control_rejects_missing_client_cert() { refused none; }

# Guards against a false pass from an unreachable API
test_control_accepts_the_pinned_san() {
  [ "$(ctl GET /v1/status)" = 200 ] || fail "$(cat "$BODY")"
  [ "$(jbody 'has("lastAcceptedLsn")')" = true ] || fail "$(cat "$BODY")"
}

run_tests \
  test_control_rejects_a_trusted_cert_without_the_pinned_san \
  test_control_rejects_missing_client_cert \
  test_control_accepts_the_pinned_san
