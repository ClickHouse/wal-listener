#!/bin/sh
# Build E2E images once, then run each test file on its own fresh compose stack
# Usage: run.sh [-k SUBSTRING] [test_*.sh ...]
# E2E_COV_BIN swaps in an instrumented wal-listener, E2E_PROF collects its profiles
set -eu
E2E=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$E2E/../.." && pwd)
CERT=$REPO/tests/cert

while getopts k: opt; do
  case $opt in
    k) export E2E_K="$OPTARG" ;;
    *) exit 2 ;;
  esac
done
shift $((OPTIND - 1))
[ $# -gt 0 ] || set -- "$E2E"/test_*.sh

# Images bake the PKI and pg scripts, this daemon cannot bind-mount host paths
"$CERT/gen-certs.sh"
ctx=$(mktemp -d)
trap 'rm -rf "$ctx"' EXIT
cp -R "$E2E/pg" "$ctx/pg-assets"
cp -R "$CERT/out" "$ctx/certs"
target=receiver
if [ -n "${E2E_COV_BIN:-}" ]; then
  install -m 755 "$E2E_COV_BIN" "$ctx/wal-listener"
  target=receiver-cov
fi
export DOCKER_BUILDKIT=1
# Receiver is the production image, receiver.Dockerfile overlays procps for pkill
docker build -f "$REPO/docker/Dockerfile" -t walg-e2e/receiver-base:test "$REPO"
docker build -f "$E2E/images/pg.Dockerfile" -t walg-e2e/pg:test "$ctx"
docker build -f "$E2E/images/receiver.Dockerfile" --target cert-seed -t walg-e2e/cert-seed:test "$ctx"
docker build -f "$E2E/images/receiver.Dockerfile" --target "$target" -t walg-e2e/receiver:test "$ctx"

export E2E_RESULTS="$ctx/results"
: >"$E2E_RESULTS"
rc=0
for f; do
  sh "$f" || rc=1
done

echo
grep -c '^PASS' "$E2E_RESULTS" | sed 's/$/ passed/'
if grep '^FAIL' "$E2E_RESULTS"; then
  rc=1
fi
exit "$rc"
