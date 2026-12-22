# shellcheck shell=sh
# Sourced by each test_*.sh. Clients reach services by container IP and container port:
# published ports bind on the Docker daemon host, which a docker-outside-of-docker
# devcontainer cannot reach. IPs are resolved per call, a container revived by its
# restart policy can take an address another service just released

export LC_ALL=C
E2E=$(cd "$(dirname "$0")" && pwd)
CERT=$E2E/../cert/out
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
BODY=$TMP/body

dc() { docker compose -f "$E2E/compose.yaml" "$@"; }

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

now() { date +%s; }

# Run "$@" every $2 seconds until it succeeds or $1 seconds pass
poll() {
  _poll_end=$(($(now) + $1))
  _poll_every=$2
  shift 2
  until "$@"; do
    [ "$(now)" -lt "$_poll_end" ] || return 1
    sleep "$_poll_every"
  done
}

# Run $1 on test exit, or now via undefer
defer() {
  _deferred=$1
  trap 'eval "$_deferred"' EXIT
}

undefer() {
  trap - EXIT
  eval "$_deferred"
}

# --- containers ---

ip_of() {
  _ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "walg-e2e-$1-1") || return
  [ -n "$_ip" ] || {
    echo "no compose-network IP for $1" >&2
    return 1
  }
  echo "$_ip"
}

pause() { dc pause "$1"; }
unpause() { dc unpause "$1"; }
# Refuses connections fast, where pause leaves them hanging
stop() { dc stop "$1"; }

healthy() {
  [ "$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}healthy{{end}}' "walg-e2e-$1-1")" = healthy ]
}

# Same container, so baked state survives. compose start does not wait for health
start() {
  dc start "$1"
  poll 60 0.5 healthy "$1" || fail "$1 not healthy 60s after start"
}

# SIGKILL from inside: service runs under Docker's init, kernel drops SIGKILL aimed at
# PID 1 from its own namespace. Child exits non-zero so `restart: on-failure` revives
# it, unlike docker kill/stop. Revived container may take a different IP
crash() { dc exec -T "$1" pkill -KILL -x "${2:-wal-listener}" || :; }

exec_in() { dc exec -T "$@"; }

restart_count() { docker inspect -f '{{.RestartCount}}' "walg-e2e-$1-1"; }

restarted() { [ "$(restart_count receiver)" -gt "$1" ]; }

logs() { dc logs --no-color "$1" 2>/dev/null; }

# Receiver logs past byte offset $1
logs_since() { logs receiver | tail -c +$(($1 + 1)); }

# --- postgres ---

# psql as postgres on service $1, stdin and every -c in one session
pg() {
  _pg_host=$(ip_of "$1") || return
  shift
  PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 psql -X -q -A -t -v ON_ERROR_STOP=1 \
    -h "$_pg_host" -U postgres -d postgres "$@"
}

# Each statement autocommits
sql() {
  _sql_svc=$1
  shift
  for _q; do
    set -- "$@" -c "$_q"
    shift
  done
  pg "$_sql_svc" "$@"
}

# $5 (default 1) rounds of inserting $3 rows of $4 byte pad then switching segment
churn() {
  sql "$1" "CREATE TABLE IF NOT EXISTS $2 (i int, pad text)" >/dev/null
  _churn_n=${5:-1}
  while [ "$_churn_n" -gt 0 ]; do
    sql "$1" "INSERT INTO $2 SELECT g, repeat('x', $4) FROM generate_series(1, $3) g" \
      "SELECT pg_switch_wal()" >/dev/null
    _churn_n=$((_churn_n - 1))
  done
}

# Commit continuously for $3 seconds on one session
churn_for() {
  _cf_end=$(($(now) + $3))
  {
    echo "CREATE TABLE IF NOT EXISTS $2 (i int, pad text);"
    while [ "$(now)" -lt "$_cf_end" ]; do
      echo "INSERT INTO $2 SELECT g, repeat('x', 256) FROM generate_series(1, 2000) g;"
      sleep 0.1
    done
  } | pg "$1" >/dev/null
}

# Commit $2 on $1 every 0.2s in background until writer_stop
writer_start() {
  rm -f "$TMP/writer.stop"
  while [ ! -e "$TMP/writer.stop" ]; do
    echo "$2"
    sleep 0.2
  done | pg "$1" >/dev/null &
  _writer=$!
}

writer_stop() {
  [ -n "${_writer:-}" ] || return 0
  : >"$TMP/writer.stop"
  wait "$_writer" || :
  _writer=
}

# Both quorum members stream from primary. replay_lsn excludes the standby's
# pg_basebackup WAL stream, which shows up as application_name=standby but never replays
quorum_streaming() {
  [ "$(sql primary "SELECT string_agg(application_name, ',' ORDER BY application_name)
    FROM pg_stat_replication WHERE state = 'streaming' AND replay_lsn IS NOT NULL
    AND application_name IN ('standby', 'receiver')")" = receiver,standby ]
}

wait_streaming() { poll "$1" 2 quorum_streaming; }

# pg_lsn text as integer
lsn_int() {
  case ${1%/*} in '' | *[!0-9A-Fa-f]*) return 1 ;; esac
  case ${1#*/} in '' | *[!0-9A-Fa-f]*) return 1 ;; esac
  echo $(((0x${1%/*} << 32) | 0x${1#*/}))
}

lsn_json() { jq -nc --arg l "$1" '{toLsn: $l}'; }

# --- http, body lands in $BODY, status code on stdout ---

jbody() { jq -r "$1" "$BODY"; }

# mTLS on port $1 presenting cert $2 (cp, repl, or none). Server cert carries
# DNS:receiver, so --resolve keeps hostname verification
mtls_as() {
  _ctl_ip=$(ip_of receiver) || return
  _ctl_port=$1 _ctl_cert=$2 _ctl_url=https://receiver:$1$4
  _ctl_method=$3
  shift 4
  [ "$_ctl_cert" = none ] || set -- --cert "$CERT/$_ctl_cert.crt" --key "$CERT/$_ctl_cert.key" "$@"
  curl -sS --max-time 5 -o "$BODY" -w '%{http_code}' --cacert "$CERT/ca.crt" \
    --resolve "receiver:$_ctl_port:$_ctl_ip" -X "$_ctl_method" "$_ctl_url" "$@"
}

# Control API presenting cert $1
ctl_as() { mtls_as 8444 "$@"; }

ctl() { ctl_as cp "$@"; }

ctl_post() { ctl POST "$1" -H 'content-type: application/json' --data-binary "$2"; }

frontier() {
  [ "$(ctl GET /v1/status)" = 200 ] || return
  lsn_int "$(jbody .lastAcceptedLsn)"
}

frontier_past() {
  _fp=$(frontier) && [ "$_fp" -gt "$1" ]
}

# lastAcceptedLsn, failing while control API is unreachable
status_lsn() {
  [ "$(ctl GET /v1/status 2>/dev/null)" = 200 ] && jbody .lastAcceptedLsn
}

# Admin API over mTLS with the cp cert (the e2e pins the same SAN for both APIs)
adm() {
  _adm_path=$1
  shift
  mtls_as 8446 cp GET "$_adm_path" "$@"
}

# Admin API's plain-HTTP port, which serves only the probes
adm_plain() {
  _adm_ip=$(ip_of receiver) || return
  _adm_path=$1
  shift
  curl -sS --max-time 5 -o "$BODY" -w '%{http_code}' "http://$_adm_ip:8445$_adm_path" "$@"
}

# --- s3, bucket walg ---

s3() {
  _s3_ip=$(ip_of minio) || return
  _s3_method=$1 _s3_path=$2
  shift 2
  curl -sS --max-time 10 --aws-sigv4 aws:amz:us-east-1:s3 --user walg:walg-secret \
    -o "$BODY" -w '%{http_code}' -X "$_s3_method" "http://$_s3_ip:9000/walg$_s3_path" "$@"
}

s3_list() { [ "$(s3 GET "?list-type=2&prefix=$1")" = 200 ]; }

s3_count() {
  s3_list "$1" || return
  tr '<' '\n' <"$BODY" | sed -n 's/^KeyCount>//p'
}

# At least $2 (default 1) keys under prefix $1
s3_has() {
  _s3n=$(s3_count "$1") && [ "$_s3n" -ge "${2:-1}" ]
}

# Sorted keys, XML escapes keys so none contain '<'
s3_keys() {
  s3_list "$1" || return
  tr '<' '\n' <"$BODY" | sed -n 's/^Key>//p' | sort
}

ensure_bucket() {
  _eb=$(s3 PUT "") || return
  [ "$_eb" = 200 ] || grep -qE 'BucketAlready(OwnedByYou|Exists)' "$BODY"
}

# --- stack per test file ---

stack_ready() {
  [ "$(sql standby 'SELECT pg_is_in_recovery()')" = t ] && quorum_streaming
}

# Readiness gates on standby first: until its server is up, primary's
# pg_stat_replication cannot be trusted to describe it
stack_up() {
  dc up -d || return
  poll 90 1 ensure_bucket 2>/dev/null || {
    echo "could not create bucket" >&2
    return 1
  }
  poll 240 2 stack_ready 2>/dev/null || {
    stack_ready
    echo "stack did not reach ANY-1 quorum" >&2
    return 1
  }
}

stack_down() {
  if [ -n "${E2E_PROF:-}" ]; then
    # Profile is written on clean exit, SIGTERM gives one
    dc stop -t 30 receiver
    docker cp walg-e2e-receiver-1:/tmp/cov "$E2E_PROF/$(basename "$0" .sh)" || :
  fi
  if [ "$1" -ne 0 ]; then
    for _svc in primary standby receiver minio; do
      printf '\n----- %s logs -----\n' "$_svc"
      logs "$_svc"
    done
  fi
  dc down -v --remove-orphans
}

# Run tests in order on one fresh stack, each in a subshell so exit and traps stay
# contained. E2E_K filters by substring, E2E_RESULTS collects outcomes
run_tests() {
  _file=$(basename "$0")
  for _t; do
    case $_t in *"${E2E_K:-}"*) set -- "$@" "$_t" ;; esac
    shift
  done
  [ $# -gt 0 ] || exit 0
  _failed=0
  if stack_up; then
    _up=0
  else
    _up=1
  fi
  for _t; do
    if [ "$_up" -eq 0 ]; then
      echo "=== $_file::$_t"
      (
        set -eu
        "$_t"
      )
      _rc=$?
    else
      _rc=1
    fi
    if [ "$_rc" -eq 0 ]; then
      _res=PASS
    else
      _res=FAIL
      _failed=1
    fi
    echo "--- $_res $_file::$_t"
    [ -z "${E2E_RESULTS:-}" ] || echo "$_res $_file::$_t" >>"$E2E_RESULTS"
  done
  stack_down "$_failed"
  exit "$_failed"
}
