# wal-listener E2E tests

Hermetic, cloud-free end-to-end tests for the WAL receiver — a docker-compose stack driven
by POSIX sh (Docker, psql, curl ≥ 8.5 for SigV4, jq; no AWS); it tests the receiver's own guarantees.

## Topology

```
                          ┌───────────────────────────────┐
                          │          RustFS (S3)          │
                          │        s3://walg/cluster      │
                          └────────▲───────────────▲──────┘
                                   │               │
             archive_command       │               │   archive · dr-tail · fallback
             (walrus wal-push)     │               │   (walrus, from the receiver)
                                   │               │
   ┌───────────────────────────────┴─┐         ┌───┴──────────────────────────────┐
   │         primary (PG18)          │─stream─▶│      receiver (wal-listener)     │
   │  synchronous_standby_names =    │         │   durable sync acker (ANY-1)     │
   │     ANY 1 (standby, receiver)   │         │   control API :8444  (mTLS)      │
   └────────────────┬────────────────┘         └──────────────────────────────────┘
                    │ stream                   
   ┌────────────────▼────────────────┐
   │          standby (PG18)         │   quorum peer · application_name = standby
   └─────────────────────────────────┘

```

## Run

```sh
tests/e2e/run.sh                          # build images, run every test file
tests/e2e/run.sh -k stamp                 # tests whose name contains "stamp"
tests/e2e/run.sh tests/e2e/test_smoke.sh  # one file
sh tests/e2e/test_smoke.sh                # one file, images already built
```

The stack is rebuilt **per test file**, so a destructive scenario
can't leak into another file. First run is slow — it compiles the receiver + `walrus` CLI.

## Test files

- **`test_smoke.sh`** — quorum forms; primary archives to S3; conditional-PUT; `/v1/status` advances.
- **`test_component_down.sh`** — standby paused → sole-acker flip + credit-back; receiver SIGKILL → rejoins from its slot.
- **`test_upload_tail.sh`** — standby-behind: `POST /v1/upload` pushes the retained tail to `<prefix>/dr-tail/`.
- **`test_archive.sh`** — S3 down → back-pressure (ACK pinned, then released); primary archiver stalled → receiver fallback-archives.
- **`test_security.sh`** — control-API mTLS: a same-CA cert without the pinned DNS SAN (`repl`) and a missing cert refused; `cp`, which carries the SAN, accepted. Admin API: a missing cert refused on 8446, and plain 8445 serves `/healthz` but not `/validate-shutdown`.
- **`test_failover.sh`** — failover → RPO=0 (own fresh stack): stop primary, promote standby, `/v1/connect` retarget, receiver resumes on the new timeline.
- **`test_no_primary.sh`** — primary down: the receiver restarts, binds :8444, recovers its frontier from its own retained segments, and still delivers DR-tail; cold start advertises `0/0`.
- **`test_archive_request.sh`** — a DR-tail push also copies the stranded backlog into the main archive.
- **`test_disruption.sh`** — `GET /validate-shutdown` refuses a move while the receiver is the only acker.
- **`test_stamp.sh`** — primary lost → the frontier is stamped in S3, served after an empty-disk restart, removed once acks resume.

CI runs the suite via `.github/workflows/e2e.yml`.

### mTLS (default everywhere)
Mutual TLS with a self-signed CA (certs in [`../cert`](../cert)): replication is `hostssl … cert`
(CN→`repl`); the control API pins the client `CN=wal-listener-cp`.

### Conditional-PUT
The object store is RustFS (compose service still named `minio`). The fallback lane's
`put_if_absent` sends `If-None-Match: *`; the smoke test checks the store honours it.
