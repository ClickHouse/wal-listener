# wal-listener E2E tests

Hermetic, cloud-free end-to-end tests for the WAL receiver — a docker-compose stack driven
by pytest (Docker + Python only, no AWS). Complements the EKS/ubicloud harness in
`ubicloud-3/sync_pair/tests`; here we test the receiver's own guarantees.

## Topology

```
                          ┌───────────────────────────────┐
                          │           MinIO (S3)          │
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

```bash
cd tests/e2e
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
pytest
```

The stack is rebuilt **per test file** (module-scoped fixture), so a destructive scenario
can't leak into another file. First run is slow — it compiles the receiver + `walrus` CLI.

## Test files

- **`test_smoke.py`** — quorum forms; primary archives to S3; MinIO conditional-PUT; `/v1/status` advances.
- **`test_component_down.py`** — standby paused → sole-acker flip + credit-back; receiver SIGKILL → rejoins from its slot.
- **`test_upload_tail.py`** — standby-behind: `POST /v1/upload` pushes the retained tail to `<prefix>/dr-tail/`.
- **`test_archive.py`** — S3 down → back-pressure (ACK pinned, then released); primary archiver stalled → receiver fallback-archives.
- **`test_security.py`** — control-API mTLS: wrong-CN and missing certs refused; pinned `wal-listener-cp` accepted.
- **`test_failover.py`** — failover → RPO=0 (own fresh stack): stop primary, promote standby, `/v1/connect` retarget, receiver resumes on the new timeline.
- **`test_no_primary.py`** — primary down: the receiver restarts, binds :8444, recovers its frontier from its own retained segments, and still delivers DR-tail; cold start advertises `0/0`.

CI runs the suite via `.github/workflows/e2e.yml`.

### mTLS (default everywhere)
Mutual TLS with a self-signed CA (certs in [`../cert`](../cert)): replication is `hostssl … cert`
(CN→`repl`); the control API pins the client `CN=wal-listener-cp`.

### MinIO conditional-PUT
The fallback lane's `put_if_absent` sends `If-None-Match: *`; MinIO's wildcard support is
version-dependent ([minio#20346](https://github.com/minio/minio/issues/20346)). The smoke test
gates it — if it regresses, pin a newer MinIO or point the `s3` fixture at LocalStack.
