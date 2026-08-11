# wal-listener

Component for a managed PostgreSQL solution to receive a WAL synchronous
replication stream, save it to local disk, and upload it to S3 in case of
primary unavailability.

Wal-listener is a durable synchronous-standby WAL receiver. It streams WAL from a primary, fsyncs and retains completed + partial segments to local disk, and acks its flushed LSN so it counts as an 'ANY 1' synchronous-standby quorum member.

Wal-listener is configured with S3 credentials to upload tail WAL from local disk using [`wal-rus`](https://github.com/ClickHouse/wal-rus).
WAL is uploaded in the following cases:

- Automatically when disk usage crosses defined threshold, and if the Primary's archive stats show the files are not archived yet.
- On control API request the files between the requested LSN's are uploaded to a separate tail folder to be used for failover and disaster recovery.

## How it works

See **[docs/README.md](docs/README.md)** for the components diagram, the `src/listener/` layout, and the design docs.

### Starting without a primary

The receiver starts, binds the control API, and answers `/v1/status` and `/v1/upload` with **no
primary reachable** — which is exactly when the control plane asks, since it queries the frontier
to decide whether a promotion candidate may proceed. A receiver that cannot answer is read as
"no frontier" and promoted past.

Nothing on the startup path contacts the primary. The control API and the poller start
unconditionally (the poller connects on its first tick through its normal reconnect path), and
only the replication loop needs a primary — it retries with backoff on its own.

The advertised frontier is recovered from the receiver's **own retained segments**, never from a
resume point the primary hands out: advertising WAL we have not fsynced is how a receiver comes to
promise a frontier it cannot deliver. Two consequences worth knowing:

- Only **complete** segments count. A `<seg>.partial` is pre-extended to the full segment size and
  zero-padded, so its length says nothing about how much is valid WAL — that byte count lives only
  in the writer's memory. The frontier therefore rounds down to the last segment boundary, and can
  **regress across a restart**. Under-reporting costs some DR-tail range; over-reporting loses
  acked commits.
- A **cold start** (nothing retained) advertises `0/0`, which the control plane reads as "no
  frontier". `/v1/upload` then returns `409` with `0/0`, so a promote cannot be gated on WAL the
  receiver does not hold. The one thing only a primary can supply — where to start streaming when
  we hold nothing — is resolved inside the replication loop's retry, not at startup.

Covered by `tests/e2e/test_no_primary.py`.

## Build & test

```sh
git clone https://github.com/ClickHouse/wal-listener
cd wal-listener
cargo build --release           # binary: target/release/wal-listener
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```

## Running as a standalone receiver

`wal-listener` runs on its own against any PostgreSQL primary. All config comes from the
environment — there are no positional arguments. Run these steps:

- **Build the binary**:
  ```sh
  cargo build --release --bin wal-listener      # → target/release/wal-listener
  ```
- **On the primary, add the receiver to the quorum**
  ```sql
  ALTER SYSTEM SET synchronous_standby_names = 'ANY 1 (walg_sync)';  SELECT pg_reload_conf();
  ```
- **On the primary, allow the receiver's client-cert auth** 

  Add to `pg_hba.conf` (the cert's CN must equal the user) and reload:
  ```
  hostssl replication repl 0.0.0.0/0 cert
  ```

- **Configure the primary connection** (libpq vars, read directly by the binary):
  ```sh
  export PGHOST=primary.example.com PGPORT=5432 PGUSER=repl PGDATABASE=postgres
  export PGSSLMODE=verify-ca PGSSLROOTCERT=/etc/walg/tls/server-ca.crt
  export PGSSLCERT=/etc/walg/tls/client.crt PGSSLKEY=/etc/walg/tls/client.key
  ```
- **Configure the slot + local partials dir** (the receiver joins the quorum as
  `WAL_LISTENER_APPLICATION_NAME` — optional, defaults to the slot — which must appear in
  `synchronous_standby_names`):
  ```sh
  export WAL_LISTENER_SLOT_NAME=walg_sync WAL_LISTENER_PARTIAL_DIR=/var/lib/walg/partials
  ```
- **Configure the S3 archive + DR-tail destination:**
  ```sh
  export WALG_S3_PREFIX=s3://my-bucket/cluster
  export AWS_ACCESS_KEY_ID=… AWS_SECRET_ACCESS_KEY=… AWS_REGION=us-east-1
  ```
- **(Optional) enable the mTLS control API, retention budget, log level:**
  ```sh
  export WAL_LISTENER_CONTROL_PORT=8444
  export WAL_LISTENER_CONTROL_TLS_CERT=/etc/walg/tls/control.crt WAL_LISTENER_CONTROL_TLS_KEY=/etc/walg/tls/control.key
  export WAL_LISTENER_CONTROL_CLIENT_CA=/etc/walg/tls/client-ca.crt
  export WAL_LISTENER_CONTROL_CLIENT_CN=my-control-plane   # pinned client-cert CN (required if the API is on)
  export WAL_LISTENER_MAX_RETAINED_BYTES=$((10 * 1024 * 1024 * 1024))
  export WALG_LOG_LEVEL=info
  ```
- **Start the receiver** (it ensure-creates its slot and joins the quorum):
  ```sh
  wal-listener
  ```

## Known gaps

- **Configurable debug logging** — the log level is fixed via `WALG_LOG_LEVEL`; there is no
  DEBUG verbosity / per-target config for tracing the hot path or the control plane in production.
- **Metrics** — no metrics / observability surface (e.g. Prometheus) for the frontier LSN,
  replication lag, sole-acker state, retained-segment count, or the upload / back-pressure counters.
- **Graceful-shutdown guard in sole-acker mode** — the receiver does not defer a soft shutdown
  (SIGTERM) while it is the *sole* synchronous acker, so a k8s pod upgrade / eviction / node move
  drops the primary's only synchronous acker until the receiver rejoins. It should hold off
  graceful termination (or report not-ready) while in sole-acker mode.
- **The control plane still promotes on an unconfirmable frontier** — the receiver-side half of
  this is fixed (see *Starting without a primary* above), but that only guarantees the frontier is
  *readable*; it does not make an *unreadable* one safe. `PostgresWalListener#recovery_decision`
  falls back to the cached `last_known_listener_lsn` when the live frontier is unreadable, and if
  that cache is not ahead of the candidate it plain-promotes — treating "stale cache below
  candidate" as proof the candidate holds everything. Demonstrated on 1.42.1: **15 acked writes
  lost** (ubicloud `doc/wal-listener-dev-e2e-findings.md` §28). The fix is control-plane-side: wait
  whenever the live frontier is nil, regardless of the cache.
