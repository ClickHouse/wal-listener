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

Nothing on the startup path contacts the primary: the receiver binds the control API and answers
`/v1/status` and `/v1/upload` from its own retained segments. That is exactly when the control
plane asks — a receiver that cannot answer is read as "no frontier" and promoted past. Only the
replication loop needs a primary, and it retries with backoff on its own.

The frontier is never seeded from a resume point the primary hands out; that promises WAL we have
not fsynced. On a graceful stop or a lost primary the writer stamps `recovery.mark` with the LSN
it fsync'd through, the partial it came from, and a CRC over that partial's valid prefix — so a
restart recovers the frontier exactly, and a mark the bytes on disk no longer back is rejected
rather than trusted. With no usable mark (an unclean crash) the frontier rounds down to the last
complete segment. A cold start advertises `0/0` and `/v1/upload` returns `409`, so a promote
cannot be gated on WAL the receiver does not hold.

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
- **The control plane still promotes on an unconfirmable frontier** — the receiver half is fixed
  (*Starting without a primary* above), but `PostgresWalListener#recovery_decision` falls back to a
  cached `last_known_listener_lsn` when the live frontier is unreadable and plain-promotes when
  that cache is not ahead of the candidate. **15 acked writes lost** on 1.42.1 (ubicloud
  `doc/wal-listener-dev-e2e-findings.md` §28). The fix is control-plane-side.
