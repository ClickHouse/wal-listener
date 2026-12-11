# wal-listener

Component for a managed PostgreSQL solution to receive a WAL synchronous
replication stream, save it to local disk, and upload it to S3 in case of
primary unavailability.

wal-listener is a durable synchronous-standby WAL receiver. It streams WAL from a primary, fsyncs and retains completed + partial segments to local disk, and acks its flushed LSN so it counts as an 'ANY 1' synchronous-standby quorum member.

wal-listener is configured with S3 credentials to upload tail WAL from local disk using [`wal-rus`](https://github.com/ClickHouse/wal-rus).
WAL is uploaded in the following cases:

- Automatically when disk usage crosses defined threshold, and if the Primary's archive stats show the files are not archived yet.
- On control API request the files between the requested LSN's are uploaded to a separate tail folder to be used for failover and disaster recovery.
- When the stream to the primary stays down for `WAL_LISTENER_STAMP_DELAY_SECS`: the tail is uploaded and the acked frontier is recorded in `listener-state.json`, so a restarted listener with an empty disk still reports it.

## How it works

See **[docs/README.md](docs/README.md)** for the components diagram, the `src/listener/` layout, and the design docs.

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

  Add to `pg_hba.conf` (the cert's CN must equal the user) and reload. The second line is for
  the non-replication connection the receiver uses to poll `pg_stat_replication` and
  `pg_stat_archiver`:
  ```
  hostssl replication repl 0.0.0.0/0 cert
  hostssl postgres    repl 0.0.0.0/0 cert
  ```
  and let the role see the other standby's flush position:
  ```sql
  GRANT pg_read_all_stats TO repl;
  ```

- **Configure the primary connection** (libpq vars, read directly by the binary):
  ```sh
  export PGHOST=primary.example.com PGPORT=5432 PGUSER=repl PGDATABASE=postgres
  export PGSSLMODE=verify-full PGSSLROOTCERT=/etc/walg/tls/pgssl-server.ca
  export PGSSLCERT=/etc/walg/tls/pgssl-client.crt PGSSLKEY=/etc/walg/tls/pgssl-client.key
  # The DNS name the primary's server cert must carry, when PGHOST is an IP:
  export WAL_LISTENER_PRIMARY_SERVER_NAME=pg.abc.private.example.com
  ```
  See [Primary TLS](#primary-tls) for the verification modes.
- **Configure the slot + local partials dir** (the receiver joins the quorum as
  `WAL_LISTENER_APPLICATION_NAME` — optional, defaults to the slot — which must appear in
  `synchronous_standby_names`):
  ```sh
  export WAL_LISTENER_SLOT_NAME=walg_sync WAL_LISTENER_PARTIAL_DIR=/var/lib/walg/partials
  ```
- **Configure the object store archive + DR-tail destination:**
  ```sh
  # S3
  export WALG_S3_PREFIX=s3://my-bucket/cluster
  export AWS_ACCESS_KEY_ID=… AWS_SECRET_ACCESS_KEY=… AWS_REGION=us-east-1
  # GCS — empty GOOGLE_APPLICATION_CREDENTIALS to use VM/Node identity.
  export WALG_GS_PREFIX=gs://my-bucket/cluster
  export GOOGLE_APPLICATION_CREDENTIALS=
  ```
- **Secure the control API, set the retention budget, log level and admin API.** The control
  API always listens on `WAL_LISTENER_CONTROL_PORT` (default 8444) and requires mTLS: without
  `WAL_LISTENER_CONTROL_TLS_CERT` / `_TLS_KEY` / `_CLIENT_CA` / `_CLIENT_NAME` the listener
  exits at startup, as it does on any control TLS error. `WAL_LISTENER_CONTROL_INSECURE=1`
  serves plain, unauthenticated HTTP instead, for local testing only:
  ```sh
  export WAL_LISTENER_CONTROL_PORT=8444
  export WAL_LISTENER_CONTROL_TLS_CERT=/etc/walg/tls/control-server.crt WAL_LISTENER_CONTROL_TLS_KEY=/etc/walg/tls/control-server.key
  export WAL_LISTENER_CONTROL_CLIENT_CA=/etc/walg/tls/control-client.ca
  # DNS SAN the control plane's client cert must carry (required with mTLS):
  export WAL_LISTENER_CONTROL_CLIENT_NAME=<listener-ubid>.control.wal-listener.ubicloud.internal
  export WAL_LISTENER_MAX_RETAINED_BYTES=$((10 * 1024 * 1024 * 1024))
  export WAL_LISTENER_TCP_USER_TIMEOUT_SECS=15   # a silent primary ends the stream after this
  export WAL_LISTENER_STAMP_DELAY_SECS=30        # stamp this long after the stream ends
  export WALG_LOG_LEVEL=info                     # or debug, or a tracing directive
  export WAL_LISTENER_ADMIN_API_PORT=8445         # optional; off when unset
  ```
- **Start the receiver** (it ensure-creates its slot and joins the quorum):
  ```sh
  wal-listener
  ```

## Primary TLS

The listener streams from the primary over mTLS, presenting `PGSSLCERT`/`PGSSLKEY`. How it
verifies the primary's server cert:

| Server cert | `PGSSLROOTCERT` | `PGSSLMODE` | Checks |
|---|---|---|---|
| Signed by the resource's internal CA | the internal CA file | `verify-full` | chain + `WAL_LISTENER_PRIMARY_SERVER_NAME` |
| Internal CA, no expected name (older deployments) | the internal CA file | `verify-ca` | chain only |

The `PGSSLROOTCERT` file must hold the CA(s) the primary's server cert chains to; the container never
falls back to system or bundled public roots. The file may hold several PEM certs, and a
server cert that chains to any of them is accepted; ubicloud writes a 2-root bundle per
resource (current and next CA) so a CA rotation overlaps. Publicly signed primaries (a public CA
bundle in that file) are planned; they will need the expected name, since under
verify-ca any cert from the public CAs would pass.

`WAL_LISTENER_PRIMARY_SERVER_NAME` is the DNS name the cert must carry. A wildcard SAN
covers it, e.g. `*.<ubid>.private.<suffix>` covers `pg.<ubid>.private.<suffix>`. The
listener still dials `PGHOST` (usually an IP); only the TLS check uses the name. It is fixed
for the listener's life, so `POST /v1/connect` after a failover changes the dial host and
keeps the expected name. Without it, verify-full checks the dial host itself, which a
DNS-named cert does not cover when `PGHOST` is an IP. Setting it under `verify-ca` logs a
warning, since verify-ca never checks names.

Plaintext or an unverified server cert is opt-in only. At startup the listener refuses
`PGSSLMODE=disable`, `allow`, `prefer` (also walrus's default when `PGSSLMODE` is unset)
and `require` without `PGSSLROOTCERT`, unless `WAL_LISTENER_PG_INSECURE=1`; see
[Dev/test-only flags](#devtest-only-flags).

The container entrypoint requires `PGSSLCERT`, `PGSSLKEY` and `PGSSLROOTCERT` from the
environment and exits, naming the variable, if one is unset or its file is unreadable, or
if the root CA file is empty. With `WAL_LISTENER_PRIMARY_SERVER_NAME` it uses verify-full,
without it verify-ca, and it logs the mode and trust root it chose.

### TLS file paths

All file paths come from the environment; the operator sets them, and the image hardcodes
none. The default layout the operator uses, for example, mounts a K8s Secret at
`/etc/walg/tls`:

| Env var | Default path (operator) | Holds | Required |
|---|---|---|---|
| `PGSSLCERT` / `PGSSLKEY` | `/etc/walg/tls/pgssl-client.crt` / `.key` | the replication client identity presented to the primary | yes, readable (entrypoint exits) |
| `PGSSLROOTCERT` | `/etc/walg/tls/pgssl-server.ca` | the CA(s) the primary's server cert chains to | yes, readable and non-empty (entrypoint exits) |
| `WAL_LISTENER_CONTROL_TLS_CERT` / `_TLS_KEY` | `/etc/walg/tls/control-server.crt` / `.key` | the control API's server cert/key | with control mTLS |
| `WAL_LISTENER_CONTROL_CLIENT_CA` | `/etc/walg/tls/control-client.ca` | the CA the control plane's client cert chains to | with control mTLS |

## Control API

Port `WAL_LISTENER_CONTROL_PORT` (default 8444), mTLS. The client cert must chain to
`WAL_LISTENER_CONTROL_CLIENT_CA`, carry the clientAuth EKU, and carry a DNS SAN matching
`WAL_LISTENER_CONTROL_CLIENT_NAME`.

- **Identity = a DNS SAN pin over the resource client CA.** The client CA is the
  resource's client CA, which also signs replication and customer client certs, so
  chaining to it is not enough. Right after the handshake, before any HTTP, the listener
  checks the client cert's DNS SANs against `WAL_LISTENER_CONTROL_CLIENT_NAME` (e.g.
  `<listener-ubid>.control.wal-listener.ubicloud.internal`) and closes the connection on a
  mismatch. The Subject CN is never consulted. `WAL_LISTENER_CONTROL_CLIENT_NAME` is
  required whenever control mTLS is on; a missing or non-DNS value stops startup.
- **`WAL_LISTENER_CONTROL_CLIENT_CN` is deprecated and ignored.** If it is still set, the
  listener logs that once and starts normally.
- **Rotation = pod restart.** The cert, key and client CA are read once at startup. To
  rotate them, rewrite the Secret and restart the listener.

- `GET /v1/status` — `lastAcceptedLsn` (the highest LSN the receiver vouches for) and the primary it streams from.
- `POST /v1/upload` `{"fromLsn", "toLsn"}` — upload retained WAL up to `toLsn` to the tail folder; `409` if `toLsn` is past what the receiver holds.
- `POST /v1/connect` `{"host", "port"}` — stream from a new primary after promotion, without a restart.

## Dev/test-only flags

Every connection is encrypted and verified by default; these turn that off, for local
development and tests only. Each logs a warning at startup. Only the value `1` counts.

- `WAL_LISTENER_CONTROL_INSECURE=1` — serve the control API over plain, unauthenticated
  HTTP when no control TLS is configured. Without it the listener exits.
- `WAL_LISTENER_PG_INSECURE=1` — allow a primary connection that may be unencrypted or
  unverified (`PGSSLMODE` unset, `disable`, `allow`, `prefer`, or `require` without
  `PGSSLROOTCERT`), for both the replication stream and the status queries. Without it
  the listener exits.

## Admin API

Plain HTTP on `WAL_LISTENER_ADMIN_API_PORT`, only when it is set. The same routes are also
served over mTLS on `WAL_LISTENER_ADMIN_TLS_PORT` when all five admin TLS vars are set; a
partial set logs a warning and leaves the mTLS port off:

```sh
export WAL_LISTENER_ADMIN_TLS_PORT=8446
export WAL_LISTENER_ADMIN_TLS_CERT=/etc/walg/admin-tls/tls.crt WAL_LISTENER_ADMIN_TLS_KEY=/etc/walg/admin-tls/tls.key
export WAL_LISTENER_ADMIN_CLIENT_CA=/etc/walg/admin-tls/ca.crt
# DNS SAN the caller's client cert must carry:
export WAL_LISTENER_ADMIN_CLIENT_NAME=operator.wal-listener.svc
```

- `GET /metrics` — Prometheus metrics: fsynced LSN, archived LSN, time as sole acker, back-pressure, stream heartbeat age, WAL fsync count and total fsync time.
- `GET /validate-shutdown` — whether the receiver may be stopped or moved now; refuses while it is the only synchronous acker or holds WAL not yet archived.
- `GET /healthz` — liveness.
- `GET`/`POST /batching` — read or set fsync batching; see below.

## Limiting disk IOPS on shared nodes

The receiver batches WAL for 2 ms before each fsync while another standby is acking.
While it is the only synchronous acker it fsyncs every WAL frame instead, so commits
wait as little as possible, but a busy primary can then use much of a shared disk's
IOPS. Forcing batching keeps it batching as the sole acker too; each commit can then
wait up to about twice the sole-acker window.

Set it on the admin API (`WAL_LISTENER_ADMIN_API_PORT`); fields left out keep their
value, and both windows must be 1-1000 ms:
```sh
curl -d '{"forceSoleAckerBatching":true,"soleAckerBatchWindowMs":10}' \
  http://listener:8445/batching
```
`GET /batching` returns all three values. They live in memory, so a restart goes back
to the defaults: not forced, 2 ms and 2 ms.

## Known gaps

- **Graceful-shutdown guard in sole-acker mode** — the receiver does not defer a soft shutdown
  (SIGTERM) while it is the *sole* synchronous acker, so a k8s pod upgrade / eviction / node move
  drops the primary's only synchronous acker until the receiver rejoins. It should hold off
  graceful termination (or report not-ready) while in sole-acker mode. Until then, check
  `GET /validate-shutdown` on the admin API before moving it.

## License

wal-listener is licensed under the [Apache License 2.0](LICENSE); see [NOTICE](NOTICE).
