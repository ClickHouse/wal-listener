# tests/cert — E2E TLS material

Throwaway PKI for the E2E stack's **replication** TLS (receiver/standby → primary over
mTLS). Test-only: the CA key is unencrypted and generated on demand; never reuse it.

## Spec

`gen-certs.sh` produces, into `out/` (gitignored), a root CA with three leaf certs, and a
separate control CA with one. The x509 v3 extensions are the "spec", in `openssl/`:

| file | subject | usage (`openssl/*.cnf`) | used by |
|---|---|---|---|
| `ca.crt` / `ca.key` | `CN=wal-listener-e2e root CA` | CA:TRUE, certSign | signs the leaves; trust root (`PGSSLROOTCERT` / `ssl_ca_file`) |
| `server.crt` / `server.key` | `CN=wal-listener-e2e-pg` | `serverAuth` + SANs `primary,standby,receiver,localhost,127.0.0.1` | primary + standby `ssl_cert_file`/`ssl_key_file` |
| `repl.crt` / `repl.key` | `CN=repl` | `clientAuth` | receiver + standby client identity; PostgreSQL `cert` auth maps **CN → the `repl` role** |
| `control.crt` / `control.key` | `CN=wal-listener-e2e-control` | `serverAuth` | the receiver's control API (:8444) |
| `control-ca.crt` / `control-ca.key` | `CN=wal-listener-e2e control CA` | CA:TRUE, certSign | signs `cp.crt` only; the control API's client CA (`WAL_LISTENER_CONTROL_CLIENT_CA`) |
| `cp.crt` / `cp.key` | `CN=wal-listener-cp` | `clientAuth` | control-API client (signed by the control CA) |

One server cert covers primary + standby (they share the pg image). One client cert
(`CN=repl`) is the identity both the receiver and the standby present — connecting as
user `repl`, which `hostssl ... cert` maps from the CN.

## Generate

```bash
./gen-certs.sh            # writes out/ (idempotent; reuses if present)
FORCE=1 ./gen-certs.sh    # regenerate
```

`tests/e2e/conftest.py` runs this automatically before building images, then stages
`out/` into the Docker build context. Because this daemon can't bind-mount host paths,
the certs are **baked** into the images (pg → `/etc/pg-tls/`, receiver →
`/etc/walg/tls/`) with per-image ownership + `0600` keys.

## What uses them (environment wiring)

- **primary** — `ssl=on`, `ssl_cert_file`/`ssl_key_file`/`ssl_ca_file` at `/etc/pg-tls/`;
  `pg_hba` `hostssl … repl … cert` (client-cert auth, CN=repl).
- **standby** — connects to the primary with `sslmode=verify-ca` + the `repl` client
  cert (base backup + streaming).
- **receiver** — `PGSSLMODE=verify-full` against `WAL_LISTENER_PRIMARY_SERVER_NAME=primary`
  (a SAN of `server.crt`, so it also holds after re-targeting to the standby) +
  `PGSSLROOTCERT`/`PGSSLCERT`/`PGSSLKEY` at `/etc/walg/tls/`, streaming as `repl` over mTLS.

- **control API** — the receiver serves `control.crt` and accepts only client certs that
  chain to `control-ca.crt`, i.e. `cp.crt` (`WAL_LISTENER_CONTROL_*`). `repl.crt` has
  clientAuth too but comes from the root CA, so it is refused.
