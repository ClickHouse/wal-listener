//! Blocking replication TLS transport — the sync sibling of walrus's async
//! `maybe_upgrade`.
//!
//! Sends the SSLRequest on a std `TcpStream`, reads the one-byte 'S'/'N' reply, and
//! on 'S' wraps the socket in a sync `rustls::StreamOwned`, reusing walrus's
//! `build_client_config` so mTLS / verify modes behave identically to the async
//! path. Lives here (not in wal-rus) because only the sync receiver needs it.
//!
//! **Server name.** The listener dials the primary by IP (`PGHOST`), but the PG
//! server cert names the resource by DNS. `WAL_LISTENER_PRIMARY_SERVER_NAME` (see
//! [`primary_server_name`]) is the name verify-full checks the cert against — a SAN
//! match, wildcards included — independent of the dial host. It is per-listener, so
//! re-targeting to a promoted primary (`/v1/connect`) changes only the dial host.

use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use rustls::pki_types::ServerName;

use walrus::pg::replication::conn::PgConfig;
use walrus::pg::replication::tls::{SslMode, TlsParams, build_client_config};

/// Validate `WAL_LISTENER_PRIMARY_SERVER_NAME` (unset/empty → `None`). A name the
/// TLS stack cannot use is a startup error rather than a connect loop. Warns when
/// the name will not actually be checked: only verify-full (or
/// `PGSSLROOTCERT=system`, which forces it) verifies the server name.
pub(crate) fn primary_server_name(raw: Option<String>, cfg: &PgConfig) -> Result<Option<String>> {
    let Some(name) = raw.filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    ServerName::try_from(name.as_str()).map_err(|e| {
        anyhow!("WAL_LISTENER_PRIMARY_SERVER_NAME={name:?} is not a valid server name: {e}")
    })?;
    let full =
        matches!(cfg.sslmode, SslMode::VerifyFull) || cfg.tls.rootcert.as_deref() == Some("system");
    if full {
        tracing::info!(
            target = "wal_receive",
            "verifying the primary's server cert against {name}"
        );
    } else {
        tracing::warn!(
            target = "wal_receive",
            "WAL_LISTENER_PRIMARY_SERVER_NAME={name} is set but sslmode={:?} does not check \
             server names; set PGSSLMODE=verify-full",
            cfg.sslmode
        );
    }
    Ok(Some(name))
}

/// The env var that opts into a PG connection that may run unencrypted or unverified.
pub(crate) const PG_INSECURE_ENV: &str = "WAL_LISTENER_PG_INSECURE";

/// Refuse a primary connection that could run in plaintext or with an unverified
/// server cert, unless `insecure` is exactly `"1"` (`WAL_LISTENER_PG_INSECURE`).
/// Allowed: verify-ca, verify-full, and require with `PGSSLROOTCERT` set (walrus
/// then verifies the chain, as libpq-compatible pgx does). Refused: disable, allow,
/// prefer — also what walrus picks when `PGSSLMODE` is unset — and require without a
/// root, which encrypts but accepts any cert. Applies to both the replication stream
/// and the poller's control connection, which share `cfg`.
pub(crate) fn check_pg_tls(cfg: &PgConfig, insecure: Option<&str>) -> Result<()> {
    let verified = match cfg.sslmode {
        SslMode::VerifyCa | SslMode::VerifyFull => true,
        SslMode::Require => cfg.tls.rootcert.as_deref().is_some_and(|r| !r.is_empty()),
        SslMode::Disable | SslMode::Allow | SslMode::Prefer => false,
    };
    if verified {
        return Ok(());
    }
    let mode = format!("{:?}", cfg.sslmode);
    if insecure == Some("1") {
        tracing::warn!(
            target = "wal_receive",
            "{PG_INSECURE_ENV}=1: the primary connection (sslmode={mode}) may be unencrypted \
             or unverified"
        );
        return Ok(());
    }
    bail!(
        "PGSSLMODE={mode} (also the default when PGSSLMODE is unset) can run the primary \
         connection unencrypted or unverified: set PGSSLMODE=verify-ca or verify-full (or \
         require with PGSSLROOTCERT), or {PG_INSECURE_ENV}=1 for local/tests only"
    )
}

/// The name TLS verifies the server cert against (and sends as SNI): the expected
/// server name when configured, else the dial host.
pub(super) fn tls_server_name(
    dial_host: &str,
    expected: Option<&str>,
) -> Result<ServerName<'static>> {
    let name = expected.unwrap_or(dial_host);
    ServerName::try_from(name.to_string())
        .map_err(|e| anyhow!("invalid TLS server name {name:?}: {e}"))
}

/// Negotiate TLS on a freshly-opened BLOCKING replication socket. Returns the
/// (possibly-upgraded) stream and whether TLS was applied. `server_name` is the
/// name to verify the server cert against when it differs from the dial `host`.
pub(super) fn maybe_upgrade_sync(
    mut socket: std::net::TcpStream,
    host: &str,
    server_name: Option<&str>,
    sslmode: SslMode,
    tls_params: &TlsParams,
) -> Result<(SyncStream, bool)> {
    // sslmode=disable is the only mode that never attempts TLS (libpq semantics).
    if matches!(sslmode, SslMode::Disable) {
        return Ok((SyncStream::Plain(socket), false));
    }
    // SSLRequest: i32 BE length=8, i32 BE code=80877103
    let mut req = [0u8; 8];
    req[0..4].copy_from_slice(&8i32.to_be_bytes());
    req[4..8].copy_from_slice(&80877103i32.to_be_bytes());
    socket.write_all(&req).context("send SSLRequest")?;

    let mut resp = [0u8; 1];
    socket
        .read_exact(&mut resp)
        .context("read SSLRequest reply")?;

    match resp[0] {
        b'S' => {
            let config = build_client_config(sslmode, tls_params)?;
            let server_name = tls_server_name(host, server_name)?;
            let conn = rustls::ClientConnection::new(Arc::new(config), server_name)
                .map_err(|e| anyhow!("rustls client connection: {e}"))?;
            let tls = rustls::StreamOwned::new(conn, socket);
            Ok((SyncStream::Tls(Box::new(tls)), true))
        }
        b'N' => {
            // require / verify-ca / verify-full mandate TLS; a refusal is fatal.
            if matches!(
                sslmode,
                SslMode::Require | SslMode::VerifyCa | SslMode::VerifyFull
            ) {
                bail!("server refused SSL (sslmode={:?})", sslmode);
            }
            Ok((SyncStream::Plain(socket), false))
        }
        other => bail!("unexpected SSLRequest reply byte {other:#x} (expected 'S' or 'N')"),
    }
}

/// A blocking replication transport: either a plain std `TcpStream` or one
/// wrapped in a sync rustls session. Implements `Read`/`Write` so the sync
/// connection can frame messages over it without knowing which it holds.
pub(super) enum SyncStream {
    Plain(std::net::TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream>>),
}

impl SyncStream {
    /// The underlying std `TcpStream`, for `set_read_timeout` / `set_nodelay`.
    fn tcp(&self) -> &std::net::TcpStream {
        match self {
            SyncStream::Plain(s) => s,
            SyncStream::Tls(s) => s.get_ref(),
        }
    }

    /// Bound a blocking read so a quiet stream still wakes to send keepalives
    /// and poll the shutdown / retarget signals.
    pub(super) fn set_read_timeout(&self, dur: Option<std::time::Duration>) -> std::io::Result<()> {
        self.tcp().set_read_timeout(dur)
    }

    /// Wait up to `timeout` for something to read. Uses `poll` because Linux rounds
    /// `SO_RCVTIMEO` up to whole scheduler ticks, too coarse for a millisecond window.
    pub(super) fn wait_readable(&self, timeout: std::time::Duration) -> std::io::Result<bool> {
        // Plaintext rustls already decrypted isn't visible on the socket.
        if let SyncStream::Tls(s) = self
            && !s.conn.wants_read()
        {
            return Ok(true);
        }
        let mut fd = libc::pollfd {
            fd: self.tcp().as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = timeout.as_micros().div_ceil(1000).min(i32::MAX as u128) as libc::c_int;
        // SAFETY: `fd` is a valid pollfd for the duration of the call.
        match unsafe { libc::poll(&mut fd, 1, ms) } {
            -1 => {
                let e = std::io::Error::last_os_error();
                // EINTR ends the wait early, as a timeout.
                if e.kind() == std::io::ErrorKind::Interrupted {
                    Ok(false)
                } else {
                    Err(e)
                }
            }
            n => Ok(n > 0),
        }
    }

    /// Disable Nagle: as a sync standby every commit blocks on our small status
    /// ack, so it must not be buffered. Mirrors PG's own walreceiver.
    pub(super) fn set_nodelay(&self, on: bool) -> std::io::Result<()> {
        self.tcp().set_nodelay(on)
    }
}

impl Read for SyncStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            SyncStream::Plain(s) => s.read(buf),
            SyncStream::Tls(s) => s.read(buf),
        }
    }
}

impl Write for SyncStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            SyncStream::Plain(s) => s.write(buf),
            SyncStream::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            SyncStream::Plain(s) => s.flush(),
            SyncStream::Tls(s) => s.flush(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn wait_readable_reports_whether_data_arrived() {
        let srv = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client =
            SyncStream::Plain(std::net::TcpStream::connect(srv.local_addr().unwrap()).unwrap());
        let (mut peer, _) = srv.accept().unwrap();

        assert!(!client.wait_readable(Duration::from_millis(2)).unwrap());

        peer.write_all(b"x").unwrap();
        assert!(client.wait_readable(Duration::from_secs(1)).unwrap());
    }

    // ---------------------------------------------------------------------
    // Server-name verification against a fake PG endpoint on 127.0.0.1: it
    // answers the SSLRequest with 'S' and serves a cert carrying `sans`.
    // ---------------------------------------------------------------------

    struct Ca {
        cert: rcgen::Certificate,
        key: rcgen::KeyPair,
        file: tempfile::NamedTempFile,
    }

    fn gen_ca() -> Ca {
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = p.self_signed(&key).unwrap();
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(cert.pem().as_bytes()).unwrap();
        Ca { cert, key, file }
    }

    /// Serve one connection with a cert for `sans` signed by `ca`; returns the port.
    fn fake_pg(ca: &Ca, sans: &[&str]) -> u16 {
        let p =
            rcgen::CertificateParams::new(sans.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                .unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = p.signed_by(&key, &ca.cert, &ca.key).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap();
        let srv = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = srv.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut sock, _) = srv.accept().unwrap();
            let mut req = [0u8; 8];
            sock.read_exact(&mut req).unwrap();
            sock.write_all(b"S").unwrap();
            let conn = rustls::ServerConnection::new(Arc::new(config)).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, sock);
            // Handshake, then echo one byte; a rejected client just drops us.
            let mut b = [0u8; 1];
            if tls.read_exact(&mut b).is_ok() {
                let _ = tls.write_all(&b);
            }
        });
        port
    }

    /// Dial 127.0.0.1 under verify-full against `ca`, expecting `server_name`;
    /// `Ok` once a byte round-trips through the completed handshake.
    fn handshake(ca: &Ca, port: u16, server_name: Option<&str>) -> Result<()> {
        let sock = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let params = TlsParams {
            rootcert: Some(ca.file.path().to_str().unwrap().to_string()),
            ..TlsParams::default()
        };
        let (mut s, tls) =
            maybe_upgrade_sync(sock, "127.0.0.1", server_name, SslMode::VerifyFull, &params)?;
        assert!(tls);
        s.write_all(b"x")?;
        s.flush()?;
        let mut b = [0u8; 1];
        s.read_exact(&mut b)?;
        Ok(())
    }

    #[test]
    fn verify_full_accepts_the_expected_name_while_dialing_an_ip() {
        let ca = gen_ca();
        let port = fake_pg(&ca, &["pg.abc.private.example"]);
        handshake(&ca, port, Some("pg.abc.private.example")).expect("the expected SAN matches");
    }

    #[test]
    fn verify_full_rejects_a_wrong_san_from_the_right_ca() {
        let ca = gen_ca();
        let port = fake_pg(&ca, &["other.abc.private.example"]);
        let err = handshake(&ca, port, Some("pg.abc.private.example")).unwrap_err();
        assert!(
            format!("{err:#}").contains("not valid for name"),
            "expected a name mismatch, got: {err:#}"
        );
    }

    #[test]
    fn verify_full_matches_a_wildcard_san() {
        let ca = gen_ca();
        let port = fake_pg(&ca, &["*.x.example"]);
        handshake(&ca, port, Some("a.x.example")).expect("*.x.example covers a.x.example");

        // ...but only one label deep.
        let port = fake_pg(&ca, &["*.x.example"]);
        assert!(handshake(&ca, port, Some("b.a.x.example")).is_err());
    }

    /// `server-ca.crt` may be a bundle (e.g. a public CA bundle): a server cert that
    /// chains to a cert other than the first one in the file is trusted.
    #[test]
    fn verify_full_trusts_any_cert_in_a_multi_pem_root_bundle() {
        let first = gen_ca();
        let second = gen_ca();
        let mut bundle = tempfile::NamedTempFile::new().unwrap();
        bundle
            .write_all(format!("{}{}", first.cert.pem(), second.cert.pem()).as_bytes())
            .unwrap();
        let second = Ca {
            file: bundle,
            ..second
        };
        let port = fake_pg(&second, &["pg.abc.private.example"]);
        handshake(&second, port, Some("pg.abc.private.example"))
            .expect("a cert chaining to the 2nd PEM in the root file is accepted");

        // Still a real chain check: a CA outside the bundle is not trusted.
        let outsider = gen_ca();
        let port = fake_pg(&outsider, &["pg.abc.private.example"]);
        let in_bundle = Ca {
            file: second.file,
            ..outsider
        };
        assert!(handshake(&in_bundle, port, Some("pg.abc.private.example")).is_err());
    }

    /// The reason the expected name exists: a DNS-named cert does not cover the
    /// IP the listener dials, so verify-full on the dial host alone fails.
    #[test]
    fn verify_full_without_a_name_checks_the_dial_ip() {
        let ca = gen_ca();
        let port = fake_pg(&ca, &["pg.abc.private.example"]);
        assert!(handshake(&ca, port, None).is_err());
    }

    fn pg_cfg(sslmode: SslMode, rootcert: Option<&str>) -> PgConfig {
        PgConfig {
            host: "10.0.0.5".into(),
            port: 5432,
            user: "u".into(),
            password: None,
            database: "d".into(),
            application_name: "a".into(),
            sslmode,
            tls: TlsParams {
                rootcert: rootcert.map(str::to_string),
                ..TlsParams::default()
            },
        }
    }

    #[test]
    fn weak_pg_tls_is_refused_without_the_insecure_opt_in() {
        let weak = [
            pg_cfg(SslMode::Disable, None),
            pg_cfg(SslMode::Allow, Some("/ca.crt")),
            pg_cfg(SslMode::Prefer, Some("system")),
            pg_cfg(SslMode::Require, None),
            pg_cfg(SslMode::Require, Some("")),
        ];
        for cfg in &weak {
            for flag in [None, Some("0"), Some("true"), Some("")] {
                let err = check_pg_tls(cfg, flag).unwrap_err();
                assert!(err.to_string().contains(PG_INSECURE_ENV), "{err}");
            }
            check_pg_tls(cfg, Some("1")).expect("the explicit opt-in allows it");
        }
    }

    #[test]
    fn pg_tls_with_a_verified_chain_needs_no_opt_in() {
        for cfg in [
            pg_cfg(SslMode::VerifyCa, Some("/ca.crt")),
            pg_cfg(SslMode::VerifyFull, Some("system")),
            pg_cfg(SslMode::Require, Some("/ca.crt")),
        ] {
            check_pg_tls(&cfg, None).unwrap();
        }
    }

    /// walrus maps an unset PGSSLMODE to prefer, which must be refused.
    #[test]
    fn an_unset_pgsslmode_is_refused() {
        // `Vars` reads the process env; this only holds where PGSSLMODE is unset.
        if std::env::var_os("PGSSLMODE").is_some() {
            return;
        }
        let mut env = tempfile::NamedTempFile::new().unwrap();
        env.write_all(b"PGUSER=repl\n").unwrap();
        let vars = walrus::config::Vars::load(env.path()).unwrap();
        let cfg = PgConfig::resolve(&vars).unwrap();
        assert_eq!(cfg.sslmode, SslMode::Prefer, "walrus's default");
        assert!(check_pg_tls(&cfg, None).is_err());
    }

    #[test]
    fn server_name_validation() {
        use walrus::pg::replication::tls::SslMode;
        let mut cfg = PgConfig {
            host: "10.0.0.5".into(),
            port: 5432,
            user: "u".into(),
            password: None,
            database: "d".into(),
            application_name: "a".into(),
            sslmode: SslMode::VerifyFull,
            tls: TlsParams::default(),
        };
        assert_eq!(primary_server_name(None, &cfg).unwrap(), None);
        assert_eq!(
            primary_server_name(Some(String::new()), &cfg).unwrap(),
            None
        );
        assert_eq!(
            primary_server_name(Some("pg.x.example".into()), &cfg).unwrap(),
            Some("pg.x.example".into())
        );
        assert!(primary_server_name(Some("bad name".into()), &cfg).is_err());
        // Set but unverified (verify-ca) is allowed, with a warning.
        cfg.sslmode = SslMode::VerifyCa;
        assert!(primary_server_name(Some("pg.x.example".into()), &cfg).is_ok());
    }
}
