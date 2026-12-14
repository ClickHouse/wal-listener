//! Blocking replication TLS transport — the sync sibling of walrus's async
//! `maybe_upgrade`.
//!
//! Sends the SSLRequest on a std `TcpStream`, reads the one-byte 'S'/'N' reply, and
//! on 'S' wraps the socket in a sync `rustls::StreamOwned`, reusing walrus's
//! `build_client_config` so mTLS / verify modes behave identically to the async
//! path. Lives here (not in wal-rus) because only the sync receiver needs it.
//!
//! **Server name.** The listener connects to the primary by IP (`PGHOST`), and uses
//! `WAL_LISTENER_PGSSL_SUBJECT_NAME` for the verify-full checks the cert against.

use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use rustls::pki_types::ServerName;

use walrus::pg::replication::conn::PgConfig;
use walrus::pg::replication::tls::{SslMode, TlsParams, build_client_config};

/// Verify-full implementation: validates server CA against `PGSSLROOTCERT`, and a
/// server cert's `subject_name` (`WAL_LISTENER_PGSSL_SUBJECT_NAME`).
pub(crate) fn require_verified_pg(cfg: &mut PgConfig, subject_name: Option<String>) -> Result<()> {
    if cfg.sslmode != SslMode::VerifyFull {
        bail!("PGSSLMODE must be verify-full, got {:?}", cfg.sslmode);
    }
    if cfg.tls.rootcert.is_none() {
        bail!("PGSSLROOTCERT is required: the CA bundle the primary's server cert chains to");
    }
    let name = subject_name.filter(|s| !s.is_empty()).ok_or_else(|| {
        anyhow!("WAL_LISTENER_PGSSL_SUBJECT_NAME is required: the DNS name the primary's server")
    })?;
    if !matches!(
        ServerName::try_from(name.as_str()),
        Ok(ServerName::DnsName(_))
    ) {
        bail!("WAL_LISTENER_PGSSL_SUBJECT_NAME={name:?} is not a valid DNS name");
    }
    tracing::info!(
        target = "wal_receive",
        "verifying the primary's server cert against {name}"
    );
    cfg.tls_server_name = Some(name);
    Ok(())
}

/// Negotiate TLS on a freshly-opened BLOCKING replication socket. Returns the
/// (possibly-upgraded) stream and whether TLS was applied. `server_name` is the name
/// the server cert is verified against, [`PgConfig::tls_name`].
pub(super) fn maybe_upgrade_sync(
    mut socket: std::net::TcpStream,
    server_name: &str,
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
            let server_name = ServerName::try_from(server_name.to_string())
                .map_err(|e| anyhow!("invalid TLS server name {server_name:?}: {e}"))?;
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
        issuer: rcgen::CertifiedIssuer<'static, rcgen::KeyPair>,
        file: tempfile::NamedTempFile,
    }

    fn gen_ca() -> Ca {
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        let issuer = rcgen::CertifiedIssuer::self_signed(p, key).unwrap();
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(issuer.pem().as_bytes()).unwrap();
        Ca { issuer, file }
    }

    /// Serve one connection with a cert for `sans` signed by `ca`; returns the port.
    fn fake_pg(ca: &Ca, sans: &[&str]) -> u16 {
        let p =
            rcgen::CertificateParams::new(sans.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                .unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = p.signed_by(&key, &ca.issuer).unwrap();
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
        let (mut s, tls) = maybe_upgrade_sync(
            sock,
            server_name.unwrap_or("127.0.0.1"),
            SslMode::VerifyFull,
            &params,
        )?;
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

    /// The `PGSSLROOTCERT` file may hold several CAs: a server cert that
    /// chains to a cert other than the first one in the file is trusted.
    #[test]
    fn verify_full_trusts_any_cert_in_a_multi_pem_root_bundle() {
        let first = gen_ca();
        let second = gen_ca();
        let mut bundle = tempfile::NamedTempFile::new().unwrap();
        bundle
            .write_all(format!("{}{}", first.issuer.pem(), second.issuer.pem()).as_bytes())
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
            tls_server_name: None,
            sslmode,
            tls: TlsParams {
                rootcert: rootcert.map(str::to_string),
                ..TlsParams::default()
            },
        }
    }

    #[test]
    fn only_verify_full_is_accepted() {
        for mode in [
            SslMode::Disable,
            SslMode::Allow,
            SslMode::Prefer,
            SslMode::Require,
            SslMode::VerifyCa,
        ] {
            let mut cfg = pg_cfg(mode, Some("/ca.crt"));
            let err = require_verified_pg(&mut cfg, Some("pg.x.example".into())).unwrap_err();
            assert!(err.to_string().contains("verify-full"), "{mode:?}: {err}");
        }
    }

    #[test]
    fn a_root_and_a_dns_name_are_required() {
        let mut cfg = pg_cfg(SslMode::VerifyFull, None);
        let err = require_verified_pg(&mut cfg, Some("pg.x.example".into())).unwrap_err();
        assert!(err.to_string().contains("PGSSLROOTCERT"), "{err}");

        for bad in [
            None,
            Some(String::new()),
            Some("bad name".into()),
            Some("10.0.0.5".into()),
        ] {
            let mut cfg = pg_cfg(SslMode::VerifyFull, Some("/ca.crt"));
            assert!(
                require_verified_pg(&mut cfg, bad.clone()).is_err(),
                "{bad:?}"
            );
        }

        let mut cfg = pg_cfg(SslMode::VerifyFull, Some("/ca.crt"));
        require_verified_pg(&mut cfg, Some("pg.x.example".into())).unwrap();
        assert_eq!(cfg.tls_name(), "pg.x.example");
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
        let mut cfg = PgConfig::resolve(&vars).unwrap();
        assert_eq!(cfg.sslmode, SslMode::Prefer, "walrus's default");
        assert!(require_verified_pg(&mut cfg, Some("pg.x.example".into())).is_err());
    }
}
