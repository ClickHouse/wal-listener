//! Blocking replication TLS transport — the sync sibling of walrus's async
//! `maybe_upgrade`.
//!
//! Sends the SSLRequest on a std `TcpStream`, reads the one-byte 'S'/'N' reply, and
//! on 'S' wraps the socket in a sync `rustls::StreamOwned`, reusing walrus's
//! `build_client_config` so mTLS / verify modes behave identically to the async
//! path. Lives here (not in wal-rus) because only the sync receiver needs it.

use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use rustls::pki_types::ServerName;

use walrus::pg::replication::tls::{SslMode, TlsParams, build_client_config};

/// Negotiate TLS on a freshly-opened BLOCKING replication socket. Returns the
/// (possibly-upgraded) stream and whether TLS was applied.
pub(super) fn maybe_upgrade_sync(
    mut socket: std::net::TcpStream,
    host: &str,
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
            let server_name = ServerName::try_from(host.to_string())
                .map_err(|e| anyhow!("invalid host for SNI: {e}"))?
                .to_owned();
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
}
