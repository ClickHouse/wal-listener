//! Connection establishment + the blocking transport.
//!
//! Owns the [`SyncReplicationConn`] struct and its socket: TCP connect, TLS
//! negotiation (delegated to [`super::pg_tls_stream`]), the startup handshake +
//! (mTLS-only) auth, and the low-level send/recv primitives (`fill`, `take_parsed`,
//! `send_query`, …). Those primitives are `pub(super)` — the [`super::query`] and
//! [`super::stream`] layers build on them without exposing them outside the
//! `replication` module.
//!
//! Auth is client-certificate (mTLS) only: the cert is presented during the TLS
//! handshake, so a healthy login just gets `AuthenticationOk` — no password
//! exchange (see [`SyncReplicationConn::do_auth`]).

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use bytes::BytesMut;
use postgres_protocol::message::backend::Message;
use postgres_protocol::message::frontend;

use super::pg_tls_stream::{SyncStream, maybe_upgrade_sync};
use crate::listener::SharedState;
use walrus::pg::replication::conn::{PgConfig, error_message, message_kind};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);

/// Blocking replication connection. Same wire protocol as
/// [`walrus::pg::replication::conn::ReplicationConn`], driven over a `std::net` socket.
pub(crate) struct SyncReplicationConn {
    socket: SyncStream,
    rx: BytesMut,
    tx: BytesMut,
    /// When the last standby-status update was sent; the [`super::stream`] layer
    /// fires the periodic keepalive off this. `pub(super)` so it can read/reset it.
    pub(super) last_status: Instant,
    pub(super) shared_state: Arc<SharedState>,
}

impl SyncReplicationConn {
    /// Replication-mode connection (`replication=true`): connect TCP, negotiate
    /// TLS, send the startup packet, authenticate, and await ReadyForQuery.
    /// `server_name` is the name the server cert must carry when it is not
    /// `cfg.host` (dialing by IP); see [`super::pg_tls_stream`].
    pub(crate) fn connect(
        cfg: &PgConfig,
        server_name: Option<&str>,
        read_timeout: Duration,
        #[cfg_attr(not(target_os = "linux"), allow(unused_variables))] user_timeout: Duration,
        shared_state: Arc<SharedState>,
    ) -> Result<Self> {
        if cfg.host.starts_with('/') {
            bail!(
                "sync replication connection requires a TCP host, got unix path {}",
                cfg.host
            );
        }
        let addr = format!("{}:{}", cfg.host, cfg.port);
        let raw = connect_tcp(&addr).with_context(|| format!("connect to {addr}"))?;
        // A vanished host ends the session in this time, not after ~15 min of retransmits.
        #[cfg(target_os = "linux")]
        {
            let sock = socket2::SockRef::from(&raw);
            if let Err(e) = sock.set_tcp_user_timeout(Some(user_timeout)) {
                tracing::warn!(target = "wal_receive", %addr, "set TCP_USER_TIMEOUT failed: {e}");
            }
        }
        let (socket, _tls) = maybe_upgrade_sync(raw, &cfg.host, server_name, cfg.sslmode, &cfg.tls)
            .with_context(|| format!("tls negotiation against {addr}"))?;
        // Disable Nagle so the small status ack every commit blocks on isn't
        // buffered (sole-acker latency), and bound reads so a quiet stream wakes.
        if let Err(e) = socket.set_nodelay(true) {
            tracing::warn!(target = "wal_receive", %addr, "set TCP_NODELAY failed: {e}");
        }
        socket
            .set_read_timeout(Some(read_timeout))
            .with_context(|| format!("set read timeout on {addr}"))?;

        let mut conn = SyncReplicationConn {
            socket,
            rx: BytesMut::with_capacity(64 * 1024),
            tx: BytesMut::with_capacity(8 * 1024),
            last_status: Instant::now(),
            shared_state,
        };

        let params: [(&str, &str); 5] = [
            ("user", cfg.user.as_str()),
            ("database", cfg.database.as_str()),
            ("application_name", cfg.application_name.as_str()),
            ("client_encoding", "UTF8"),
            ("replication", "true"),
        ];
        frontend::startup_message(params.iter().copied(), &mut conn.tx)?;
        conn.flush()?;

        conn.do_auth()?;
        conn.await_ready_for_query()?;
        Ok(conn)
    }

    /// Send a simple query (`frontend::query`) and flush it.
    pub(super) fn send_query(&mut self, q: &str) -> Result<()> {
        frontend::query(q, &mut self.tx)?;
        self.flush()
    }

    /// Send a CopyData payload (standby status update during a stream).
    pub(super) fn send_copy_data(&mut self, payload: &[u8]) -> Result<()> {
        let msg = frontend::CopyData::new(payload).map_err(|e| anyhow!("copy-data frame: {e}"))?;
        msg.write(&mut self.tx);
        self.flush()
    }

    /// Send a client `CopyDone` (ends a CopyBoth/CopyOut stream from our side).
    pub(super) fn send_copy_done(&mut self) -> Result<()> {
        frontend::copy_done(&mut self.tx);
        self.flush()
    }

    /// Blocking recv that treats a read timeout as a retryable wait (used for
    /// the setup queries, where there's no keepalive cadence to honor). Mirrors
    /// the async `recv_message`'s "loop until a message" contract.
    pub(super) fn recv_message_blocking(&mut self) -> Result<Message> {
        loop {
            if let Some(msg) = self.take_parsed()? {
                return Ok(msg);
            }
            match self.fill() {
                Ok(()) => {}
                Err(e) if is_timeout(&e) => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Parse one message out of `rx` if a whole frame is buffered, transparently
    /// swallowing ParameterStatus / NoticeResponse like the async path does. The
    /// receive path reads no server params, so they're just dropped.
    pub(super) fn take_parsed(&mut self) -> Result<Option<Message>> {
        loop {
            let Some(msg) = Message::parse(&mut self.rx)? else {
                return Ok(None);
            };
            match &msg {
                Message::ParameterStatus(_) | Message::NoticeResponse(_) => {}
                _ => return Ok(Some(msg)),
            }
        }
    }

    /// One blocking socket read into `rx`. EOF is a closed connection.
    pub(super) fn fill(&mut self) -> std::io::Result<()> {
        let mut buf = [0u8; 64 * 1024];
        let n = self.socket.read(&mut buf)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "postgres connection closed unexpectedly",
            ));
        }
        self.rx.extend_from_slice(&buf[..n]);
        Ok(())
    }

    /// Pre-parse `CopyBothResponse` ('W'), which `Message::parse` doesn't
    /// recognize; mirrors `ReplicationConn::expect_copy_both_open`. Called by
    /// [`super::query`]'s `start_replication` once the command is sent.
    pub(super) fn expect_copy_both_open(&mut self) -> Result<()> {
        while self.rx.len() < 5 {
            self.fill_retry_timeout()
                .context("read during START_REPLICATION")?;
        }
        if self.rx[0] != b'W' {
            let msg = self.recv_message_blocking()?;
            return match msg {
                Message::CopyOutResponse(_) => Ok(()),
                Message::ErrorResponse(e) => bail!("START_REPLICATION: {}", error_message(&e)),
                other => bail!(
                    "START_REPLICATION: unexpected message {:?}",
                    message_kind(&other)
                ),
            };
        }
        let len = u32::from_be_bytes(self.rx[1..5].try_into().unwrap()) as usize;
        let total = 1 + len;
        while self.rx.len() < total {
            self.fill_retry_timeout()
                .context("read inside CopyBothResponse")?;
        }
        let _ = self.rx.split_to(total);
        Ok(())
    }

    /// Wait up to `timeout` for the socket to have something to read.
    pub(super) fn wait_readable(&self, timeout: Duration) -> std::io::Result<bool> {
        self.socket.wait_readable(timeout)
    }

    /// Override the blocking-read timeout (`SO_RCVTIMEO`).
    pub(crate) fn set_read_timeout(&self, dur: Duration) -> Result<()> {
        self.socket
            .set_read_timeout(Some(dur))
            .context("set read timeout")
    }

    /// `fill` that loops past read-timeouts (for setup phases without keepalive).
    fn fill_retry_timeout(&mut self) -> Result<()> {
        loop {
            match self.fill() {
                Ok(()) => return Ok(()),
                Err(e) if is_timeout(&e) => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn flush(&mut self) -> Result<()> {
        if self.tx.is_empty() {
            return Ok(());
        }
        self.socket.write_all(&self.tx)?;
        self.socket.flush()?;
        self.tx.clear();
        Ok(())
    }

    /// Expect the server to accept us immediately (`AuthenticationOk`). Only
    /// client-certificate (mTLS) auth is supported.
    fn do_auth(&mut self) -> Result<()> {
        match self.recv_message_blocking()? {
            Message::AuthenticationOk => Ok(()),
            Message::AuthenticationCleartextPassword
            | Message::AuthenticationMd5Password(_)
            | Message::AuthenticationSasl(_) => bail!(
                "primary requested password auth; only client-certificate (mTLS) auth \
                 is supported — set the primary's pg_hba.conf to `cert`"
            ),
            Message::ErrorResponse(e) => bail!("auth: {}", error_message(&e)),
            m => bail!("unexpected auth message: {:?}", message_kind(&m)),
        }
    }

    fn await_ready_for_query(&mut self) -> Result<()> {
        loop {
            match self.recv_message_blocking()? {
                Message::ReadyForQuery(_) => return Ok(()),
                Message::BackendKeyData(_) => continue,
                Message::ErrorResponse(e) => bail!("startup: {}", error_message(&e)),
                m => bail!("unexpected startup message: {:?}", message_kind(&m)),
            }
        }
    }
}

/// True when an I/O error is a `SO_RCVTIMEO` read timeout. POSIX surfaces it as
/// `WouldBlock` (EAGAIN) or `TimedOut` depending on platform. `pub(super)` so
/// [`super::stream`]'s `recv_wal` can classify a quiet socket as a timeout.
pub(super) fn is_timeout(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

/// TCP connect to `addr` ("host:port"), trying each resolved address in turn.
fn connect_tcp(addr: &str) -> std::io::Result<TcpStream> {
    let mut last_err = None;
    for a in addr.to_socket_addrs()? {
        match TcpStream::connect_timeout(&a, CONNECT_TIMEOUT) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err
        .unwrap_or_else(|| std::io::Error::other(format!("{addr} resolved to no addresses"))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_gives_up_quickly_on_a_silent_host() {
        let start = Instant::now();
        assert!(connect_tcp("192.0.2.1:5432").is_err());
        assert!(start.elapsed() < CONNECT_TIMEOUT * 3);
    }
}
