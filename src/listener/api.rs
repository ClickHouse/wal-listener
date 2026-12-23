//! The sync-replica control API the control plane calls.
//!
//! Lives in the `sync_replica` domain and reads the controller's [`SharedState`]
//! bridge directly — it never touches the receive hot path. Served on the controller's runtime via `hyper`.
//!
//! This module owns the generic server orchestration — bind/accept, the per-
//! connection HTTP/1 driver, and the optional mTLS wrap. The two concerns it
//! delegates:
//! - [`tls`] — the control-server TLS config and PEM loaders ([`tls::control_tls_from`]).
//! - [`routes`] — request routing, the `/v1/*` handlers, and their request types.
//!
//! **Security:** mTLS with the client pinned by a DNS SAN.

mod routes;
mod tls;

pub(crate) use tls::{ControlTls, admin_tls_from_env, control_tls_from};

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::{TcpListener, TcpStream};

use super::{SharedState, Uploader};

const ACCEPT_RETRY: Duration = Duration::from_millis(100);

/// What the API serves — the controller's shared state and (when the DR-tail lane
/// is enabled) the uploader (which owns the retained-partials dir).
/// Decoupled from the receiver internals: only [`SharedState`] + [`Uploader`].
pub(crate) struct ApiState {
    pub shared_state: Arc<SharedState>,
    pub uploader: Option<Arc<Uploader>>,
    pub prev_instance_stamp_frontier: u64,
}

/// Bind and serve the control API: the listen port comes from
/// `WAL_LISTENER_CONTROL_PORT` (default `8444`; the bind host is fixed at `0.0.0.0`),
/// `tls` from [`control_tls_from`], resolved by the caller before spawning so a
/// TLS misconfiguration stops the process instead of leaving the API down. A bind
/// failure is non-fatal — the receiver still acks WAL; the CP just degrades to
/// promote-at-standby-LSN — so we log and return. Runs until the spawned task is
/// aborted.
/// `uploader` is the DR-tail handle when that lane is enabled, else `None`
/// (`/v1/upload` then reports "not configured").
pub(crate) async fn serve_api(
    shared_state: Arc<SharedState>,
    uploader: Option<Arc<Uploader>>,
    prev_instance_stamp_frontier: u64,
    tls: Arc<tls::ControlTls>,
) {
    // Only the port is configurable; the bind host is fixed at 0.0.0.0.
    let port = std::env::var("WAL_LISTENER_CONTROL_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(8444);
    let listen = format!("0.0.0.0:{port}");
    let listener = match TcpListener::bind(&listen).await {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(
                target = "sync_replica_api",
                "control API bind {listen} failed: {e:#}"
            );
            return;
        }
    };
    tracing::info!(
        target = "sync_replica_api",
        "control API listening on {listen} (mTLS)"
    );
    let state = Arc::new(ApiState {
        shared_state,
        uploader,
        prev_instance_stamp_frontier,
    });
    serve(listener, state, tls).await;
}

/// Accept next connection, retrying errors: running out of fds or a client aborting
/// its connection must not end the API
pub(crate) async fn accept(listener: &TcpListener, target: &str) -> (TcpStream, SocketAddr) {
    loop {
        match listener.accept().await {
            Ok(conn) => return conn,
            Err(e) => {
                tracing::warn!(target, "accept: {e}");
                tokio::time::sleep(ACCEPT_RETRY).await;
            }
        }
    }
}

/// The accept loop: serve the control API on a pre-bound listener until the task
/// is dropped. One detached connection task each; HTTP/1 with a 10s header-read
/// timeout. Every accepted stream is wrapped in mTLS. Kept as a separate helper
/// (from [`serve_api`]) so tests can inject an ephemeral listener + test TLS.
async fn serve(listener: TcpListener, state: Arc<ApiState>, tls: Arc<tls::ControlTls>) {
    let acceptor = tokio_rustls::TlsAcceptor::from(tls.config.clone());
    loop {
        let (tcp, peer) = accept(&listener, "sync_replica_api").await;
        let state = state.clone();
        let (acceptor, tls) = (acceptor.clone(), tls.clone());
        tokio::spawn(async move {
            match acceptor.accept(tcp).await {
                // The client-name pin, before any HTTP is read.
                Ok(stream) if tls.peer_allowed(stream.get_ref().1) => {
                    serve_conn(TokioIo::new(stream), state).await
                }
                Ok(_) => tracing::warn!(
                    target = "sync_replica_api",
                    "control client {peer} refused: its cert lacks the pinned DNS SAN"
                ),
                // A failed handshake (no/!valid client cert) is a normal
                // probe; log at debug and drop the connection.
                Err(e) => tracing::debug!(target = "sync_replica_api", "tls handshake: {e}"),
            }
        });
    }
}

/// Run one HTTP/1 connection to completion. Generic over the IO so the route tests
/// can drive it over plain TCP while production always passes a TLS stream.
async fn serve_conn<I>(io: I, state: Arc<ApiState>)
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let service = service_fn(move |req| routes::route(req, state.clone()));
    if let Err(e) = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .serve_connection(io, service)
        .await
    {
        tracing::debug!(target = "sync_replica_api", "connection: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn accept_survives_errors() {
        // accept fails with EINVAL until socket listens
        let socket =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        socket.set_nonblocking(true).unwrap();
        let any = SocketAddr::from(([127, 0, 0, 1], 0));
        socket.bind(&any.into()).unwrap();
        let listener = TcpListener::from_std(socket.try_clone().unwrap().into()).unwrap();
        #[cfg(target_os = "linux")]
        assert!(listener.accept().await.is_err());

        let connect = async {
            tokio::time::sleep(ACCEPT_RETRY / 2).await;
            socket.listen(1).unwrap();
            TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap()
        };
        let ((_, peer), client) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(accept(&listener, "sync_replica_api"), connect)
        })
        .await
        .unwrap();
        assert_eq!(peer, client.local_addr().unwrap());
    }
}
