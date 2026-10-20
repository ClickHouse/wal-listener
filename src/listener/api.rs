//! The sync-replica control API the Ubicloud control plane calls.
//!
//! Lives in the `sync_replica` domain and reads the controller's [`SharedState`]
//! bridge directly — it never touches `SegmentAccumulator` or the receive
//! handler. Served on the controller's runtime via `hyper`.
//!
//! This module owns the generic server orchestration — bind/accept, the per-
//! connection HTTP/1 driver, and the optional mTLS wrap. The two concerns it
//! delegates:
//! - [`tls`] — the control-server TLS config, PEM loaders, and the client-CN
//!   pinning verifier ([`tls::control_tls_from_env`]).
//! - [`routes`] — request routing, the `/v1/*` handlers, and their request types.
//!
//! **Security:** mTLS with client-CN pinning; see the [`tls`] module docs. With
//! the control-TLS env unset we fall back to plain HTTP (local/tests).

mod routes;
mod tls;

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;

use super::{SharedState, Uploader};

/// What the API serves — the controller's shared state and (when the DR-tail lane
/// is enabled) the uploader (which owns the retained-partials dir).
/// Decoupled from the receiver internals: only [`SharedState`] + [`Uploader`].
pub(crate) struct ApiState {
    pub shared_state: Arc<SharedState>,
    pub uploader: Option<Arc<Uploader>>,
    /// Frontier a predecessor stamped, served while our disk holds less; `0` = none.
    pub stamp_frontier: u64,
}

/// Bind and serve the control API, resolving everything from the environment: the
/// listen port (`WAL_LISTENER_CONTROL_PORT`, default `8444`; the bind host is fixed at
/// `0.0.0.0`) and mTLS ([`tls::control_tls_from_env`]). Every failure here is
/// non-fatal — the receiver still acks WAL; the CP just degrades to
/// promote-at-standby-LSN — so we log and return rather than propagate. Runs until
/// the spawned task is aborted.
/// `uploader` is the DR-tail handle when that lane is enabled, else `None`
/// (`/v1/upload` then reports "not configured").
pub(crate) async fn serve_api(
    shared_state: Arc<SharedState>,
    uploader: Option<Arc<Uploader>>,
    stamp_frontier: u64,
) {
    // Only the port is configurable; the bind host is fixed at 0.0.0.0.
    let port = std::env::var("WAL_LISTENER_CONTROL_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(8444);
    let listen = format!("0.0.0.0:{port}");
    // Resolve mTLS before binding: a bad/partial cert env is refused outright
    // rather than silently served in the clear — the control API must never be
    // reachable unauthenticated.
    let tls = match tls::control_tls_from_env() {
        Ok(t) => t,
        Err(e) => {
            tracing::error!(target = "sync_replica_api", "control API TLS config: {e:#}");
            return;
        }
    };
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
    let scheme = if tls.is_some() { "mTLS" } else { "plain HTTP" };
    tracing::info!(
        target = "sync_replica_api",
        "control API listening on {listen} ({scheme})"
    );
    let state = Arc::new(ApiState {
        shared_state,
        uploader,
        stamp_frontier,
    });
    if let Err(e) = serve(listener, state, tls).await {
        tracing::warn!(target = "sync_replica_api", "control API exited: {e:#}");
    }
}

/// The accept loop: serve the control API on a pre-bound listener until the task
/// is dropped. One detached connection task each; HTTP/1 with a 10s header-read
/// timeout (matching the fork's `ReadHeaderTimeout`). `tls = Some(_)` wraps every
/// accepted stream in mTLS; `None` serves plain HTTP. Kept as a separate helper
/// (from [`serve_api`]) so tests can inject an ephemeral listener + test TLS.
async fn serve(
    listener: TcpListener,
    state: Arc<ApiState>,
    tls: Option<Arc<rustls::ServerConfig>>,
) -> Result<()> {
    let acceptor = tls.map(tokio_rustls::TlsAcceptor::from);
    loop {
        let (tcp, _peer) = listener.accept().await?;
        let state = state.clone();
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            match acceptor {
                Some(acc) => match acc.accept(tcp).await {
                    Ok(stream) => serve_conn(TokioIo::new(stream), state).await,
                    // A failed handshake (no/!valid client cert) is a normal
                    // probe; log at debug and drop the connection.
                    Err(e) => tracing::debug!(target = "sync_replica_api", "tls handshake: {e}"),
                },
                None => serve_conn(TokioIo::new(tcp), state).await,
            }
        });
    }
}

/// Run one HTTP/1 connection to completion. Generic over the IO so the plain-TCP
/// and TLS-wrapped streams share the same routing.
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
