//! The sync-replica control API the control plane calls.
//!
//! Lives in the `sync_replica` domain and reads the controller's [`SharedState`]
//! bridge directly — it never touches the receive hot path. Served on the controller's runtime via `hyper`.
//!
//! This module owns the generic server orchestration — bind/accept, the per-
//! connection HTTP/1 driver, and the optional mTLS wrap. The two concerns it
//! delegates:
//! - [`tls`] — the control-server TLS config and PEM loaders
//!   ([`tls::control_tls_from_env`]).
//! - [`routes`] — request routing, the `/v1/*` handlers, and their request types.
//!
//! **Security:** mTLS with the client pinned by a DNS SAN, checked after the
//! handshake and before any HTTP; read once at startup. See the [`tls`] module docs.
//! Fail-closed: with the control-TLS env unset the process refuses to start unless
//! `WAL_LISTENER_CONTROL_INSECURE=1` asks for plain HTTP.

mod routes;
mod tls;

pub(crate) use tls::{ControlTls, admin_tls_from_env, control_tls_from_env};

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
    pub prev_instance_stamp_frontier: u64,
}

/// Bind and serve the control API: the listen port comes from
/// `WAL_LISTENER_CONTROL_PORT` (default `8444`; the bind host is fixed at `0.0.0.0`),
/// `tls` from [`control_tls_from_env`], resolved by the caller before spawning so a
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
    tls: Option<Arc<tls::ControlTls>>,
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
    let scheme = if tls.is_some() { "mTLS" } else { "plain HTTP" };
    tracing::info!(
        target = "sync_replica_api",
        "control API listening on {listen} ({scheme})"
    );
    let state = Arc::new(ApiState {
        shared_state,
        uploader,
        prev_instance_stamp_frontier,
    });
    if let Err(e) = serve(listener, state, tls).await {
        tracing::warn!(target = "sync_replica_api", "control API exited: {e:#}");
    }
}

/// The accept loop: serve the control API on a pre-bound listener until the task
/// is dropped. One detached connection task each; HTTP/1 with a 10s header-read
/// timeout. `tls = Some(_)` wraps every
/// accepted stream in mTLS; `None` serves plain HTTP. Kept as a separate helper
/// (from [`serve_api`]) so tests can inject an ephemeral listener + test TLS.
async fn serve(
    listener: TcpListener,
    state: Arc<ApiState>,
    tls: Option<Arc<tls::ControlTls>>,
) -> Result<()> {
    let acceptor = tls.map(|t| (tokio_rustls::TlsAcceptor::from(t.config.clone()), t));
    loop {
        let (tcp, peer) = listener.accept().await?;
        let state = state.clone();
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            match acceptor {
                Some((acc, tls)) => match acc.accept(tcp).await {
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
