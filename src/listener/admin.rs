//! The admin API — expected to be cluster-local and invoked by an actor who controls
//! the lifecycle of the wal-listener.
//! Served on WAL_LISTENER_ADMIN_API_PORT

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::Result;
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;

use super::replication::STATUS_UPDATE_INTERVAL;
use super::{SharedState, process_ms};

/// How many stable session seconds require to allow movement.
const STABLE_SECS: u64 = 15;

/// How fresh should be stream heartbeat for the replication to be considered healthy.
/// conted as constant multipled by the regular statius update frequency.
const LIVENESS_MAX_MS: u64 = 5 * STATUS_UPDATE_INTERVAL.as_millis() as u64;

/// default retry-after reply
const DEFAULT_RETRY_SECS: u64 = 10;
pub(crate) struct Thresholds {
    pub stable_ms: u64,
    pub liveness_max_ms: u64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            stable_ms: STABLE_SECS * 1000,
            liveness_max_ms: LIVENESS_MAX_MS,
        }
    }
}

/// Whether the stream is still running, from the freshness of its last heartbeat.
/// There is no flag to read: a hung receive thread cannot clear one.
fn streaming(state: &SharedState, now: u64, t: &Thresholds) -> bool {
    let beat = state.stream_last_heartbeat_ms.load(Ordering::Acquire);
    beat != 0 && now.saturating_sub(beat) <= t.liveness_max_ms
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Verdict {
    pub allowed: bool,
    pub reasons: Vec<Reason>,
    /// When to ask again. The caller turns this straight into a requeue delay, so the
    /// receiver owns the cadence rather than the caller guessing one.
    pub retry_after_s: u64,
}

/// Why a move is refused. Serialized as its kebab-case name, so the caller matches a
/// stable token instead of parsing prose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Reason {
    /// We are the primary's only synchronous acker: removing us stalls commits.
    SoleSyncAcker,
    /// A peer is covering the quorum, but not yet for long enough to be trusted.
    PeerCoverageTooRecent,
    /// The replication session is up, but not yet for long enough to be trusted.
    StreamTooRecent,
    /// Not streaming, and we hold WAL the main archive does not -- a `hostPath`
    /// staging dir does not survive a move, so those bytes would be lost.
    UnarchivedWalHeld,
}

impl Verdict {
    fn allow() -> Self {
        Verdict {
            allowed: true,
            reasons: Vec::new(),
            retry_after_s: 0,
        }
    }

    /// `wait_ms` is how long until the blocking condition could clear on its own; `0`
    /// when nothing can predict it, in which case the caller gets a poll interval.
    fn block(reasons: Vec<Reason>, wait_ms: u64) -> Self {
        Verdict {
            allowed: false,
            retry_after_s: if wait_ms > 0 {
                wait_ms.div_ceil(1000)
            } else {
                DEFAULT_RETRY_SECS
            },
            reasons,
        }
    }
}

/// `None` once `since` has held for the stability window; otherwise how much longer
/// it needs. A `since` of `0` has never been observed, so it cannot be trusted and
/// nothing can say when it will be.
fn not_yet_stable(now: u64, since: u64, t: &Thresholds) -> Option<u64> {
    if since == 0 {
        return Some(0);
    }
    let age = now.saturating_sub(since);
    (age < t.stable_ms).then(|| t.stable_ms - age)
}

/// Decide whether this receiver may be moved.
///
/// ```text
/// not streaming  ->  allow iff the main archive holds everything we hold
///                    (no primary to re-stream from, so the staging dir is
///                     the only copy of anything it does not)
///
/// streaming      ->  allow iff a peer covers the quorum, stably
///                         AND the stream has been up, stably
/// ```
///
/// "Not streaming" covers a gone primary and a wedged receive thread alike; the gate
/// cannot tell them apart and does not need to, because neither leaves anything to
/// re-stream from. It also means a wedged receiver can never take the streaming path:
/// this endpoint answers from the tokio runtime and keeps answering when the
/// tokio-free receive thread hangs.
pub(crate) fn evaluate(state: &SharedState, now: u64, t: &Thresholds) -> Verdict {
    if !streaming(state, now, t) {
        let held = state.fsyncd_lsn.load(Ordering::Acquire);
        let archived = state.archived_gate.load(Ordering::Acquire);
        return if held <= archived {
            Verdict::allow()
        } else {
            Verdict::block(vec![Reason::UnarchivedWalHeld], 0)
        };
    }

    let mut reasons = Vec::new();
    let mut wait_ms = 0;
    let mut refuse = |reason, wait| {
        reasons.push(reason);
        wait_ms = u64::max(wait_ms, wait);
    };

    if state.sole_acker.load(Ordering::Relaxed) {
        // Nothing predicts when a standby returns, so no countdown to offer.
        refuse(Reason::SoleSyncAcker, 0);
    } else if let Some(wait) =
        not_yet_stable(now, state.sole_acker_since_ms.load(Ordering::Acquire), t)
    {
        refuse(Reason::PeerCoverageTooRecent, wait);
    }
    if let Some(wait) = not_yet_stable(now, state.stream_up_since_ms.load(Ordering::Acquire), t) {
        refuse(Reason::StreamTooRecent, wait);
    }

    if reasons.is_empty() {
        Verdict::allow()
    } else {
        Verdict::block(reasons, wait_ms)
    }
}

fn json(status: StatusCode, body: serde_json::Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .expect("static response builds")
}

async fn route(req: Request<Incoming>, state: Arc<SharedState>) -> Response<Full<Bytes>> {
    match (req.method(), req.uri().path()) {
        (&Method::GET, "/validate-shutdown") => {
            let v = evaluate(&state, process_ms(), &Thresholds::default());
            json(
                StatusCode::OK,
                serde_json::json!({
                    "allowed": v.allowed,
                    "reasons": v.reasons,
                    "retryAfterSeconds": v.retry_after_s,
                }),
            )
        }
        _ => json(StatusCode::NOT_FOUND, serde_json::json!({})),
    }
}

/// Bind and serve the admin API. Disabled unless `WAL_LISTENER_ADMIN_API_PORT` is set,
/// so nothing new is exposed by default. Every failure is non-fatal: the receiver keeps
/// acking WAL and the caller fails closed on an unanswered probe.
pub(crate) async fn serve_admin_api(shared_state: Arc<SharedState>) {
    let Some(port) = std::env::var("WAL_LISTENER_ADMIN_API_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
    else {
        return;
    };
    let listen = format!("0.0.0.0:{port}");
    let listener = match TcpListener::bind(&listen).await {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(
                target = "admin_api",
                "admin API bind {listen} failed: {e:#}"
            );
            return;
        }
    };
    tracing::info!(target = "admin_api", "admin API listening on {listen}");
    if let Err(e) = serve(listener, shared_state).await {
        tracing::warn!(target = "admin_api", "admin API exited: {e:#}");
    }
}

async fn serve(listener: TcpListener, shared_state: Arc<SharedState>) -> Result<()> {
    loop {
        let (tcp, _peer) = listener.accept().await?;
        let state = shared_state.clone();
        tokio::spawn(async move {
            let svc = service_fn(move |req| {
                let state = state.clone();
                async move { Ok::<_, std::convert::Infallible>(route(req, state).await) }
            });
            if let Err(e) = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                .serve_connection(TokioIo::new(tcp), svc)
                .await
            {
                tracing::debug!(target = "admin_api", "connection: {e}");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STABLE_MS: u64 = 60_000;
    const NOW: u64 = 1_000_000;

    fn thresholds() -> Thresholds {
        Thresholds {
            stable_ms: STABLE_MS,
            liveness_max_ms: LIVENESS_MAX_MS,
        }
    }

    /// The steady state: peer covering the quorum, stream up, both long settled, and
    /// holding WAL the archive does not have. Tests mutate one field off this.
    fn healthy() -> SharedState {
        let st = SharedState::default();
        st.stream_last_heartbeat_ms
            .store(NOW - 100, Ordering::Release);
        st.stream_up_since_ms
            .store(NOW - 10 * STABLE_MS, Ordering::Release);
        st.sole_acker_since_ms
            .store(NOW - 10 * STABLE_MS, Ordering::Release);
        st.fsyncd_lsn.store(5000, Ordering::Release);
        st.archived_gate.store(1000, Ordering::Release);
        st
    }

    #[test]
    fn the_liveness_window_outlives_an_idle_receive_loop() {
        // The loop wakes on WAL or on the status-update timeout, so an idle receiver
        // heartbeats only that often. A window at or under it reports every healthy
        // idle receiver as wedged — which is how this was first found, in e2e.
        assert!(
            LIVENESS_MAX_MS > STATUS_UPDATE_INTERVAL.as_millis() as u64,
            "liveness window {LIVENESS_MAX_MS}ms must exceed the {}ms idle wakeup",
            STATUS_UPDATE_INTERVAL.as_millis()
        );
    }

    #[test]
    fn healthy_receiver_may_move() {
        assert_eq!(evaluate(&healthy(), NOW, &thresholds()), Verdict::allow());
    }

    #[test]
    fn a_wedged_hot_path_cannot_use_the_availability_arm() {
        // The API answers from the tokio runtime and keeps answering when the
        // tokio-free receive thread hangs. A wedged receiver must therefore never
        // coast on "a peer covers the quorum" -- it has to satisfy the archive
        // condition instead, because it cannot know the primary is still there.
        for beat in [0, NOW - LIVENESS_MAX_MS - 1] {
            let st = healthy();
            st.stream_last_heartbeat_ms.store(beat, Ordering::Release);
            st.archived_gate.store(4000, Ordering::Release);

            let v = evaluate(&st, NOW, &thresholds());
            assert!(
                !v.allowed,
                "beat={beat} holds un-archived WAL and must block"
            );
            assert_eq!(v.reasons, [Reason::UnarchivedWalHeld], "{v:?}");

            // ...and once the archive holds it all, moving it is fine -- a wedged pod
            // is better restarted than kept.
            st.archived_gate.store(5000, Ordering::Release);
            assert_eq!(evaluate(&st, NOW, &thresholds()), Verdict::allow());
        }
    }

    #[test]
    fn sole_acker_blocks_and_cannot_predict_when_it_clears() {
        let st = healthy();
        st.sole_acker.store(true, Ordering::Relaxed);

        let v = evaluate(&st, NOW, &thresholds());
        assert!(!v.allowed);
        assert_eq!(v.reasons, [Reason::SoleSyncAcker]);
        assert_eq!(
            v.retry_after_s, DEFAULT_RETRY_SECS,
            "nobody knows when the standby returns; offer a poll interval"
        );
    }

    #[test]
    fn a_just_returned_standby_blocks_until_it_has_held() {
        // The AZ-move case: the standby came back 10s ago, so the receiver stopped
        // being sole acker 10s ago and has 50s of the window left to serve.
        let st = healthy();
        st.sole_acker_since_ms
            .store(NOW - 10_000, Ordering::Release);

        let v = evaluate(&st, NOW, &thresholds());
        assert!(!v.allowed);
        assert_eq!(v.retry_after_s, 50, "tell the caller exactly when to retry");
        assert_eq!(v.reasons, [Reason::PeerCoverageTooRecent], "{v:?}");
    }

    #[test]
    fn a_just_restarted_stream_blocks_too() {
        let st = healthy();
        st.stream_up_since_ms.store(NOW - 1_000, Ordering::Release);

        let v = evaluate(&st, NOW, &thresholds());
        assert!(!v.allowed);
        assert_eq!(v.retry_after_s, 59);
    }

    #[test]
    fn state_never_observed_is_not_stable() {
        let st = healthy();
        st.sole_acker_since_ms.store(0, Ordering::Release);

        let v = evaluate(&st, NOW, &thresholds());
        assert!(
            !v.allowed,
            "a value we have never seen change proves nothing"
        );
        assert_eq!(v.reasons, [Reason::PeerCoverageTooRecent], "{v:?}");
    }

    #[test]
    fn when_not_streaming_the_archive_decides() {
        // Nothing to re-stream from, so the staging dir is only expendable once the
        // main archive holds everything in it -- a `hostPath` dir does not survive a move.
        let st = healthy();
        st.stream_last_heartbeat_ms
            .store(NOW - LIVENESS_MAX_MS - 1, Ordering::Release);
        st.archived_gate.store(4000, Ordering::Release);

        let v = evaluate(&st, NOW, &thresholds());
        assert!(!v.allowed);
        assert_eq!(v.reasons, [Reason::UnarchivedWalHeld], "{v:?}");

        st.archived_gate.store(5000, Ordering::Release);
        assert_eq!(
            evaluate(&st, NOW, &thresholds()),
            Verdict::allow(),
            "everything we hold is in the archive: losing the dir costs nothing"
        );
    }

    #[test]
    fn the_durability_arm_ignores_the_sole_acker_window() {
        // Not streaming means no commits are waiting on us, so the quorum argument
        // is moot -- including a sole-acker verdict from before the stream stopped.
        let st = healthy();
        st.stream_last_heartbeat_ms
            .store(NOW - LIVENESS_MAX_MS - 1, Ordering::Release);
        st.stream_up_since_ms.store(NOW - 1, Ordering::Release);
        st.sole_acker.store(true, Ordering::Relaxed);
        st.sole_acker_since_ms.store(NOW - 1, Ordering::Release);
        st.fsyncd_lsn.store(100, Ordering::Release);
        st.archived_gate.store(100, Ordering::Release);

        assert_eq!(evaluate(&st, NOW, &thresholds()), Verdict::allow());
    }
}
