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
    pub reasons: Vec<String>,
    /// When to ask again. The caller turns this straight into a requeue delay, so the
    /// receiver owns the cadence rather than the caller guessing one.
    pub retry_after_s: u64,
}

/// Whether `since` has held long enough, and if not, why and for how much longer.
fn held_for(now: u64, since: u64, t: &Thresholds, label: &str) -> Option<(String, u64)> {
    let age = now.saturating_sub(since);
    if since == 0 {
        Some((format!("{label} not yet observed"), 0))
    } else if age < t.stable_ms {
        Some((
            format!("{label} stable for {age}ms, need {}ms", t.stable_ms),
            t.stable_ms - age,
        ))
    } else {
        None
    }
}

fn allow() -> Verdict {
    Verdict {
        allowed: true,
        reasons: Vec::new(),
        retry_after_s: 0,
    }
}

/// Decide whether this receiver may be moved.
///
/// A **dr-tail upload in flight is an unconditional block**, ahead of both arms: during
/// a failover the candidate replays from the `dr-tail/` prefix we are still writing, and
/// the staging dir feeding it does not survive a pod move. The durability arm cannot
/// cover this — it measures the MAIN archive, a different prefix with a different
/// completeness criterion, and it reads "safe" exactly when the primary is down, which
/// is when a failover is happening.
///
/// Otherwise, two independent ways to be safe:
/// - **Availability arm** — a peer is covering the synchronous quorum and the link to
///   the primary is up, both stably. Losing us costs a catch-up, not writes.
/// - **Durability arm** — no primary to re-stream from, but everything we hold is
///   already in the main archive, so the staging dir carries nothing unique. This is
///   the arm that matters for a `hostPath` staging dir, which does not survive a move.
///
/// Everything else blocks, including a hot path that has stopped heart-beating: this
/// endpoint answers from the tokio runtime and stays responsive when the tokio-free
/// receive thread wedges, so the stamp is the only evidence that it is alive.
pub(crate) fn evaluate(state: &SharedState, now: u64, t: &Thresholds) -> Verdict {
    let in_flight = state.dr_tail_upload_active.load(Ordering::Acquire);
    if in_flight > 0 {
        return Verdict {
            allowed: false,
            reasons: vec![format!(
                "{in_flight} dr-tail upload(s) in flight; the staging dir is the candidate's only source"
            )],
            retry_after_s: DEFAULT_RETRY_SECS,
        };
    }

    // Not streaming covers both "the primary is gone" and "our receive thread
    // wedged", and the gate cannot tell them apart -- nor does it need to. Either way
    // there is nothing to re-stream from, so the staging dir is expendable only once
    // the archive holds everything in it.
    if !streaming(state, now, t) {
        let held = state.fsyncd_lsn.load(Ordering::Acquire);
        let archived = state.archived_gate.load(Ordering::Acquire);
        return if held <= archived {
            allow()
        } else {
            Verdict {
                allowed: false,
                reasons: vec![format!(
                    "not streaming and {} bytes of retained WAL are not in the archive",
                    held - archived
                )],
                retry_after_s: DEFAULT_RETRY_SECS,
            }
        };
    }

    let mut reasons = Vec::new();
    let mut wait_ms = 0u64;
    let mut note = |held: Option<(String, u64)>| {
        if let Some((why, wait)) = held {
            reasons.push(why);
            wait_ms = wait_ms.max(wait);
        }
    };
    if state.sole_acker.load(Ordering::Relaxed) {
        note(Some(("sole synchronous acker".to_string(), 0)));
    } else {
        note(held_for(
            now,
            state.sole_acker_since_ms.load(Ordering::Acquire),
            t,
            "non-sole-acker",
        ));
    }
    note(held_for(
        now,
        state.stream_up_since_ms.load(Ordering::Acquire),
        t,
        "stream-up",
    ));

    if reasons.is_empty() {
        allow()
    } else {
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
        assert_eq!(evaluate(&healthy(), NOW, &thresholds()), allow());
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
            assert!(v.reasons[0].contains("not streaming"), "{v:?}");

            // ...and once the archive holds it all, moving it is fine -- a wedged pod
            // is better restarted than kept.
            st.archived_gate.store(5000, Ordering::Release);
            assert_eq!(evaluate(&st, NOW, &thresholds()), allow());
        }
    }

    #[test]
    fn sole_acker_blocks_and_cannot_predict_when_it_clears() {
        let st = healthy();
        st.sole_acker.store(true, Ordering::Relaxed);

        let v = evaluate(&st, NOW, &thresholds());
        assert!(!v.allowed);
        assert_eq!(v.reasons, vec!["sole synchronous acker".to_string()]);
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
        assert!(
            v.reasons[0].contains("non-sole-acker stable for 10000ms"),
            "{v:?}"
        );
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
        assert!(v.reasons[0].contains("not yet observed"), "{v:?}");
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
        assert!(v.reasons[0].contains("1000 bytes"), "{v:?}");

        st.archived_gate.store(5000, Ordering::Release);
        assert_eq!(
            evaluate(&st, NOW, &thresholds()),
            allow(),
            "everything we hold is in the archive: losing the dir costs nothing"
        );
    }

    /// The headline of this arm: an in-flight upload outranks every other signal,
    /// including a fully healthy cluster that the availability arm would wave through.
    #[test]
    fn an_in_flight_dr_tail_upload_blocks_a_healthy_receiver() {
        let st = healthy();
        st.dr_tail_upload_active.store(1, Ordering::Release);

        let v = evaluate(&st, NOW, &thresholds());
        assert!(!v.allowed);
        assert!(
            v.reasons[0].contains("dr-tail upload(s) in flight"),
            "{:?}",
            v.reasons
        );
    }

    /// The case the durability arm gets wrong on its own. Not streaming and everything
    /// retained is in the MAIN archive, so that arm says "allowed" -- but the candidate
    /// replays from `dr-tail/`, which we are still writing out of a staging dir that a
    /// pod move deletes.
    #[test]
    fn an_in_flight_dr_tail_upload_outranks_the_durability_arm() {
        let st = healthy();
        st.stream_last_heartbeat_ms
            .store(NOW - LIVENESS_MAX_MS - 1, Ordering::Release);
        st.fsyncd_lsn.store(1000, Ordering::Release);
        st.archived_gate.store(1000, Ordering::Release);
        assert!(
            evaluate(&st, NOW, &thresholds()).allowed,
            "durability arm should allow"
        );

        st.dr_tail_upload_active.store(1, Ordering::Release);
        assert!(!evaluate(&st, NOW, &thresholds()).allowed);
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

        assert_eq!(evaluate(&st, NOW, &thresholds()), allow());
    }
}
