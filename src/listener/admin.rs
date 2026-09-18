//! The admin API — `GET /validate-shutdown`, the receiver's own answer to "may I be
//! moved right now?".
//!
//! Served on a **separate port** (`WAL_LISTENER_ADMIN_API_PORT`) in the clear, holding
//! only [`SharedState`]. The control API's port stays mTLS-pinned: `/v1/connect`
//! re-points the replication stream at an arbitrary host and must never be reachable
//! unauthenticated. This endpoint is read-only and side-effect free.
//!
//! The verdict is deliberately conservative — see [`evaluate`].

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
use super::{SharedState, now_ms};

/// How long `sole_acker` / `primary_connected` must have held their safe value before a
/// move is permitted. A standby that has just come back is not yet proven.
const DEFAULT_STABLE_SECS: u64 = 60;
/// Hot path considered wedged past this, regardless of what it last published.
///
/// Derived from the receive loop's own cadence, not picked: while the stream is idle
/// that loop sits in a blocking socket read for [`STATUS_UPDATE_INTERVAL`], so the
/// heartbeat advances only that often and any shorter window would call a healthy
/// idle receiver dead. Three intervals leaves room for a slow tick.
const LIVENESS_MAX_MS: u64 = 3 * STATUS_UPDATE_INTERVAL.as_millis() as u64;
/// Poll-back interval offered when the block is not time-based, so the caller never
/// has to invent a cadence.
const DEFAULT_RETRY_SECS: u64 = 15;
/// Consent stays withheld this long after the last dr-tail request finished.
///
/// `prepare_taking_over` re-asks on a 5s nap for up to ten minutes, so the gaps between
/// requests are part of one failover, not the end of it. Anything shorter than that nap
/// lets a move land between two retries -- which is the whole failure being prevented.
const DR_TAIL_COOLDOWN_SECS: u64 = 30;

pub(crate) struct Thresholds {
    pub stable_ms: u64,
    pub liveness_max_ms: u64,
    pub dr_tail_cooldown_ms: u64,
}

impl Default for Thresholds {
    fn default() -> Self {
        let stable_secs = std::env::var("WAL_LISTENER_DISRUPTION_STABLE_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(DEFAULT_STABLE_SECS);
        Self {
            stable_ms: stable_secs * 1000,
            liveness_max_ms: LIVENESS_MAX_MS,
            dr_tail_cooldown_ms: DR_TAIL_COOLDOWN_SECS * 1000,
        }
    }
}

/// One consistent read of the state the verdict depends on.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Snapshot {
    pub now_ms: u64,
    pub replication_alive_ms: u64,
    pub primary_connected: bool,
    pub primary_connected_since_ms: u64,
    pub sole_acker: bool,
    pub sole_acker_since_ms: u64,
    pub fsyncd_lsn: u64,
    /// Highest LSN known durable in the main archive, from either archiver.
    pub in_archive_lsn: u64,
    /// In-flight dr-tail requests.
    pub dr_tail_active: u64,
    /// When the last dr-tail request finished; `0` = never served one.
    pub dr_tail_last_active_ms: u64,
}

impl Snapshot {
    fn read(state: &SharedState) -> Self {
        Self {
            now_ms: now_ms(),
            replication_alive_ms: state.replication_alive_ms.load(Ordering::Acquire),
            primary_connected: state.primary_connected.load(Ordering::Acquire),
            primary_connected_since_ms: state.primary_connected_since_ms.load(Ordering::Acquire),
            sole_acker: state.sole_acker.load(Ordering::Relaxed),
            sole_acker_since_ms: state.sole_acker_since_ms.load(Ordering::Acquire),
            fsyncd_lsn: state.fsyncd_lsn.load(Ordering::Acquire),
            in_archive_lsn: state
                .archived_gate
                .load(Ordering::Acquire)
                .max(state.self_archived_lsn.load(Ordering::Acquire)),
            dr_tail_active: state.dr_tail_active.load(Ordering::Acquire),
            dr_tail_last_active_ms: state.dr_tail_last_active_ms.load(Ordering::Acquire),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Verdict {
    pub allowed: bool,
    pub reasons: Vec<String>,
    /// When to ask again. The caller turns this straight into a requeue delay, so the
    /// receiver owns the cadence rather than the caller guessing one.
    pub retry_after_s: u64,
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
pub(crate) fn evaluate(s: &Snapshot, t: &Thresholds) -> Verdict {
    let age = |since: u64| s.now_ms.saturating_sub(since);

    if s.dr_tail_active > 0 {
        return Verdict {
            allowed: false,
            reasons: vec![format!(
                "{} dr-tail upload(s) in flight; the staging dir is the candidate's only source",
                s.dr_tail_active
            )],
            retry_after_s: t.dr_tail_cooldown_ms.div_ceil(1000),
        };
    }
    if s.dr_tail_last_active_ms != 0 {
        let idle = age(s.dr_tail_last_active_ms);
        if idle < t.dr_tail_cooldown_ms {
            return Verdict {
                allowed: false,
                reasons: vec![format!(
                    "served a dr-tail upload {idle}ms ago; a failover retry is still expected"
                )],
                retry_after_s: (t.dr_tail_cooldown_ms - idle).div_ceil(1000),
            };
        }
    }

    if s.replication_alive_ms == 0 || age(s.replication_alive_ms) > t.liveness_max_ms {
        return Verdict {
            allowed: false,
            reasons: vec![format!(
                "replication loop has not reported for {}ms",
                age(s.replication_alive_ms)
            )],
            retry_after_s: DEFAULT_RETRY_SECS,
        };
    }

    if !s.primary_connected {
        return if s.fsyncd_lsn <= s.in_archive_lsn {
            allow()
        } else {
            Verdict {
                allowed: false,
                reasons: vec![format!(
                    "no primary and {} bytes of retained WAL are not in the archive",
                    s.fsyncd_lsn - s.in_archive_lsn
                )],
                retry_after_s: DEFAULT_RETRY_SECS,
            }
        };
    }

    let mut reasons = Vec::new();
    let mut wait_ms = 0u64;
    let mut stable = |flag_ok: bool, since: u64, unmet: String, unstable: &str| {
        if !flag_ok {
            reasons.push(unmet);
        } else if since == 0 {
            reasons.push(format!("{unstable} not yet observed"));
        } else if age(since) < t.stable_ms {
            wait_ms = wait_ms.max(t.stable_ms - age(since));
            reasons.push(format!(
                "{unstable} stable for {}ms, need {}ms",
                age(since),
                t.stable_ms
            ));
        }
    };
    stable(
        !s.sole_acker,
        s.sole_acker_since_ms,
        "sole synchronous acker".to_string(),
        "non-sole-acker",
    );
    stable(
        s.primary_connected,
        s.primary_connected_since_ms,
        "primary disconnected".to_string(),
        "primary-connected",
    );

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
            let snapshot = Snapshot::read(&state);
            let v = evaluate(&snapshot, &Thresholds::default());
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

/// How long SIGTERM may be held while this receiver is the primary's only acker.
/// A bounded delay, not a veto: it must stay under `terminationGracePeriodSeconds`
/// so the process still exits cleanly instead of being SIGKILLed mid-write.
const DEFAULT_SHUTDOWN_HOLD_SECS: u64 = 20;
const INTERLOCK_POLL: Duration = Duration::from_millis(250);

/// Defer SIGTERM while removing this receiver would stall commits on the primary.
///
/// The PodDisruptionBudget and the operator's gate are the real protection; this is
/// the backstop that fires on **every** removal path — operator delete, eviction,
/// drain, a human with `kubectl delete pod` — after the decision has already been
/// made. It holds only for the case that actually costs availability: we are the sole
/// acker *and* a primary is connected to block. With no primary there are no commits
/// waiting on us, so there is nothing to protect and we exit immediately.
pub(crate) async fn hold_shutdown_while_sole_acker(
    terminating: Arc<std::sync::atomic::AtomicBool>,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    state: Arc<SharedState>,
) {
    while !terminating.load(Ordering::Relaxed) {
        tokio::time::sleep(INTERLOCK_POLL).await;
    }
    let hold = Duration::from_secs(
        std::env::var("WAL_LISTENER_SHUTDOWN_HOLD_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(DEFAULT_SHUTDOWN_HOLD_SECS),
    );
    let deadline = tokio::time::Instant::now() + hold;
    let mut held = false;
    while blocking_commits(&state) {
        if tokio::time::Instant::now() >= deadline {
            tracing::warn!(
                target = "admin_api",
                "SIGTERM held {}s as sole acker and still sole; shutting down anyway",
                hold.as_secs()
            );
            break;
        }
        if !held {
            held = true;
            tracing::warn!(
                target = "admin_api",
                "SIGTERM deferred: sole synchronous acker, holding up to {}s",
                hold.as_secs()
            );
        }
        tokio::time::sleep(INTERLOCK_POLL).await;
    }
    if held && !blocking_commits(&state) {
        tracing::info!(
            target = "admin_api",
            "peer acker returned; releasing SIGTERM"
        );
    }
    shutdown.store(true, Ordering::Release);
}

/// Whether going away right now would leave the primary with no synchronous acker.
fn blocking_commits(state: &SharedState) -> bool {
    state.sole_acker.load(Ordering::Relaxed) && state.primary_connected.load(Ordering::Acquire)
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
            dr_tail_cooldown_ms: DR_TAIL_COOLDOWN_SECS * 1000,
        }
    }

    /// The steady state: peer covering the quorum, primary up, both long settled.
    fn healthy() -> Snapshot {
        Snapshot {
            now_ms: NOW,
            replication_alive_ms: NOW - 100,
            primary_connected: true,
            primary_connected_since_ms: NOW - 10 * STABLE_MS,
            sole_acker: false,
            sole_acker_since_ms: NOW - 10 * STABLE_MS,
            fsyncd_lsn: 5000,
            in_archive_lsn: 1000,
            dr_tail_active: 0,
            dr_tail_last_active_ms: 0,
        }
    }

    fn state(sole: bool, connected: bool) -> Arc<SharedState> {
        let st = Arc::new(SharedState::default());
        st.sole_acker.store(sole, Ordering::Relaxed);
        st.primary_connected.store(connected, Ordering::Release);
        st
    }

    #[tokio::test(start_paused = true)]
    async fn sigterm_is_released_as_soon_as_a_peer_takes_over() {
        let st = state(true, true);
        let terminating = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let task = tokio::spawn(hold_shutdown_while_sole_acker(
            terminating,
            shutdown.clone(),
            st.clone(),
        ));

        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(
            !shutdown.load(Ordering::Acquire),
            "must hold while sole acker"
        );

        st.sole_acker.store(false, Ordering::Relaxed);
        task.await.unwrap();
        assert!(
            shutdown.load(Ordering::Acquire),
            "released once a peer covers"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn sigterm_hold_is_bounded_not_a_veto() {
        // Still sole acker when the cap expires: exit anyway, so the container is never
        // SIGKILLed mid-write for want of grace period.
        let st = state(true, true);
        let task = tokio::spawn(hold_shutdown_while_sole_acker(
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
            st,
        ));
        tokio::time::timeout(Duration::from_secs(DEFAULT_SHUTDOWN_HOLD_SECS + 5), task)
            .await
            .expect("hold must be capped")
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn sigterm_is_not_held_without_a_primary() {
        // Nothing is waiting on our acks, so there is no availability to protect.
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        hold_shutdown_while_sole_acker(
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
            shutdown.clone(),
            state(true, false),
        )
        .await;
        assert!(shutdown.load(Ordering::Acquire));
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
        assert_eq!(evaluate(&healthy(), &thresholds()), allow());
    }

    #[test]
    fn a_wedged_hot_path_blocks_even_though_the_api_still_answers() {
        for alive in [0, NOW - LIVENESS_MAX_MS - 1] {
            let s = Snapshot {
                replication_alive_ms: alive,
                ..healthy()
            };
            let v = evaluate(&s, &thresholds());
            assert!(!v.allowed, "alive={alive} must block");
            assert!(v.reasons[0].contains("replication loop"), "{v:?}");
        }
    }

    #[test]
    fn sole_acker_blocks_and_cannot_predict_when_it_clears() {
        let s = Snapshot {
            sole_acker: true,
            sole_acker_since_ms: NOW - 10 * STABLE_MS,
            ..healthy()
        };
        let v = evaluate(&s, &thresholds());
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
        let s = Snapshot {
            sole_acker_since_ms: NOW - 10_000,
            ..healthy()
        };
        let v = evaluate(&s, &thresholds());
        assert!(!v.allowed);
        assert_eq!(v.retry_after_s, 50, "tell the caller exactly when to retry");
        assert!(
            v.reasons[0].contains("non-sole-acker stable for 10000ms"),
            "{v:?}"
        );
    }

    #[test]
    fn a_just_reconnected_primary_blocks_too() {
        let s = Snapshot {
            primary_connected_since_ms: NOW - 1_000,
            ..healthy()
        };
        let v = evaluate(&s, &thresholds());
        assert!(!v.allowed);
        assert_eq!(v.retry_after_s, 59);
    }

    #[test]
    fn state_never_observed_is_not_stable() {
        let s = Snapshot {
            sole_acker_since_ms: 0,
            ..healthy()
        };
        let v = evaluate(&s, &thresholds());
        assert!(
            !v.allowed,
            "a value we have never seen change proves nothing"
        );
        assert!(v.reasons[0].contains("not yet observed"), "{v:?}");
    }

    #[test]
    fn without_a_primary_the_archive_decides() {
        // Nothing to re-stream from, so the staging dir is only expendable once the
        // main archive holds everything in it — a `hostPath` dir does not survive a move.
        let holding = Snapshot {
            primary_connected: false,
            fsyncd_lsn: 5000,
            in_archive_lsn: 4000,
            ..healthy()
        };
        let v = evaluate(&holding, &thresholds());
        assert!(!v.allowed);
        assert!(v.reasons[0].contains("1000 bytes"), "{v:?}");

        let drained = Snapshot {
            in_archive_lsn: 5000,
            ..holding
        };
        assert_eq!(
            evaluate(&drained, &thresholds()),
            allow(),
            "everything we hold is in the archive: losing the dir costs nothing"
        );
    }

    /// The headline of this arm: an in-flight upload outranks every other signal,
    /// including a fully healthy cluster that the availability arm would wave through.
    #[test]
    fn an_in_flight_dr_tail_upload_blocks_a_healthy_receiver() {
        let s = Snapshot {
            dr_tail_active: 1,
            ..healthy()
        };
        let v = evaluate(&s, &thresholds());
        assert!(!v.allowed);
        assert!(
            v.reasons[0].contains("dr-tail upload(s) in flight"),
            "{:?}",
            v.reasons
        );
    }

    /// The case the durability arm gets wrong on its own. Primary down and everything
    /// retained is in the MAIN archive, so that arm says "allowed" — but the candidate
    /// replays from `dr-tail/`, which we are still writing out of a staging dir that a
    /// pod move deletes.
    #[test]
    fn an_in_flight_dr_tail_upload_outranks_the_durability_arm() {
        let base = Snapshot {
            primary_connected: false,
            fsyncd_lsn: 1000,
            in_archive_lsn: 1000,
            ..healthy()
        };
        assert!(
            evaluate(&base, &thresholds()).allowed,
            "durability arm should allow"
        );

        let s = Snapshot {
            dr_tail_active: 1,
            ..base
        };
        assert!(!evaluate(&s, &thresholds()).allowed);
    }

    /// `prepare_taking_over` re-asks on a 5s nap, so the gap between two retries is
    /// still the same failover. Consent must not reopen in that gap.
    #[test]
    fn consent_stays_withheld_through_the_gap_between_dr_tail_retries() {
        let t = thresholds();
        let s = Snapshot {
            dr_tail_last_active_ms: NOW - 5_000,
            ..healthy()
        };
        let v = evaluate(&s, &t);
        assert!(!v.allowed);
        assert!(
            v.reasons[0].contains("dr-tail upload 5000ms ago"),
            "{:?}",
            v.reasons
        );
        assert_eq!(v.retry_after_s, (t.dr_tail_cooldown_ms - 5_000) / 1000);
    }

    #[test]
    fn the_dr_tail_block_releases_once_the_cooldown_elapses() {
        let t = thresholds();
        let s = Snapshot {
            dr_tail_last_active_ms: NOW - t.dr_tail_cooldown_ms,
            ..healthy()
        };
        assert!(evaluate(&s, &t).allowed);
    }

    /// A receiver that has never served a dr-tail upload must not be pinned by the
    /// zero stamp -- the same trap the liveness heartbeat has.
    #[test]
    fn a_receiver_that_never_served_a_dr_tail_upload_is_not_blocked() {
        let s = Snapshot {
            dr_tail_last_active_ms: 0,
            ..healthy()
        };
        assert!(evaluate(&s, &thresholds()).allowed);
    }

    #[test]
    fn the_durability_arm_ignores_the_sole_acker_window() {
        // No primary means no commits to block, so the quorum argument is moot.
        let s = Snapshot {
            primary_connected: false,
            primary_connected_since_ms: NOW - 1,
            sole_acker: true,
            sole_acker_since_ms: NOW - 1,
            fsyncd_lsn: 100,
            in_archive_lsn: 100,
            ..healthy()
        };
        assert_eq!(evaluate(&s, &thresholds()), allow());
    }
}
