//! The admin API — expected to be cluster-local and invoked by an actor who controls
//! the lifecycle of the wal-listener.
//!
//! Over mTLS on WAL_LISTENER_ADMIN_TLS_PORT ([`super::api::admin_tls_from_env`]):
//! `GET /validate-shutdown` — may this receiver be moved? `GET`/`POST /batching` — read
//! or set fsync batching. Both ports serve `GET /metrics` (Prometheus text for a
//! node-local agent) and `GET /healthz` (kubelet's probes); WAL_LISTENER_ADMIN_API_PORT
//! is plain HTTP because neither the scraper nor kubelet has a client cert.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::Result;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;

use super::api::ControlTls;
use super::replication::STATUS_UPDATE_INTERVAL;
use super::{Batching, SharedState, process_ms};

/// How many stable session seconds are required to allow movement.
const STABLE_SECS: u64 = 15;

/// How fresh should be stream heartbeat for the replication to be considered healthy.
/// counted as a constant multiplied by the regular status update frequency.
const LIVENESS_MAX_MS: u64 = 5 * STATUS_UPDATE_INTERVAL.as_millis() as u64;

/// default retry-after reply
const DEFAULT_RETRY_SECS: u64 = 10;

pub(crate) struct StabilityThresholds {
    pub stable_ms: u64,
    pub liveness_max_ms: u64,
}

impl Default for StabilityThresholds {
    fn default() -> Self {
        Self {
            stable_ms: STABLE_SECS * 1000,
            liveness_max_ms: LIVENESS_MAX_MS,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ShutdownVerdict {
    pub allowed: bool,
    pub reason: ShutdownDenyReason,
    pub retry_after_s: u64,
}

/// Why a move is refused. Serialized as its kebab-case name, so the caller matches a
/// stable token instead of parsing prose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ShutdownDenyReason {
    Empty,
    /// We are the primary's only synchronous acker: removing us stalls commits
    SoleSyncAcker,
    /// A peer is covering the quorum, but not yet for long enough to be trusted
    SoleSyncAckerRecent,
    /// The replication session came up -- or dropped -- too recently to be trusted
    StreamChangeRecent,
    /// Locally stored Wal required for durability
    UnarchivedWalHeld,
    // The archive is currently uploading the WAL backlog, so we cannot move until it finishes
    WalArchiveInProgress,
}

impl ShutdownVerdict {
    fn allow() -> Self {
        ShutdownVerdict {
            allowed: true,
            reason: ShutdownDenyReason::Empty,
            retry_after_s: 0,
        }
    }

    /// default deny verdict, with a retry-after of 10s if no other reason is known.
    fn deny(reason: ShutdownDenyReason, wait_ms: u64) -> Self {
        ShutdownVerdict {
            allowed: false,
            reason,
            retry_after_s: if wait_ms > 0 {
                wait_ms.div_ceil(1000)
            } else {
                DEFAULT_RETRY_SECS
            },
        }
    }
}

/// Returns milliseconds to wait until the given `since` is considered stable, or `None`.
fn wait_for_stable_ms(now: u64, since: u64, t: &StabilityThresholds) -> Option<u64> {
    if since == 0 {
        return Some(0);
    }
    let age = now.saturating_sub(since);
    (age < t.stable_ms).then(|| t.stable_ms - age)
}

/// Streaming: we sent the primary a status update within the window.
/// A new session alone doesn't count; a failing one restarts every 2s.
fn is_streaming(state: &SharedState, now: u64, liveness_max_ms: u64) -> bool {
    let beat = state.stream_last_heartbeat_ms.load(Ordering::Acquire);
    let up = state.stream_up_since_ms.load(Ordering::Acquire);
    beat > up && now.saturating_sub(beat) <= liveness_max_ms
}

/// Decide whether this receiver may be moved or gracefully terminated.
pub(crate) fn evaluate_shutdown(
    state: &SharedState,
    now: u64,
    t: &StabilityThresholds,
) -> ShutdownVerdict {
    let beat = state.stream_last_heartbeat_ms.load(Ordering::Acquire);
    let streaming = is_streaming(state, now, t.liveness_max_ms);
    if !streaming {
        let held = state.fsyncd_lsn.load(Ordering::Acquire);
        let archived = state.archived_gate.load(Ordering::Acquire);
        let archiving = state.archive_api_inprogress.load(Ordering::Acquire) > 0;
        if held > archived {
            return ShutdownVerdict::deny(ShutdownDenyReason::UnarchivedWalHeld, 0);
        }
        if archiving {
            return ShutdownVerdict::deny(ShutdownDenyReason::WalArchiveInProgress, 0);
        }
        // Ok to move not-streaming listener if it doesn't hold any WAL the archive doesn't have,
        // and the archive isn't currently being uploaded.
        return match wait_for_stable_ms(now, beat.saturating_add(t.liveness_max_ms), t) {
            Some(wait) => ShutdownVerdict::deny(ShutdownDenyReason::StreamChangeRecent, wait),
            None => ShutdownVerdict::allow(),
        };
    }

    if state.sole_acker.load(Ordering::Relaxed) {
        // Nothing predicts when a standby returns, so no countdown to offer.
        ShutdownVerdict::deny(ShutdownDenyReason::SoleSyncAcker, 0)
    } else if let Some(wait) =
        wait_for_stable_ms(now, state.sole_acker_since_ms.load(Ordering::Acquire), t)
    {
        ShutdownVerdict::deny(ShutdownDenyReason::SoleSyncAckerRecent, wait)
    } else if let Some(wait) =
        wait_for_stable_ms(now, state.stream_up_since_ms.load(Ordering::Acquire), t)
    {
        ShutdownVerdict::deny(ShutdownDenyReason::StreamChangeRecent, wait)
    } else {
        ShutdownVerdict::allow()
    }
}

fn json(status: StatusCode, body: serde_json::Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .expect("static response builds")
}

/// Prometheus text exposition; every value is one atomic read, so a scrape cannot
/// block the receive path. No labels: one pod is one tenant, so the scraper adds it.
fn render_metrics(state: &SharedState, now: u64) -> String {
    // WAL fsynced to local disk; 0 before the first connect.
    let fsynced_lsn_bytes = state.fsyncd_lsn.load(Ordering::Acquire);
    // Highest WAL offset durable in object storage, by this receiver or the primary.
    let archived_lsn_bytes = state.archived_gate.load(Ordering::Acquire);
    // Time as the primary's only synchronous acker, credited per poller tick.
    let sole_acker_ms_total = state.sole_acker_ms_total.load(Ordering::Acquire);
    // The ceiling caps the flush LSN this receiver is willing to report. `u64::MAX`
    // means no cap, so any other value means back-pressure is engaged.
    let ceiling = state.ack_ceiling.load(Ordering::Acquire);
    let back_pressure_engaged = u8::from(ceiling != u64::MAX);
    let fsyncs_total = state.fsyncs_total.load(Ordering::Relaxed);
    let fsync_us_total = state.fsync_us_total.load(Ordering::Relaxed);
    // Raw age rather than a liveness flag, so a receiver creeping toward the window
    // is visible. Absent until the first heartbeat: there is no age to report yet.
    let beat = state.stream_last_heartbeat_ms.load(Ordering::Acquire);
    let heartbeat_block = if beat == 0 {
        String::new()
    } else {
        let heartbeat_age_ms = now.saturating_sub(beat);
        format!(
            "# TYPE wal_listener_heartbeat_age_ms gauge\n\
             wal_listener_heartbeat_age_ms {heartbeat_age_ms}\n"
        )
    };

    format!(
        "\
# TYPE wal_listener_fsynced_lsn_bytes gauge
wal_listener_fsynced_lsn_bytes {fsynced_lsn_bytes}
# TYPE wal_listener_archived_lsn_bytes gauge
wal_listener_archived_lsn_bytes {archived_lsn_bytes}
# TYPE wal_listener_sole_acker_ms_total counter
wal_listener_sole_acker_ms_total {sole_acker_ms_total}
# TYPE wal_listener_back_pressure_engaged gauge
wal_listener_back_pressure_engaged {back_pressure_engaged}
# TYPE wal_listener_fsyncs_total counter
wal_listener_fsyncs_total {fsyncs_total}
# TYPE wal_listener_fsync_us_total counter
wal_listener_fsync_us_total {fsync_us_total}
{heartbeat_block}"
    )
}

async fn route(
    req: Request<Incoming>,
    state: Arc<SharedState>,
    disable_mtls: bool,
) -> Response<Full<Bytes>> {
    match (req.method(), req.uri().path()) {
        // If this answers, the poller, disk manager and APIs are running.
        (&Method::GET, "/healthz") => json(StatusCode::OK, serde_json::json!({})),
        (&Method::GET, "/metrics") => Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/plain; version=0.0.4; charset=utf-8")
            .body(Full::new(Bytes::from(render_metrics(&state, process_ms()))))
            .expect("static response builds"),
        _ if disable_mtls => json(StatusCode::NOT_FOUND, serde_json::json!({})),
        (&Method::GET, "/validate-shutdown") => {
            let v = evaluate_shutdown(&state, process_ms(), &StabilityThresholds::default());
            json(
                StatusCode::OK,
                serde_json::json!({
                    "allowed": v.allowed,
                    "reason": v.reason,
                    "retryAfterSeconds": v.retry_after_s,
                }),
            )
        }
        (&Method::GET, "/batching") => json(StatusCode::OK, batching_json(state.batching())),
        (&Method::POST, "/batching") => set_batching(req, &state).await,
        _ => json(StatusCode::NOT_FOUND, serde_json::json!({})),
    }
}

/// Longest batch window `POST /batching` accepts.
const MAX_BATCH_WINDOW_MS: u16 = 1000;

/// `POST /batching` body; a missing field keeps its current value.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct BatchingReq {
    force_sole_acker_batching: Option<bool>,
    batch_window_ms: Option<u16>,
    sole_acker_batch_window_ms: Option<u16>,
}

fn batching_json(b: Batching) -> serde_json::Value {
    serde_json::json!({
        "forceSoleAckerBatching": b.force_sole_acker,
        "batchWindowMs": b.window_ms,
        "soleAckerBatchWindowMs": b.sole_acker_window_ms,
    })
}

async fn set_batching(req: Request<Incoming>, state: &SharedState) -> Response<Full<Bytes>> {
    let parsed = match req.into_body().collect().await {
        Ok(b) => serde_json::from_slice::<BatchingReq>(&b.to_bytes()).map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    let r = match parsed {
        // A long window holds every commit while this is the sole acker.
        Ok(r)
            if matches!(r.batch_window_ms, None | Some(1..=MAX_BATCH_WINDOW_MS))
                && matches!(
                    r.sole_acker_batch_window_ms,
                    None | Some(1..=MAX_BATCH_WINDOW_MS)
                ) =>
        {
            r
        }
        Ok(_) => {
            return json(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": format!("windows must be 1-{MAX_BATCH_WINDOW_MS} ms") }),
            );
        }
        Err(e) => return json(StatusCode::BAD_REQUEST, serde_json::json!({ "error": e })),
    };
    let now = batching_json(state.update_batching(|b| {
        if let Some(v) = r.force_sole_acker_batching {
            b.force_sole_acker = v;
        }
        if let Some(v) = r.batch_window_ms {
            b.window_ms = v;
        }
        if let Some(v) = r.sole_acker_batch_window_ms {
            b.sole_acker_window_ms = v;
        }
    }));
    tracing::info!(target = "admin_api", "batching set to {now}");
    json(StatusCode::OK, now)
}

/// Bind and serve the admin API over mTLS, and its probes over plain HTTP. A bind
/// failure is non-fatal: the receiver keeps acking WAL and the caller fails closed on
/// an unanswered probe.
pub(crate) async fn serve_admin_api(
    shared_state: Arc<SharedState>,
    tls_port: u16,
    tls: Arc<ControlTls>,
) {
    let plain_port = std::env::var("WAL_LISTENER_ADMIN_API_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok());
    tokio::join!(
        bind_and_serve(plain_port, None, shared_state.clone()),
        bind_and_serve(Some(tls_port), Some(tls), shared_state),
    );
}

async fn bind_and_serve(
    port: Option<u16>,
    tls: Option<Arc<ControlTls>>,
    shared_state: Arc<SharedState>,
) {
    let Some(port) = port else {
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
    let scheme = if tls.is_some() { "mTLS" } else { "plain HTTP" };
    tracing::info!(
        target = "admin_api",
        "admin API listening on {listen} ({scheme})"
    );
    let disable_mtls = tls.is_none();
    if let Err(e) = serve(listener, shared_state, tls, disable_mtls).await {
        tracing::warn!(target = "admin_api", "admin API exited: {e:#}");
    }
}

/// The accept loop; `tls = Some(_)` wraps every accepted stream in mTLS, and
/// `disable_mtls = true` serves only `/healthz` and `/metrics`.
pub(crate) async fn serve(
    listener: TcpListener,
    shared_state: Arc<SharedState>,
    tls: Option<Arc<ControlTls>>,
    disable_mtls: bool,
) -> Result<()> {
    let acceptor = tls.map(|t| (tokio_rustls::TlsAcceptor::from(t.config.clone()), t));
    loop {
        let (tcp, peer) = listener.accept().await?;
        let state = shared_state.clone();
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            match acceptor {
                Some((acc, tls)) => match acc.accept(tcp).await {
                    // The client-name pin, before any HTTP is read.
                    Ok(stream) if tls.peer_allowed(stream.get_ref().1) => {
                        serve_conn(TokioIo::new(stream), state, disable_mtls).await
                    }
                    Ok(_) => tracing::warn!(
                        target = "admin_api",
                        "admin client {peer} refused: its cert lacks the pinned DNS SAN"
                    ),
                    Err(e) => tracing::debug!(target = "admin_api", "tls handshake: {e}"),
                },
                None => serve_conn(TokioIo::new(tcp), state, disable_mtls).await,
            }
        });
    }
}

async fn serve_conn<I>(io: I, state: Arc<SharedState>, disable_mtls: bool)
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let svc = service_fn(move |req| {
        let state = state.clone();
        async move { Ok::<_, std::convert::Infallible>(route(req, state, disable_mtls).await) }
    });
    if let Err(e) = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .serve_connection(io, svc)
        .await
    {
        tracing::debug!(target = "admin_api", "connection: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STABLE_MS: u64 = 60_000;
    const NOW: u64 = 1_000_000;

    /// A heartbeat old enough that the stream reads as long gone, not just dropped.
    const LONG_GONE_BEAT: u64 = NOW - LIVENESS_MAX_MS - STABLE_MS - 1;

    fn thresholds() -> StabilityThresholds {
        StabilityThresholds {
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
        assert_eq!(
            evaluate_shutdown(&healthy(), NOW, &thresholds()),
            ShutdownVerdict::allow()
        );
    }

    fn sample(body: &str, name: &str) -> String {
        body.lines()
            .find_map(|l| l.strip_prefix(&format!("{name} ")))
            .unwrap_or_else(|| panic!("{name} missing in:\n{body}"))
            .to_string()
    }

    #[test]
    fn renders_every_series() {
        let st = healthy();
        st.sole_acker_ms_total.store(2_000, Ordering::Release);
        st.fsyncs_total.store(3, Ordering::Relaxed);
        st.fsync_us_total.store(450, Ordering::Relaxed);
        let body = render_metrics(&st, NOW);

        assert_eq!(sample(&body, "wal_listener_fsynced_lsn_bytes"), "5000");
        assert_eq!(sample(&body, "wal_listener_archived_lsn_bytes"), "1000");
        assert_eq!(sample(&body, "wal_listener_sole_acker_ms_total"), "2000");
        assert_eq!(sample(&body, "wal_listener_back_pressure_engaged"), "0");
        assert_eq!(sample(&body, "wal_listener_heartbeat_age_ms"), "100");
        assert_eq!(sample(&body, "wal_listener_fsyncs_total"), "3");
        assert_eq!(sample(&body, "wal_listener_fsync_us_total"), "450");
        assert_eq!(body.matches("# TYPE ").count(), 7, "a series went missing");
        assert!(body.ends_with("wal_listener_heartbeat_age_ms 100\n"));
    }

    /// An age needs a heartbeat: reporting 0 would claim one just arrived.
    #[test]
    fn heartbeat_age_is_absent_until_the_first_heartbeat() {
        let st = healthy();
        st.stream_last_heartbeat_ms.store(0, Ordering::Release);
        let body = render_metrics(&st, NOW);
        assert!(!body.contains("heartbeat_age"));
        assert_eq!(body.matches("# TYPE ").count(), 6);
    }

    /// `u64::MAX` is a sentinel, not a measurement; 1.8e19 must never reach the wire.
    #[test]
    fn back_pressure_renders_as_a_flag() {
        let st = healthy();
        let body = render_metrics(&st, NOW);
        assert_eq!(sample(&body, "wal_listener_back_pressure_engaged"), "0");
        assert!(!body.contains("18446744073709551615"));

        st.ack_ceiling.store(4096, Ordering::Release);
        let body = render_metrics(&st, NOW);
        assert_eq!(sample(&body, "wal_listener_back_pressure_engaged"), "1");
    }

    #[test]
    fn a_wedged_hot_path_cannot_use_the_availability_arm() {
        // The API answers from the tokio runtime and keeps answering when the
        // tokio-free receive thread hangs. A wedged receiver must therefore never
        // coast on "a peer covers the quorum" -- it has to satisfy the archive
        // condition instead, because it cannot know the primary is still there.
        for beat in [0, LONG_GONE_BEAT] {
            let st = healthy();
            st.stream_last_heartbeat_ms.store(beat, Ordering::Release);
            st.archived_gate.store(4000, Ordering::Release);

            let v = evaluate_shutdown(&st, NOW, &thresholds());
            assert!(
                !v.allowed,
                "beat={beat} holds un-archived WAL and must block"
            );
            assert_eq!(v.reason, ShutdownDenyReason::UnarchivedWalHeld, "{v:?}");

            // ...and once the archive holds it all, moving it is fine -- a wedged pod
            // is better restarted than kept.
            st.archived_gate.store(5000, Ordering::Release);
            assert_eq!(
                evaluate_shutdown(&st, NOW, &thresholds()),
                ShutdownVerdict::allow()
            );
        }
    }

    #[test]
    fn sole_acker_blocks_and_cannot_predict_when_it_clears() {
        let st = healthy();
        st.sole_acker.store(true, Ordering::Relaxed);

        let v = evaluate_shutdown(&st, NOW, &thresholds());
        assert!(!v.allowed);
        assert_eq!(v.reason, ShutdownDenyReason::SoleSyncAcker);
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

        let v = evaluate_shutdown(&st, NOW, &thresholds());
        assert!(!v.allowed);
        assert_eq!(v.retry_after_s, 50, "tell the caller exactly when to retry");
        assert_eq!(v.reason, ShutdownDenyReason::SoleSyncAckerRecent, "{v:?}");
    }

    #[test]
    fn a_just_restarted_stream_blocks_too() {
        let st = healthy();
        st.stream_up_since_ms.store(NOW - 1_000, Ordering::Release);

        let v = evaluate_shutdown(&st, NOW, &thresholds());
        assert!(!v.allowed);
        assert_eq!(v.retry_after_s, 59);
    }

    #[test]
    fn state_never_observed_is_not_stable() {
        let st = healthy();
        st.sole_acker_since_ms.store(0, Ordering::Release);

        let v = evaluate_shutdown(&st, NOW, &thresholds());
        assert!(
            !v.allowed,
            "a value we have never seen change proves nothing"
        );
        assert_eq!(v.reason, ShutdownDenyReason::SoleSyncAckerRecent, "{v:?}");
    }

    #[test]
    fn when_not_streaming_the_archive_decides() {
        // Nothing to re-stream from, so the staging dir is only expendable once the
        // main archive holds everything in it -- a `hostPath` dir does not survive a move.
        let st = healthy();
        st.stream_last_heartbeat_ms
            .store(LONG_GONE_BEAT, Ordering::Release);
        st.archived_gate.store(4000, Ordering::Release);

        let v = evaluate_shutdown(&st, NOW, &thresholds());
        assert!(!v.allowed);
        assert_eq!(v.reason, ShutdownDenyReason::UnarchivedWalHeld, "{v:?}");

        st.archived_gate.store(5000, Ordering::Release);
        assert_eq!(
            evaluate_shutdown(&st, NOW, &thresholds()),
            ShutdownVerdict::allow(),
            "everything we hold is in the archive: losing the dir costs nothing"
        );
    }

    #[test]
    fn a_stream_that_just_dropped_is_given_time_to_come_back() {
        // Everything held is in the archive, so only the missing stream stands between
        // this receiver and a "yes" -- and it went missing a second ago.
        let st = healthy();
        st.stream_last_heartbeat_ms
            .store(NOW - LIVENESS_MAX_MS - 1_000, Ordering::Release);
        st.archived_gate.store(5000, Ordering::Release);

        let v = evaluate_shutdown(&st, NOW, &thresholds());
        assert!(!v.allowed);
        assert_eq!(v.reason, ShutdownDenyReason::StreamChangeRecent, "{v:?}");
        assert_eq!(v.retry_after_s, (STABLE_MS - 1_000) / 1000);

        // Un-archived WAL is the steadier answer: it outranks the countdown.
        st.archived_gate.store(4000, Ordering::Release);
        assert_eq!(
            evaluate_shutdown(&st, NOW, &thresholds()).reason,
            ShutdownDenyReason::UnarchivedWalHeld
        );
    }

    #[test]
    fn an_in_flight_upload_withholds_consent() {
        // The candidate replays from `dr-tail/`, which we are still writing out of a
        // staging dir a pod move deletes -- even though the main archive has it all.
        let st = healthy();
        st.stream_last_heartbeat_ms
            .store(LONG_GONE_BEAT, Ordering::Release);
        st.archived_gate.store(5000, Ordering::Release);
        assert_eq!(
            evaluate_shutdown(&st, NOW, &thresholds()),
            ShutdownVerdict::allow()
        );

        st.archive_api_inprogress.store(1, Ordering::Release);
        let v = evaluate_shutdown(&st, NOW, &thresholds());
        assert!(!v.allowed);
        assert_eq!(v.reason, ShutdownDenyReason::WalArchiveInProgress, "{v:?}");
    }

    #[test]
    fn the_durability_arm_ignores_the_sole_acker_window() {
        // Not streaming means no commits are waiting on us, so the quorum argument
        // is moot -- including a sole-acker verdict from before the stream stopped.
        let st = healthy();
        st.stream_last_heartbeat_ms
            .store(LONG_GONE_BEAT, Ordering::Release);
        st.stream_up_since_ms.store(NOW - 1, Ordering::Release);
        st.sole_acker.store(true, Ordering::Relaxed);
        st.sole_acker_since_ms.store(NOW - 1, Ordering::Release);
        st.fsyncd_lsn.store(100, Ordering::Release);
        st.archived_gate.store(100, Ordering::Release);

        assert_eq!(
            evaluate_shutdown(&st, NOW, &thresholds()),
            ShutdownVerdict::allow()
        );
    }

    #[test]
    fn streaming_includes_the_window_edge() {
        let st = healthy();
        st.stream_last_heartbeat_ms
            .store(NOW - LIVENESS_MAX_MS, Ordering::Release);
        assert!(is_streaming(&st, NOW, LIVENESS_MAX_MS));
        st.stream_last_heartbeat_ms
            .store(NOW - LIVENESS_MAX_MS - 1, Ordering::Release);
        assert!(!is_streaming(&st, NOW, LIVENESS_MAX_MS));
    }

    /// A failing session restarts every 2s; a restart alone isn't streaming.
    #[test]
    fn a_session_start_alone_is_not_streaming() {
        let st = healthy();
        st.stream_up_since_ms.store(NOW - 100, Ordering::Release);
        st.stream_last_heartbeat_ms
            .store(NOW - 100, Ordering::Release);
        assert!(!is_streaming(&st, NOW, LIVENESS_MAX_MS));
    }

    /// Plain HTTP serves only the probes; the admin routes are mTLS-only.
    #[tokio::test]
    async fn plain_http_serves_only_the_probes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(serve(
            listener,
            Arc::new(SharedState::default()),
            None,
            true,
        ));
        let status = |path: &str| {
            let url = format!("{base}{path}");
            async move { reqwest::get(url).await.unwrap().status() }
        };
        assert_eq!(status("/healthz").await, 200);
        assert_eq!(status("/metrics").await, 200);
        assert_eq!(status("/validate-shutdown").await, 404);
        assert_eq!(status("/batching").await, 404);
        let post = reqwest::Client::new()
            .post(format!("{base}/batching"))
            .body(r#"{"batchWindowMs":5}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(post.status(), 404);
    }

    #[tokio::test]
    async fn batching_updates_only_the_fields_sent() {
        let st = Arc::new(SharedState::default());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/batching", listener.local_addr().unwrap());
        // Plain HTTP with the admin routes, so the test needs no certs.
        tokio::spawn(serve(listener, st.clone(), None, false));
        let post = |body: &'static str| reqwest::Client::new().post(&url).body(body).send();

        let resp = post(r#"{"forceSoleAckerBatching":true,"soleAckerBatchWindowMs":10}"#)
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let got: serde_json::Value = reqwest::get(&url).await.unwrap().json().await.unwrap();
        assert_eq!(
            got,
            serde_json::json!({
                "forceSoleAckerBatching": true,
                "batchWindowMs": 2,
                "soleAckerBatchWindowMs": 10,
            })
        );

        assert_eq!(post(r#"{"batchWindowMs":0}"#).await.unwrap().status(), 400);
        assert_eq!(
            post(r#"{"soleAckerBatchWindowMs":1001}"#)
                .await
                .unwrap()
                .status(),
            400
        );
        assert_eq!(st.batching().window_ms, 2);
        assert_eq!(st.batching().sole_acker_window_ms, 10);
    }
}
