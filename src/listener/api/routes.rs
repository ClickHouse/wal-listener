//! Request routing, the `/v1/*` handlers, and their request/response types.
//!
//! Endpoints (base `/v1`): `GET /v1/status` (the CP's promote gate),
//! `POST /v1/upload` (push the retained tail to the DR-tail S3 lane — see
//! [`crate::listener::uploader`]), `POST /v1/connect` (re-target the receiver
//! hot path at a primary without a restart), and `POST /v1/seal` (stop acking,
//! so a failover decides on a frontier that can't move).

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::{Method, Request, Response, StatusCode};
use serde::Deserialize;

use super::ApiState;
use crate::listener::localstore::seal_mark;
use crate::listener::{SharedState, TargetPrimary};
use walrus::pg::backup::{format_pg_lsn, parse_pg_lsn};

/// `POST /v1/upload` body. `fromLsn` is the candidate's replay start (the
/// standby's `pg_last_wal_receive_lsn`); we anchor the upload there so stale low
/// cruft can't truncate the run. `toLsn` is the gate.
#[derive(Deserialize)]
struct UploadReq {
    #[serde(rename = "fromLsn", default)]
    from_lsn: Option<String>,
    #[serde(rename = "toLsn")]
    to_lsn: String,
}

/// How long `/v1/seal` waits for the hot path to leave its session. A quiet stream
/// notices within its 10s read timeout.
const SEAL_WAIT: Duration = Duration::from_secs(15);

/// `POST /v1/connect` body: the primary the receiver should stream from.
#[derive(Deserialize)]
struct ConnectReq {
    host: String,
    #[serde(default)]
    port: Option<String>,
}

pub(super) async fn route(
    req: Request<Incoming>,
    state: Arc<ApiState>,
) -> Result<Response<Full<Bytes>>, std::convert::Infallible> {
    let resp = match (req.method(), req.uri().path()) {
        (&Method::GET, "/v1/status") => {
            let lsn =
                format_pg_lsn(state.shared_state.fsyncd_lsn.load(Ordering::Acquire)).to_string();
            let target = state
                .shared_state
                .target_primary
                .lock()
                .expect("target mutex");
            json(
                StatusCode::OK,
                serde_json::json!({
                    "lastAcceptedLsn": lsn,
                    "targetPrimary": format!("{}:{}", target.host, target.port),
                    "sealed": state.shared_state.sealed.load(Ordering::Acquire),
                }),
            )
        }
        (&Method::POST, "/v1/upload") => upload(req, &state).await,
        (&Method::POST, "/v1/connect") => connect(req, &state).await,
        (&Method::POST, "/v1/seal") => seal_within(&state, SEAL_WAIT).await,
        _ => json(StatusCode::NOT_FOUND, serde_json::json!({})),
    };
    Ok(resp)
}

/// Marks a dr-tail upload as in flight for as long as it is being served.
/// Uses RAII to track the marker, to avoid handling every return place.
struct UploadRunningMarker(Arc<SharedState>);

impl UploadRunningMarker {
    fn new(state: Arc<SharedState>) -> Self {
        state.archive_api_inprogress.fetch_add(1, Ordering::AcqRel);
        Self(state)
    }
}

impl Drop for UploadRunningMarker {
    fn drop(&mut self) {
        self.0.archive_api_inprogress.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Push the retained tail up to `toLsn` to the DR-tail lane and report the
/// durable+contiguous gate the CP should promote at. `409` when `toLsn` is past
/// our fsync frontier; `500` when the DR-tail store isn't configured.
/// On success sets `archive_backlog_requested` flag to trigger archive upload.
async fn upload(req: Request<Incoming>, state: &ApiState) -> Response<Full<Bytes>> {
    let _in_flight = UploadRunningMarker::new(state.shared_state.clone());
    let body = match req.into_body().collect().await {
        Ok(b) => b.to_bytes(),
        Err(e) => {
            return json(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": format!("read body: {e}") }),
            );
        }
    };
    let parsed: UploadReq = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(e) => {
            return json(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": format!("bad json: {e}") }),
            );
        }
    };
    let to_lsn = match parse_pg_lsn(&parsed.to_lsn) {
        Ok(l) => l,
        Err(e) => {
            return json(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": format!("bad toLsn: {e}") }),
            );
        }
    };
    // fromLsn is the candidate's replay start; absent/blank → 0 (no anchor).
    let from_lsn = match parsed.from_lsn.as_deref().filter(|s| !s.is_empty()) {
        Some(s) => match parse_pg_lsn(s) {
            Ok(l) => l,
            Err(e) => {
                return json(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": format!("bad fromLsn: {e}") }),
                );
            }
        },
        None => 0,
    };

    // The gate must not exceed what we've durably fsync'd: if asked for more, the
    // CP is ahead of our frontier — report the frontier so it backs off. (Checked
    // before the S3-config gate so a legitimate 409 isn't masked as a 500.)
    let frontier = state.shared_state.fsyncd_lsn.load(Ordering::Acquire);
    if to_lsn > frontier {
        return json(
            StatusCode::CONFLICT,
            serde_json::json!({
                "lastAcceptedLsn": format_pg_lsn(frontier).to_string(),
            }),
        );
    }

    let Some(uploader) = state.uploader.clone() else {
        return json(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({
                "error": "dr-tail delivery not configured: set WALG_S3_PREFIX or WALG_GS_PREFIX on the receiver"
            }),
        );
    };

    match uploader.upload_tail(from_lsn, to_lsn).await {
        Ok((n, durable)) => {
            // Set archive_backlog_requested so the disk manager uploads wal
            // which the failed primary may have missed uploading
            state
                .shared_state
                .archive_backlog_requested
                .store(true, Ordering::Release);
            json(
                StatusCode::OK,
                serde_json::json!({
                    "pushedThroughLsn": format_pg_lsn(durable).to_string(),
                    "segments": n,
                    "archiveRequested": true,
                }),
            )
        }
        Err(e) => json(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "error": format!("dr-tail upload: {e:#}") }),
        ),
    }
}

/// Re-target the hot path at the given primary without restarting — preserving
/// the in-memory fsync frontier so the promote fastpath keeps trusting it. The
/// receiver just connects to wherever it's told; it doesn't need to know why.
/// Reports the current durable frontier.
async fn connect(req: Request<Incoming>, state: &ApiState) -> Response<Full<Bytes>> {
    let body = match req.into_body().collect().await {
        Ok(b) => b.to_bytes(),
        Err(e) => {
            return json(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": format!("read body: {e}") }),
            );
        }
    };
    let parsed: ConnectReq = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(e) => {
            return json(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": format!("bad json: {e}") }),
            );
        }
    };
    if parsed.host.is_empty() {
        return json(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": "host is required" }),
        );
    }
    let port: u16 = parsed
        .port
        .as_deref()
        .and_then(|p| p.parse().ok())
        .unwrap_or(5432);

    // Re-pointing ends a seal: forget it on disk first, then in memory.
    if let Err(e) = seal_mark::clear(&state.dir) {
        return json(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "error": format!("clear seal: {e:#}") }),
        );
    }
    state
        .shared_state
        .seal_applied
        .store(false, Ordering::Release);
    state.shared_state.sealed.store(false, Ordering::Release);

    // Publish the new target, then bump the epoch.
    *state
        .shared_state
        .target_primary
        .lock()
        .expect("target mutex") = TargetPrimary {
        host: parsed.host,
        port,
    };
    state
        .shared_state
        .target_primary_epoch
        .fetch_add(1, Ordering::AcqRel);

    let frontier = state.shared_state.fsyncd_lsn.load(Ordering::Acquire);
    json(
        StatusCode::OK,
        serde_json::json!({ "lastAcceptedLsn": format_pg_lsn(frontier).to_string() }),
    )
}

/// Stop streaming and report the final frontier. Once this answers 200, nothing more
/// is acked until `POST /v1/connect` re-points the listener. Safe to repeat.
/// `503` if the hot path hasn't left its session yet: the seal still holds, retry.
async fn seal_within(state: &ApiState, wait: Duration) -> Response<Full<Bytes>> {
    let shared = &state.shared_state;
    // Fence in memory first; the marker only keeps a restart sealed.
    shared.sealed.store(true, Ordering::Release);
    let dir = state.dir.clone();
    let primary = shared.target_primary.lock().unwrap().clone();
    match tokio::task::spawn_blocking(move || seal_mark::write(&dir, &primary.host, primary.port))
        .await
    {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return seal_error(format!("persist seal: {e:#}")),
        Err(e) => return seal_error(format!("persist seal: {e}")),
    }

    let deadline = Instant::now() + wait;
    while !shared.seal_applied.load(Ordering::Acquire) {
        if Instant::now() >= deadline {
            return json(
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({ "error": "stream still open; retry" }),
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let frontier = shared.fsyncd_lsn.load(Ordering::Acquire);
    tracing::info!(
        target = "sync_replica_api",
        "sealed at {}",
        format_pg_lsn(frontier)
    );
    json(
        StatusCode::OK,
        serde_json::json!({
            "sealed": true,
            "lastAcceptedLsn": format_pg_lsn(frontier).to_string(),
        }),
    )
}

fn seal_error(error: String) -> Response<Full<Bytes>> {
    json(
        StatusCode::INTERNAL_SERVER_ERROR,
        serde_json::json!({ "error": error }),
    )
}

fn json(status: StatusCode, body: serde_json::Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .expect("static response is valid")
}

#[cfg(test)]
mod tests {
    use super::super::{ApiState, serve};
    use crate::listener::SharedState;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use tokio::net::TcpListener;

    /// A WAL dir for one test; kept so the seal marker outlives the helper.
    fn scratch_dir() -> std::path::PathBuf {
        tempfile::tempdir().unwrap().keep()
    }

    async fn serve_state(state: Arc<ApiState>) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, state, None));
        addr
    }

    #[tokio::test]
    async fn status_serves_the_durable_frontier() {
        let shared_state = Arc::new(SharedState::default());
        shared_state.fsyncd_lsn.store(0x16B3750, Ordering::Release); // 0/16B3750
        let addr = serve_state(Arc::new(ApiState {
            shared_state,
            uploader: None,
            dir: scratch_dir(),
        }))
        .await;

        let body = reqwest::get(format!("http://{addr}/v1/status"))
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["lastAcceptedLsn"], "0/16B3750");
    }

    #[tokio::test]
    async fn unknown_path_is_404() {
        let addr = serve_state(Arc::new(ApiState {
            shared_state: Arc::new(SharedState::default()),
            uploader: None,
            dir: scratch_dir(),
        }))
        .await;
        let status = reqwest::get(format!("http://{addr}/nope"))
            .await
            .unwrap()
            .status();
        assert_eq!(status, 404);
    }

    #[tokio::test]
    async fn upload_409_when_asked_past_the_frontier() {
        let shared_state = Arc::new(SharedState::default());
        shared_state.fsyncd_lsn.store(0x1000, Ordering::Release); // 0/1000
        let addr = serve_state(Arc::new(ApiState {
            shared_state,
            uploader: None,
            dir: scratch_dir(),
        }))
        .await;
        let resp = reqwest::Client::new()
            .post(format!("http://{addr}/v1/upload"))
            .body(r#"{"toLsn":"0/2000"}"#) // past the 0/1000 frontier
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 409);
        let v: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(v["lastAcceptedLsn"], "0/1000");
    }

    #[tokio::test]
    async fn upload_500_when_s3_not_configured() {
        let shared_state = Arc::new(SharedState::default());
        shared_state.fsyncd_lsn.store(0x2000, Ordering::Release);
        let addr = serve_state(Arc::new(ApiState {
            shared_state: shared_state.clone(),
            uploader: None, // dr-tail S3 disabled
            dir: scratch_dir(),
        }))
        .await;
        let resp = reqwest::Client::new()
            .post(format!("http://{addr}/v1/upload"))
            .body(r#"{"toLsn":"0/1000"}"#) // within frontier → reaches the dr gate
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 500);
        assert!(
            !shared_state
                .archive_backlog_requested
                .load(Ordering::Acquire),
            "a request that never pushed a dr-tail must not arm the archive"
        );
    }

    /// A successful dr-tail push hands the main-archive job to the disk manager. The
    /// upload itself is exercised in `uploader`; here we only pin the handoff, since a
    /// dropped flag means the archive hole silently stays open.
    #[tokio::test]
    async fn upload_arms_the_archive_request_for_the_disk_manager() {
        let dir = tempfile::tempdir().unwrap();
        let disk = crate::listener::localstore::DiskFs::new(dir.path().to_path_buf(), 16);
        std::fs::write(
            dir.path().join(
                walrus::pg::wal::segment::SegmentName {
                    timeline: 1,
                    log_id: 0,
                    seg_no: 1,
                }
                .format(),
            ),
            vec![0u8; 16],
        )
        .unwrap();
        let storage: walrus::storage::DynStorage = Arc::new(
            crate::listener::test_support::CreateIfAbsentFs::new(dir.path().join("store")),
        );
        let uploader = Arc::new(crate::listener::Uploader::new(
            storage,
            walrus::config::Settings::default(),
            disk,
        ));

        let shared_state = Arc::new(SharedState::default());
        shared_state.fsyncd_lsn.store(2 * 16, Ordering::Release);
        assert!(
            !shared_state
                .archive_backlog_requested
                .load(Ordering::Acquire)
        );
        let addr = serve_state(Arc::new(ApiState {
            shared_state: shared_state.clone(),
            uploader: Some(uploader),
            dir: scratch_dir(),
        }))
        .await;

        let resp = reqwest::Client::new()
            .post(format!("http://{addr}/v1/upload"))
            .body(r#"{"toLsn":"0/20"}"#) // 2 * 16 = 0x20, at the frontier
            .send()
            .await
            .unwrap();

        assert_eq!(resp.status(), 200);
        let v: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(v["archiveRequested"], true);
        assert!(
            shared_state
                .archive_backlog_requested
                .load(Ordering::Acquire),
            "the disk manager's next sweep must find the request armed"
        );
    }

    #[tokio::test]
    async fn upload_400_on_bad_json() {
        let addr = serve_state(Arc::new(ApiState {
            shared_state: Arc::new(SharedState::default()),
            uploader: None,
            dir: scratch_dir(),
        }))
        .await;
        let resp = reqwest::Client::new()
            .post(format!("http://{addr}/v1/upload"))
            .body("not json")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400);
    }

    #[tokio::test]
    async fn connect_retargets_and_reports_frontier() {
        let shared_state = Arc::new(SharedState::default());
        shared_state.fsyncd_lsn.store(0x3000, Ordering::Release); // 0/3000
        let addr = serve_state(Arc::new(ApiState {
            shared_state: shared_state.clone(),
            uploader: None,
            dir: scratch_dir(),
        }))
        .await;
        let resp = reqwest::Client::new()
            .post(format!("http://{addr}/v1/connect"))
            .body(r#"{"host":"10.0.0.9","port":"5433"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let v: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(v["lastAcceptedLsn"], "0/3000");
        // The target is published for BOTH loops, and the epoch bumped so each can
        // tell its own copy is stale.
        let rt = shared_state.target_primary.lock().unwrap().clone();
        assert_eq!(rt.host, "10.0.0.9");
        assert_eq!(rt.port, 5433);
        assert_eq!(
            shared_state.target_primary_epoch.load(Ordering::Acquire),
            1,
            "the epoch is what each loop compares against"
        );
    }

    #[tokio::test]
    async fn connect_400_without_host() {
        let addr = serve_state(Arc::new(ApiState {
            shared_state: Arc::new(SharedState::default()),
            uploader: None,
            dir: scratch_dir(),
        }))
        .await;
        let resp = reqwest::Client::new()
            .post(format!("http://{addr}/v1/connect"))
            .body(r#"{"host":""}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400);
    }
    async fn post(addr: std::net::SocketAddr, path: &str, body: &str) -> reqwest::Response {
        reqwest::Client::new()
            .post(format!("http://{addr}{path}"))
            .body(body.to_string())
            .send()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn seal_waits_for_the_hot_path_then_reports_a_final_frontier() {
        let shared_state = Arc::new(SharedState::default());
        shared_state.fsyncd_lsn.store(0x5000, Ordering::Release);
        *shared_state.target_primary.lock().unwrap() = crate::listener::TargetPrimary {
            host: "10.0.0.1".into(),
            port: 5432,
        };
        let dir = scratch_dir();
        let addr = serve_state(Arc::new(ApiState {
            shared_state: shared_state.clone(),
            uploader: None,
            dir: dir.clone(),
        }))
        .await;

        // Stand in for the hot path: it leaves its session a moment after the seal.
        let hot_path = shared_state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            assert!(
                hot_path.sealed.load(Ordering::Acquire),
                "fenced before waiting"
            );
            hot_path.fsyncd_lsn.store(0x5100, Ordering::Release); // its last batch
            hot_path.seal_applied.store(true, Ordering::Release);
        });

        let resp = post(addr, "/v1/seal", "").await;
        assert_eq!(resp.status(), 200);
        let v: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(v["sealed"], true);
        assert_eq!(
            v["lastAcceptedLsn"], "0/5100",
            "the frontier is read after the session ended, so it counts the last batch"
        );
        assert!(
            crate::listener::localstore::seal_mark::holds(&dir, "10.0.0.1", 5432).unwrap(),
            "the marker names the primary it sealed against"
        );

        // Repeating it answers at once with the same frontier.
        let v: serde_json::Value = post(addr, "/v1/seal", "").await.json().await.unwrap();
        assert_eq!(v["lastAcceptedLsn"], "0/5100");
    }

    #[tokio::test]
    async fn seal_503_while_the_stream_stays_open_but_the_fence_holds() {
        let shared_state = Arc::new(SharedState::default());
        let state = ApiState {
            shared_state: shared_state.clone(),
            uploader: None,
            dir: scratch_dir(),
        };
        let resp = super::seal_within(&state, std::time::Duration::from_millis(100)).await;
        assert_eq!(resp.status(), 503);
        assert!(
            shared_state.sealed.load(Ordering::Acquire),
            "a timeout must not undo the fence"
        );
    }

    #[tokio::test]
    async fn connect_ends_a_seal_and_retargets() {
        let shared_state = Arc::new(SharedState::default());
        shared_state.sealed.store(true, Ordering::Release);
        shared_state.seal_applied.store(true, Ordering::Release);
        let dir = scratch_dir();
        crate::listener::localstore::seal_mark::write(&dir, "10.0.0.1", 5432).unwrap();
        let addr = serve_state(Arc::new(ApiState {
            shared_state: shared_state.clone(),
            uploader: None,
            dir: dir.clone(),
        }))
        .await;

        let resp = post(addr, "/v1/connect", r#"{"host":"10.0.0.7"}"#).await;
        assert_eq!(resp.status(), 200);
        assert!(!shared_state.sealed.load(Ordering::Acquire));
        assert!(!shared_state.seal_applied.load(Ordering::Acquire));
        assert!(!crate::listener::localstore::seal_mark::holds(&dir, "10.0.0.1", 5432).unwrap());
        assert_eq!(shared_state.target_primary.lock().unwrap().host, "10.0.0.7");
        assert_eq!(shared_state.target_primary_epoch.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn status_reports_whether_the_listener_is_sealed() {
        let shared_state = Arc::new(SharedState::default());
        let addr = serve_state(Arc::new(ApiState {
            shared_state: shared_state.clone(),
            uploader: None,
            dir: scratch_dir(),
        }))
        .await;
        let status = |addr| async move {
            let v: serde_json::Value = reqwest::get(format!("http://{addr}/v1/status"))
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            v["sealed"].clone()
        };
        assert_eq!(status(addr).await, false);
        shared_state.sealed.store(true, Ordering::Release);
        assert_eq!(status(addr).await, true);
    }
}
