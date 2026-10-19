//! The primary-poller control loop — the sole-acker decision + the disk-manager
//! sweep trigger.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use walrus::pg::backup::format_pg_lsn;
use walrus::pg::replication::conn::PgConfig;

use super::conn::ControlConn;
use crate::listener::localstore::DiskManager;
use crate::listener::{SharedState, Uploader, WAL_SEGMENT_SIZE};

/// How often the primary-poller snapshots the primary (sole-acker latency target)
const POLL_INTERVAL: Duration = Duration::from_millis(500);
/// A frozen peer while our frontier advances for at least this ⇒ the peer is dead
const PEER_STALENESS_MS: u64 = 1500;
/// Consecutive advancing polls needed to credit a returned peer back
const PEER_CREDIT_POLLS: u32 = 3;
/// How often to run the disk-manager sweep (retention prune + back-pressure).
const DISK_MANAGER_INTERVAL: Duration = Duration::from_secs(30);
/// Cap on a control query time.
const CONTROL_QUERY_TIMEOUT: Duration = Duration::from_secs(2);
/// Cap on establishing a control connection.
const CONTROL_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the primary must be unreachable before we stamp.
const STAMP_AFTER: Duration = Duration::from_secs(5);
/// Cap on one stamp attempt: tail upload plus PUT.
const STAMP_TIMEOUT: Duration = Duration::from_secs(60);
/// Cap on clearing the stamp; short, as a waiting poller can't see a standby die.
const CLEAR_TIMEOUT: Duration = Duration::from_secs(2);
/// Next to `wal_005/` and `dr-tail/`; the control plane reads it on failover.
const STAMP_KEY: &str = "listener-state.json";

/// The primary-poller loop: one side SQL connection, one snapshot per tick. Every
/// tick drives `sole_acker` (fast); dispatches archive_backlog_requested handling.
/// Every `DISK_MANAGER_INTERVAL` it reads the archived-WAL
/// gate and fires the disk-manager sweep, which does the retention work: prune, fall-
/// back-archive a stalled backlog, and apply back-pressure.
/// Keeps Control connection to the primary PG to keep track of peer replication and
/// archival progress.
pub(crate) async fn run(
    shared_state: Arc<SharedState>,
    cfg: PgConfig,
    disk_manager: Arc<DiskManager>,
    uploader: Arc<Uploader>,
) {
    let mut cfg = cfg;
    let mut applied_epoch = shared_state.target_primary_epoch.load(Ordering::Acquire);
    let mut conn: Option<ControlConn> = None;
    let mut peer_state = PeerStateTracker::new(PEER_STALENESS_MS);
    let mut stamp = Stamp::default();
    let started = Instant::now();
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    // Stay on the fixed POLL_INTERVAL grid: if a tick's work overruns (slow query
    // or a reconnect), skip the missed slot(s) rather than firing a catch-up burst.
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // Next scheduled disk-manager sweep, gated on wall-clock time rather than a tick
    // count so a skipped tick (MissedTickBehavior::Skip, under overrun) can't stretch
    // the disk manager cadence. `ZERO` ⇒ the first sweep runs on the first tick.
    let mut next_disk_manager = Duration::ZERO;
    loop {
        tick.tick().await;
        let elapsed = started.elapsed();
        let now_ms = elapsed.as_millis() as u64;

        // Honor requested archive with priority, consume with a swap to invoke once.
        let archive_requested = shared_state
            .archive_backlog_requested
            .swap(false, Ordering::AcqRel);
        if archive_requested {
            // Skip scheduled iteration in the same loop tick
            next_disk_manager = elapsed + DISK_MANAGER_INTERVAL;
            disk_manager.sweep(None, true);
        }

        // Reconnect to the new primary if the epoch changed.
        let epoch = shared_state.target_primary_epoch.load(Ordering::Acquire);
        if epoch != applied_epoch {
            let target = shared_state
                .target_primary
                .lock()
                .expect("target mutex")
                .clone();
            tracing::info!(
                target = "sync_replica",
                "control loop re-targeting to {}:{}",
                target.host,
                target.port
            );
            cfg.host = target.host;
            cfg.port = target.port;
            applied_epoch = epoch;
            // Drop the connection to the old primary.
            conn = None;
            stamp = Stamp::default();
        }

        // Keeping the control connection alive
        if conn.is_none() {
            match bounded(
                "poller connect",
                CONTROL_CONNECT_TIMEOUT,
                ControlConn::connect(&cfg),
            )
            .await
            {
                Some(c) => {
                    conn = Some(c);
                    // Reachable, even if its queries time out.
                    stamp.last_seen = Some(Instant::now());
                }
                None => {
                    // Can't see the peer ⇒ assume it's gone and ack every frame
                    // ourselves (the safe side). Same response as a query failure below.
                    fail_safe(&shared_state);
                    stamp.lost(&shared_state, &uploader, &cfg.host).await;
                    continue;
                }
            }
        }
        // Bind the borrow to a local first: a temporary `conn.as_ref().unwrap()` in
        // the match scrutinee would live for the whole match, colliding with the
        // `conn = None` reassignment in the error arm. NLL ends this binding's borrow
        // at its last use (the query below), so that arm is free to reassign `conn`.
        let c = conn.as_ref().unwrap();
        let peer = match bounded(
            "poller query",
            CONTROL_QUERY_TIMEOUT,
            c.peer_flush_lsn(&cfg.application_name),
        )
        .await
        {
            Some(p) => p,
            None => {
                conn = None; // drop the (possibly broken) connection, reconnect next tick
                fail_safe(&shared_state);
                stamp.lost(&shared_state, &uploader, &cfg.host).await;
                continue;
            }
        };
        let frontier = shared_state.fsyncd_lsn.load(Ordering::Acquire);
        let sole = peer_state.check_sole_acker(peer, frontier, now_ms);
        let prev = shared_state.set_sole_acker(sole);
        stamp.seen(&shared_state, &uploader, &cfg.host, sole).await;
        if prev != sole {
            tracing::info!(
                target = "sync_replica",
                "sole_acker {prev} -> {sole} (peer_lsn={peer:?}, frontier={frontier:#x})"
            );
        }

        // Slow cadence: read the archived-WAL gate once and hand it to the disk-manager
        // sweep, which prunes what's durable, fallback-archives the backlog if the
        // archiver has stalled, and applies back-pressure.
        if elapsed >= next_disk_manager {
            next_disk_manager = elapsed + DISK_MANAGER_INTERVAL;
            if let Some(last_archived) = bounded(
                "disk manager: read last_archived",
                CONTROL_QUERY_TIMEOUT,
                conn.as_ref().unwrap().last_archived_wal(),
            )
            .await
            {
                if let Some(seg) = last_archived {
                    shared_state.archived_gate.fetch_max(
                        seg.start_lsn(WAL_SEGMENT_SIZE) + WAL_SEGMENT_SIZE,
                        Ordering::Release,
                    );
                }
                disk_manager.sweep(last_archived, false);
            }
        }
    }
}

/// On any poll error, assume sole acker — the safe side (per-frame fsync).
fn fail_safe(shared_state: &SharedState) {
    shared_state.set_sole_acker(true);
}

/// The S3 record of how far we acked, for a failover that can't reach us.
#[derive(Default)]
struct Stamp {
    /// When this process last reached the current primary. `None`: never, so it holds
    /// nothing newer than an earlier stamp.
    last_seen: Option<Instant>,
    stamped: bool,
    /// Our `streaming` is the latest stamp. False at start: an earlier run may have
    /// left `sealed`.
    cleared: bool,
}

impl Stamp {
    /// The primary answered: clear the stamp, then lift the cap. `sole`: no standby
    /// acked this tick.
    async fn seen(&mut self, shared: &SharedState, uploader: &Uploader, primary: &str, sole: bool) {
        self.last_seen = Some(Instant::now());
        self.stamped = false;
        if self.cleared {
            return;
        }
        let streaming = put_stamp(uploader, "streaming", primary, None);
        if bounded("clear stamp", CLEAR_TIMEOUT, streaming)
            .await
            .is_some()
        {
            self.cleared = true;
            shared.stamp_cap.store(u64::MAX, Ordering::SeqCst);
            tracing::info!(
                target = "sync_replica",
                "primary {primary} reachable: stamp cleared"
            );
        } else if sole && shared.stamp_cap.swap(u64::MAX, Ordering::SeqCst) != u64::MAX {
            // With no other acker the cap would stall commits. The stamp is stale only
            // until a retry lands.
            tracing::warn!(
                target = "sync_replica",
                "acking past an uncleared stamp: no standby is acking and S3 is failing"
            );
        }
    }

    /// The primary didn't answer. Stamp after [`STAMP_AFTER`], retrying each tick.
    async fn lost(&mut self, shared: &SharedState, uploader: &Uploader, primary: &str) {
        if self.stamped || self.last_seen.is_none_or(|t| t.elapsed() < STAMP_AFTER) {
            return;
        }
        self.cleared = false;
        self.stamped = bounded(
            "stamp",
            STAMP_TIMEOUT,
            write_sealed(shared, uploader, primary),
        )
        .await
        .is_some();
    }
}

/// Cap acks, upload the tail, then record how far we acked.
async fn write_sealed(shared: &SharedState, uploader: &Uploader, primary: &str) -> Result<()> {
    // Cap first, then read: fsyncd only grows, so no earlier ack is past this read.
    shared
        .stamp_cap
        .fetch_min(shared.fsyncd_lsn.load(Ordering::SeqCst), Ordering::SeqCst);
    let frontier = shared.fsyncd_lsn.load(Ordering::SeqCst);
    // The main archive already holds this much.
    let archived = shared.archived_gate.load(Ordering::Acquire);
    let (_, delivered) = uploader.upload_tail(archived, frontier).await?;
    if delivered.max(archived) < frontier {
        bail!("tail upload stopped at {}", format_pg_lsn(delivered));
    }
    put_stamp(uploader, "sealed", primary, Some(frontier)).await?;
    tracing::info!(
        target = "sync_replica",
        "primary {primary} unreachable: stamped sealed at {}",
        format_pg_lsn(frontier)
    );
    Ok(())
}

/// `sealed`: the tail is uploaded to `frontier` and nothing past it was acked.
/// `streaming`: acking, nothing to trust.
async fn put_stamp(
    uploader: &Uploader,
    state: &str,
    primary: &str,
    frontier: Option<u64>,
) -> Result<()> {
    let mut body = serde_json::json!({ "state": state, "primary": primary });
    if let Some(f) = frontier {
        body["frontier"] = format_pg_lsn(f).to_string().into();
    }
    uploader
        .put_object(STAMP_KEY, serde_json::to_vec(&body)?)
        .await
}

/// Bound control loop awaits. Logs and reports `None` on either failure or timeout —
/// required to keep single-acker check running if other checks in the loop stall
async fn bounded<T, E: std::fmt::Display>(
    what: &str,
    limit: Duration,
    fut: impl Future<Output = Result<T, E>>,
) -> Option<T> {
    match tokio::time::timeout(limit, fut).await {
        Ok(Ok(v)) => Some(v),
        Ok(Err(e)) => {
            tracing::warn!(target = "sync_replica", "{what} failed: {e:#}");
            None
        }
        Err(_) => {
            tracing::warn!(target = "sync_replica", "{what} timed out after {limit:?}");
            None
        }
    }
}

/// Tracks whether a peer sync standby is making progress, deciding whether this
/// receiver is the sole acker (⇒ per-frame fsync). Eager-demote to sole on an
/// absent or stale-frozen peer; lazy-credit back after sustained peer progress.
/// Mirrors the fork's `runSoleAckerPoller`. Pure — no I/O.
struct PeerStateTracker {
    staleness_ms: u64,
    sole: bool,
    last_peer_lsn: Option<u64>,
    /// when the peer's acked LSN last advanced
    peer_moved_at_ms: u64,
    /// our durable frontier at that advance
    frontier_at_peer_move: u64,
    /// consecutive advancing polls since going sole
    good_polls: u32,
}

impl PeerStateTracker {
    fn new(staleness_ms: u64) -> Self {
        Self {
            staleness_ms,
            sole: false,
            last_peer_lsn: None,
            peer_moved_at_ms: 0,
            frontier_at_peer_move: 0,
            good_polls: 0,
        }
    }

    /// Decide whether we're the sole acker from one poll's observation. `peer_lsn`:
    /// max acked LSN across active peer standbys (`None` if none stream). `frontier`:
    /// our durable fsync frontier. `now_ms`: elapsed ms since the loop started.
    /// Returns the sole verdict.
    ///
    /// `now_ms` is passed in rather than read from a clock here so this stays pure
    /// (no I/O, no `Instant::now()`) and the tests can drive it with synthetic
    /// timestamps. The caller samples it once at the top of each tick, before the
    /// primary query, so the staleness window is measured on the poll grid: a query
    /// that eats half the tick doesn't distort it — every tick samples the same way,
    /// so the `now_ms - peer_moved_at_ms` deltas stay consistent (detection
    /// granularity is just the poll interval).
    fn check_sole_acker(&mut self, peer_lsn: Option<u64>, frontier: u64, now_ms: u64) -> bool {
        let Some(lsn) = peer_lsn else {
            // no peer streaming at all ⇒ we're the only acker
            self.sole = true;
            self.good_polls = 0;
            self.last_peer_lsn = None;
            return self.sole;
        };
        // A peer at or past our durable frontier is covering the quorum by definition.
        if lsn >= frontier {
            self.sole = false;
            self.good_polls = 0;
            // Only mark peer LSN moving if it actually moved
            if self.last_peer_lsn.is_none_or(|p| lsn > p) {
                self.last_peer_lsn = Some(lsn);
                self.peer_moved_at_ms = now_ms;
                self.frontier_at_peer_move = frontier;
            }
            return self.sole;
        }

        let advanced = self.last_peer_lsn.is_none_or(|p| lsn > p);
        if advanced {
            self.last_peer_lsn = Some(lsn);
            self.peer_moved_at_ms = now_ms;
            self.frontier_at_peer_move = frontier;
            if self.sole {
                self.good_polls += 1;
                if self.good_polls >= PEER_CREDIT_POLLS {
                    self.sole = false;
                    self.good_polls = 0;
                }
            }
        } else {
            // peer frozen; dead only once OUR frontier has moved past where it was
            // at the peer's last advance AND it's been frozen long enough
            self.good_polls = 0;
            let we_advanced = frontier > self.frontier_at_peer_move;
            // Demotion to sole is time-based (ms), deliberately asymmetric with the
            // count-based credit-back above, because the two directions have very
            // different costs. While we wrongly believe a dead peer is still acking,
            // commits on the primary STALL (neither the dead peer nor our batched ack
            // satisfies the quorum) — so demotion latency must be bounded in wall-clock
            // time and robust to skipped ticks, which a poll count is not. Crediting a
            // returned peer back late only costs some redundant per-frame fsyncs (no
            // stall), so it can afford to be lazy/count-based to avoid flapping.
            let stale = now_ms.saturating_sub(self.peer_moved_at_ms) >= self.staleness_ms;
            if we_advanced && stale {
                self.sole = true;
            }
        }
        self.sole
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::listener::localstore::DiskFs;
    use crate::listener::test_support::CreateIfAbsentFs;
    use walrus::config::Settings as WalrusSettings;

    /// A tempdir holding one 16-byte segment (LSNs 16..32), acks at `fsyncd`, and an
    /// uploader whose objects land in `<dir>/store`.
    fn setup(dir: &std::path::Path, fsyncd: u64) -> (SharedState, Uploader) {
        std::fs::write(dir.join("000000010000000000000001"), vec![0u8; 16]).unwrap();
        let store = Arc::new(CreateIfAbsentFs::new(dir.join("store")));
        let uploader = Uploader::new(
            store,
            WalrusSettings::default(),
            DiskFs::new(dir.into(), 16),
        );
        let shared = SharedState::default();
        shared.fsyncd_lsn.store(fsyncd, Ordering::SeqCst);
        (shared, uploader)
    }

    fn read_stamp(dir: &std::path::Path) -> Option<serde_json::Value> {
        let raw = std::fs::read(dir.join("store").join(STAMP_KEY)).ok()?;
        Some(serde_json::from_slice(&raw).unwrap())
    }

    fn cap(shared: &SharedState) -> u64 {
        shared.stamp_cap.load(Ordering::SeqCst)
    }

    /// A read-only store fails every PUT.
    fn read_only(dir: &std::path::Path, on: bool) {
        use std::os::unix::fs::PermissionsExt;
        let mode = if on { 0o500 } else { 0o700 };
        std::fs::set_permissions(dir.join("store"), std::fs::Permissions::from_mode(mode)).unwrap();
    }

    const GONE: Duration = Duration::from_secs(6);

    /// Last reached the primary longer ago than the stamp delay.
    fn gone() -> Stamp {
        Stamp {
            last_seen: Instant::now().checked_sub(GONE),
            ..Stamp::default()
        }
    }

    #[tokio::test]
    async fn stamps_once_the_primary_has_been_gone_long_enough() {
        let dir = tempfile::tempdir().unwrap();
        let (shared, up) = setup(dir.path(), 20);
        let mut st = Stamp {
            last_seen: Some(Instant::now()),
            ..Stamp::default()
        };

        st.lost(&shared, &up, "10.0.0.1").await;
        assert!(read_stamp(dir.path()).is_none(), "too early");
        assert_eq!(cap(&shared), u64::MAX);

        st.last_seen = Instant::now().checked_sub(GONE);
        st.lost(&shared, &up, "10.0.0.1").await;
        assert_eq!(
            read_stamp(dir.path()).unwrap(),
            serde_json::json!({"state": "sealed", "primary": "10.0.0.1", "frontier": "0/14"})
        );
        assert!(
            dir.path().join("store/dr-tail").exists(),
            "tail uploaded first"
        );
        assert_eq!(cap(&shared), 20, "acks capped at the stamp");
    }

    /// An empty-disk restart with the primary down must keep the old pod's stamp.
    #[tokio::test]
    async fn a_process_that_never_reached_the_primary_leaves_the_stamp_alone() {
        let dir = tempfile::tempdir().unwrap();
        let (shared, up) = setup(dir.path(), 0);
        let older = r#"{"state":"sealed","primary":"10.0.0.1","frontier":"0/18"}"#;
        std::fs::write(dir.path().join("store").join(STAMP_KEY), older).unwrap();

        Stamp::default().lost(&shared, &up, "10.0.0.1").await;
        assert_eq!(read_stamp(dir.path()).unwrap()["frontier"], "0/18");
    }

    #[tokio::test]
    async fn a_short_upload_writes_no_stamp_and_keeps_the_cap() {
        let dir = tempfile::tempdir().unwrap();
        let (shared, up) = setup(dir.path(), 40); // past the one retained segment
        let mut st = gone();

        st.lost(&shared, &up, "10.0.0.1").await;
        assert!(read_stamp(dir.path()).is_none());
        assert_eq!(cap(&shared), 40, "cap held; retried next tick");
    }

    #[tokio::test]
    async fn trusts_what_the_primary_already_archived() {
        let dir = tempfile::tempdir().unwrap();
        let (shared, up) = setup(dir.path(), 20);
        shared.archived_gate.store(32, Ordering::SeqCst);
        let mut st = gone();

        st.lost(&shared, &up, "10.0.0.1").await;
        assert_eq!(read_stamp(dir.path()).unwrap()["state"], "sealed");
        assert!(
            !dir.path().join("store/dr-tail").exists(),
            "archived WAL isn't re-uploaded"
        );
    }

    #[tokio::test]
    async fn clears_the_stamp_before_acking_again() {
        let dir = tempfile::tempdir().unwrap();
        let (shared, up) = setup(dir.path(), 20);
        let mut st = gone();
        st.cleared = true; // an earlier outage was cleared
        st.lost(&shared, &up, "10.0.0.1").await;

        st.seen(&shared, &up, "10.0.0.1", false).await;
        assert_eq!(
            read_stamp(dir.path()).unwrap(),
            serde_json::json!({"state": "streaming", "primary": "10.0.0.1"})
        );
        assert_eq!(cap(&shared), u64::MAX);
        assert!(!st.stamped, "the next outage stamps again");
    }

    #[tokio::test]
    async fn the_cap_stays_until_the_stamp_is_cleared() {
        let dir = tempfile::tempdir().unwrap();
        let (shared, up) = setup(dir.path(), 20);
        shared.stamp_cap.store(16, Ordering::SeqCst); // as a fresh process starts
        read_only(dir.path(), true);
        let mut st = Stamp::default();

        st.seen(&shared, &up, "10.0.0.1", false).await;
        assert_eq!(cap(&shared), 16, "an old stamp may still be there");

        read_only(dir.path(), false);
        st.seen(&shared, &up, "10.0.0.1", false).await;
        assert_eq!(read_stamp(dir.path()).unwrap()["state"], "streaming");
        assert_eq!(cap(&shared), u64::MAX);
    }

    /// With no standby acking, a cap we can't lift would stall every commit.
    #[tokio::test]
    async fn the_only_acker_acks_while_s3_fails_and_clears_the_stamp_later() {
        let dir = tempfile::tempdir().unwrap();
        let (shared, up) = setup(dir.path(), 20);
        shared.stamp_cap.store(16, Ordering::SeqCst);
        read_only(dir.path(), true);
        let mut st = Stamp::default();

        st.seen(&shared, &up, "10.0.0.1", true).await;
        assert_eq!(cap(&shared), u64::MAX, "acks flow");

        read_only(dir.path(), false);
        st.seen(&shared, &up, "10.0.0.1", true).await;
        assert_eq!(
            read_stamp(dir.path()).unwrap()["state"],
            "streaming",
            "retried"
        );
        assert!(st.cleared);
    }

    #[test]
    fn present_peer_advancing_is_not_sole() {
        let mut pl = PeerStateTracker::new(1500);
        assert!(!pl.check_sole_acker(Some(100), 100, 0));
        assert!(!pl.check_sole_acker(Some(200), 200, 500));
    }

    #[test]
    fn absent_peer_is_eagerly_sole() {
        let mut pl = PeerStateTracker::new(1500);
        assert!(pl.check_sole_acker(None, 100, 0));
    }

    #[test]
    fn frozen_peer_goes_sole_only_once_stale_and_we_advanced() {
        let mut pl = PeerStateTracker::new(1500);
        assert!(!pl.check_sole_acker(Some(100), 100, 0)); // peer at 100
        // frozen + we advanced, but not yet stale
        assert!(!pl.check_sole_acker(Some(100), 200, 1000));
        // still frozen, now stale (>=1500ms) and we advanced ⇒ sole
        assert!(pl.check_sole_acker(Some(100), 300, 1600));
    }

    #[test]
    fn frozen_peer_without_our_progress_is_not_sole() {
        let mut pl = PeerStateTracker::new(1500);
        assert!(!pl.check_sole_acker(Some(100), 100, 0));
        // peer frozen and OUR frontier flat ⇒ no evidence the peer is dead
        assert!(!pl.check_sole_acker(Some(100), 100, 5000));
    }

    #[test]
    fn returned_peer_is_lazily_credited_back() {
        let mut pl = PeerStateTracker::new(1500);
        assert!(pl.check_sole_acker(None, 100, 0)); // sole
        assert!(!pl.check_sole_acker(Some(100), 100, 500)); // parity ⇒ credited at once
        // and it stays credited while the pair sits idle at the same LSN
        assert!(!pl.check_sole_acker(Some(100), 100, 5000));
        assert!(!pl.check_sole_acker(Some(100), 100, 50_000));
    }

    /// A peer that dies during an idle period is indistinguishable from a healthy one
    /// while no WAL arrives -- both sit at the LSN we are sitting at. If parity
    /// refreshed the liveness stamps, the demotion clock would restart on every idle
    /// tick and the first writes after the idle period would stall for a further full
    /// staleness window before we noticed. Demotion is the bounded-latency direction,
    /// so the clock must keep running through the idle.
    #[test]
    fn parity_while_idle_does_not_restart_the_demotion_clock() {
        let mut pl = PeerStateTracker::new(1500);
        // Peer moves once, then the pair sits idle at the same LSN for a long time.
        assert!(!pl.check_sole_acker(Some(100), 100, 0));
        for t in [500, 1000, 5000, 20_000, 60_000] {
            assert!(
                !pl.check_sole_acker(Some(100), 100, t),
                "parity must still credit the peer at t={t}"
            );
        }
        // Writes resume and our frontier passes where the peer froze. The staleness
        // window elapsed long ago, so demotion is immediate rather than 1500ms away.
        assert!(
            pl.check_sole_acker(Some(100), 200, 60_500),
            "a peer frozen through the idle must demote as soon as we advance past it"
        );
    }

    /// The healthy counterpart: a peer that keeps moving does refresh the stamps, so it
    /// is never demoted for merely having been idle earlier.
    #[test]
    fn a_moving_peer_at_parity_keeps_its_liveness_credit() {
        let mut pl = PeerStateTracker::new(1500);
        assert!(!pl.check_sole_acker(Some(100), 100, 0));
        assert!(!pl.check_sole_acker(Some(200), 200, 20_000));
        // Frontier moves past the peer's last ack, but it advanced recently ⇒ not stale.
        assert!(!pl.check_sole_acker(Some(200), 300, 20_500));
    }

    /// A peer ahead of us (faster standby) is covering just as much.
    #[test]
    fn a_peer_ahead_of_our_frontier_is_credited_back() {
        let mut pl = PeerStateTracker::new(1500);
        assert!(pl.check_sole_acker(None, 100, 0));
        assert!(!pl.check_sole_acker(Some(500), 100, 500));
    }

    /// Demotion must survive the parity shortcut: once our frontier moves past where
    /// the peer froze, the shortcut stops matching and the time-based rule applies.
    #[test]
    fn a_peer_frozen_below_our_advancing_frontier_still_demotes() {
        let mut pl = PeerStateTracker::new(1500);
        assert!(!pl.check_sole_acker(Some(100), 100, 0)); // parity, covering
        assert!(!pl.check_sole_acker(Some(100), 200, 1000)); // we advanced, not yet stale
        assert!(pl.check_sole_acker(Some(100), 300, 1600)); // stale ⇒ sole
    }
}
