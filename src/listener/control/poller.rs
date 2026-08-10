//! The primary-poller control loop — the sole-acker decision + the disk-manager
//! sweep trigger.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};

use super::conn::ControlConn;
use crate::listener::SharedState;
use crate::listener::localstore::DiskManager;
use walrus::pg::replication::conn::PgConfig;

/// How often the primary-poller snapshots the primary (sole-acker latency target)
const POLL_INTERVAL: Duration = Duration::from_millis(500);
/// A frozen peer while our frontier advances for at least this ⇒ the peer is dead
const PEER_STALENESS_MS: u64 = 1500;
/// Consecutive advancing polls needed to credit a returned peer back
const PEER_CREDIT_POLLS: u32 = 3;
/// How often to run the disk-manager sweep (retention prune + back-pressure).
const DISK_MANAGER_INTERVAL: Duration = Duration::from_secs(30);
/// Cap on a control query. The queries are trivial reads of `pg_stat_*`, so this is orders
/// of magnitude above a healthy response while staying the same order as
/// [`PEER_STALENESS_MS`] — the loop's own sensitivity to a stalled peer.
const CONTROL_QUERY_TIMEOUT: Duration = Duration::from_secs(2);
/// Cap on establishing a control connection (TCP + TLS + auth, so more generous).
const CONTROL_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// The primary-poller loop: one side SQL connection, one snapshot per tick. Every
/// tick drives `sole_acker` (fast); dispatches archive_backlog_requested handling.
/// Every `DISK_MANAGER_INTERVAL` it reads the archived-WAL
/// gate and fires the disk-manager sweep, which does the retention work: prune, fall-
/// back-archive a stalled backlog, and apply back-pressure. The caller hands over one
/// already-connected [`ControlConn`], reused across ticks and rebuilt via `cfg` on
/// error. Runs until the spawned task is aborted.
pub(crate) async fn run(
    shared_state: Arc<SharedState>,
    cfg: PgConfig,
    control: ControlConn,
    disk_manager: Arc<DiskManager>,
) {
    let mut peer_state = PeerStateTracker::new(PEER_STALENESS_MS);
    let started = Instant::now();
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    // Stay on the fixed POLL_INTERVAL grid: if a tick's work overruns (slow query
    // or a reconnect), skip the missed slot(s) rather than firing a catch-up burst.
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut conn: Option<ControlConn> = Some(control);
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

        // Reconnect if the previous tick dropped a broken connection. On failure we
        // stay sole-acker and `continue`, leaving `conn` None — so the next tick
        // re-enters here and retries. "Reconnect" is just "keep looping while None".
        if conn.is_none() {
            match bounded(
                "poller connect",
                CONTROL_CONNECT_TIMEOUT,
                ControlConn::connect(&cfg),
            )
            .await
            {
                Ok(c) => conn = Some(c),
                Err(e) => {
                    tracing::warn!(target = "sync_replica", "poller connect failed: {e:#}");
                    // Can't see the peer ⇒ assume it's gone and ack every frame
                    // ourselves (the safe side). Same response as a query failure below.
                    fail_safe(&shared_state);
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
            "peer_flush_lsn",
            CONTROL_QUERY_TIMEOUT,
            c.peer_flush_lsn(&cfg.application_name),
        )
        .await
        {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(target = "sync_replica", "poller query failed: {e:#}");
                conn = None; // drop the (possibly broken) connection, reconnect next tick
                fail_safe(&shared_state);
                continue;
            }
        };
        let frontier = shared_state.fsyncd_lsn.load(Ordering::Acquire);
        let sole = peer_state.check_sole_acker(peer, frontier, now_ms);
        let prev = shared_state.sole_acker.swap(sole, Ordering::Relaxed);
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
            match bounded(
                "last_archived_wal",
                CONTROL_QUERY_TIMEOUT,
                conn.as_ref().unwrap().last_archived_wal(),
            )
            .await
            {
                Ok(last_archived) => disk_manager.sweep(last_archived, false),
                Err(e) => {
                    tracing::warn!(
                        target = "sync_replica",
                        "disk manager: read last_archived: {e:#}"
                    )
                }
            }
        }
    }
}

/// On any poll error, assume sole acker — the safe side (per-frame fsync).
fn fail_safe(shared_state: &SharedState) {
    shared_state.sole_acker.store(true, Ordering::Relaxed);
}

/// Bound a control-plane await, reporting a timeout as an ordinary error.
///
/// Load-bearing: an unreachable primary refuses the connection and fails fast, but a
/// FROZEN one (SIGSTOP, a blackholed network path) keeps its TCP connection open and simply
/// never answers. Un-bounded, that wedges this whole loop — starving the sole-acker
/// decision and, worse, the archive-request dispatch at the top of each tick, so a DR-tail
/// push would never be serviced. Server-side `statement_timeout` cannot cover this: a
/// frozen server does not run the timer either.
async fn bounded<T>(
    what: &str,
    limit: Duration,
    fut: impl Future<Output = Result<T>>,
) -> Result<T> {
    match tokio::time::timeout(limit, fut).await {
        Ok(r) => r,
        Err(_) => Err(anyhow!("{what} timed out after {limit:?}")),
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
        assert!(pl.check_sole_acker(Some(100), 100, 500)); // good 1, still sole
        assert!(pl.check_sole_acker(Some(200), 200, 1000)); // good 2, still sole
        assert!(!pl.check_sole_acker(Some(300), 300, 1500)); // good 3 ⇒ credited
    }
}
