//! The primary-poller control loop — the sole-acker decision + the disk-manager
//! sweep trigger.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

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

/// The primary-poller loop: one side SQL connection, one snapshot per tick. Every
/// tick drives `sole_acker` (fast); every `DISK_MANAGER_INTERVAL` it reads the archived-WAL
/// gate and fires the disk-manager sweep, which does the retention work: prune, fall-
/// back-archive a stalled backlog, and apply back-pressure. The caller hands over one
/// already-connected [`ControlConn`], reused across ticks and rebuilt via `cfg` on
/// error. Runs until the spawned task is aborted.
///
/// A sweep also fires off-cadence, gate-less, and ahead of any primary IO when a dr-tail
/// push arms `archive_backlog_requested` — see [`archive_sweep_now`].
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
    // Whether the previous tick saw the archive request armed, so the sweep below fires
    // on the false→true EDGE. The flag stays set until the backlog drains, so a level
    // check would spawn a sweep every POLL_INTERVAL.
    let mut was_requested = false;
    loop {
        tick.tick().await;
        let elapsed = started.elapsed();
        let now_ms = elapsed.as_millis() as u64;
        let mut sweep_due = elapsed >= next_disk_manager;

        // A dr-tail push has armed the archive request: the primary is gone and will never
        // archive the backlog it left us, so sweep NOW instead of waiting out the cadence,
        // then again on the cadence while the request stays armed.
        //
        // This must run BEFORE the primary IO below, which `continue`s past the scheduled
        // sweep on every failure path — and a dr-tail push lands exactly when the primary
        // is unreachable, so the scheduled sweep alone would never see the request.
        //
        // Gate-less: no connection has been made yet this tick, and a gate polled from a
        // failing-over primary is stale anyway. `sweep(None)` prunes only what `<seg>.done`
        // proves durable, which is the conservative direction.
        let requested = shared_state
            .archive_backlog_requested
            .load(Ordering::Acquire);
        if archive_sweep_now(requested, was_requested, sweep_due) {
            next_disk_manager = elapsed + DISK_MANAGER_INTERVAL;
            sweep_due = false; // this tick's sweep just fired; don't repeat it below
            disk_manager.sweep(None);
        }
        was_requested = requested;

        // Reconnect if the previous tick dropped a broken connection. On failure we
        // stay sole-acker and `continue`, leaving `conn` None — so the next tick
        // re-enters here and retries. "Reconnect" is just "keep looping while None".
        if conn.is_none() {
            match ControlConn::connect(&cfg).await {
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
        let peer = match c.peer_flush_lsn(&cfg.application_name).await {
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
        // archiver has stalled, and applies back-pressure — all detached. Reading the
        // gate is the only bit on the poll's critical path. Non-fatal (sole-acker is the
        // more critical signal).
        if sweep_due {
            next_disk_manager = elapsed + DISK_MANAGER_INTERVAL;
            match conn.as_ref().unwrap().last_archived_wal().await {
                Ok(last_archived) => disk_manager.sweep(last_archived),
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

/// Whether an armed archive request should fire a sweep on this tick: on the false→true
/// EDGE, so a dr-tail push is acted on within one `POLL_INTERVAL` instead of waiting out
/// the cadence — and thereafter only when `sweep_due`. The request stays armed until its
/// backlog drains, so a level check would spawn a sweep every tick and race concurrent
/// detached sweeps over the same segments.
fn archive_sweep_now(requested: bool, was_requested: bool, sweep_due: bool) -> bool {
    requested && (!was_requested || sweep_due)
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

    /// The dr-tail request fires one prompt sweep, then waits for the cadence. Level-
    /// triggering here would spawn a detached sweep every 500ms tick for as long as the
    /// backlog takes to drain, with concurrent sweeps racing over the same segments.
    #[test]
    fn archive_request_fires_on_the_edge_then_only_on_cadence() {
        // Armed this tick, not the last ⇒ fire, even though the cadence isn't due.
        assert!(archive_sweep_now(true, false, false));
        // Still armed (backlog not drained) and not due ⇒ do NOT re-fire.
        assert!(!archive_sweep_now(true, true, false));
        // Still armed and now due ⇒ retry.
        assert!(archive_sweep_now(true, true, true));
        // Never armed ⇒ this path stays out of the way; the scheduled sweep handles it.
        assert!(!archive_sweep_now(false, false, true));
        // Just cleared (backlog drained) ⇒ nothing more from this path.
        assert!(!archive_sweep_now(false, true, true));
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
        assert!(pl.check_sole_acker(Some(100), 100, 500)); // good 1, still sole
        assert!(pl.check_sole_acker(Some(200), 200, 1000)); // good 2, still sole
        assert!(!pl.check_sole_acker(Some(300), 300, 1500)); // good 3 ⇒ credited
    }
}
