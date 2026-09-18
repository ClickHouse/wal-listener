//! The primary-poller control loop — the sole-acker decision + the disk-manager
//! sweep trigger.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use super::conn::ControlConn;
use crate::listener::localstore::DiskManager;
use crate::listener::{SharedState, WAL_SEGMENT_SIZE, now_ms};
use walrus::pg::replication::conn::PgConfig;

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
) {
    let mut conn: Option<ControlConn> = None;
    let mut peer_state = PeerStateTracker::new(PEER_STALENESS_MS);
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

        // Keeping the control connection alive
        if conn.is_none() {
            match bounded(
                "poller connect",
                CONTROL_CONNECT_TIMEOUT,
                ControlConn::connect(&cfg),
            )
            .await
            {
                Some(c) => conn = Some(c),
                None => {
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
                continue;
            }
        };
        let frontier = shared_state.fsyncd_lsn.load(Ordering::Acquire);
        let sole = peer_state.check_sole_acker(peer, frontier, now_ms);
        let prev = set_sole_acker(&shared_state, sole);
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
                    shared_state.archived_gate.store(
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
    set_sole_acker(shared_state, true);
}

/// Publish `sole_acker`, stamping the change moment so the disruption gate can
/// require the value to have held for a while before it permits a move.
///
/// The first poll stamps too, even when it agrees with the startup default: credit-back
/// only fires when the peer's LSN *advances*, so on an idle cluster the value may never
/// change, and an unstamped `0` reads as "never observed" — which would block a move
/// forever.
fn set_sole_acker(shared_state: &SharedState, sole: bool) -> bool {
    let prev = shared_state.sole_acker.swap(sole, Ordering::Relaxed);
    let first = shared_state.sole_acker_since_ms.load(Ordering::Acquire) == 0;
    if prev != sole || first {
        shared_state
            .sole_acker_since_ms
            .store(now_ms(), Ordering::Release);
    }
    prev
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
            // Parity justifies "not sole" -- the peer has acked as far as we have --
            // but it is NOT evidence that the peer is still alive. A peer that died at
            // the LSN we are also sitting at looks identical to a healthy idle one for
            // as long as no WAL arrives, so only real movement may advance the liveness
            // stamps. Refreshing them on every idle tick restarts the demotion clock,
            // and demotion is the direction that must stay bounded in wall-clock time:
            // while we wrongly believe a dead peer is acking, commits STALL.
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
        // Peer behind our frontier, so the parity shortcut does not apply and this
        // still exercises the frozen path it was written for.
        assert!(!pl.check_sole_acker(Some(100), 150, 0));
        // peer frozen and OUR frontier flat ⇒ no evidence the peer is dead
        assert!(!pl.check_sole_acker(Some(100), 150, 5000));
    }

    /// A peer still catching up is behind our frontier, so it is not yet evidence of
    /// coverage -- that path stays count-based to avoid flapping on a peer that is
    /// streaming but not keeping up.
    #[test]
    fn a_catching_up_peer_is_lazily_credited_back() {
        let mut pl = PeerStateTracker::new(1500);
        assert!(pl.check_sole_acker(None, 400, 0)); // sole
        assert!(pl.check_sole_acker(Some(100), 400, 500)); // good 1, still sole
        assert!(pl.check_sole_acker(Some(200), 400, 1000)); // good 2, still sole
        assert!(!pl.check_sole_acker(Some(300), 400, 1500)); // good 3 ⇒ credited
    }

    /// The case that pinned a live receiver: a standby at parity with our frontier is
    /// covering the quorum, but on a cluster without continuous sub-second writes its
    /// LSN rarely advances between two 500ms polls, so the count-based path never
    /// completed and the receiver stayed sole acker -- and therefore unmovable -- for
    /// as long as it ran.
    #[test]
    fn a_peer_at_parity_is_credited_back_without_advancing() {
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
