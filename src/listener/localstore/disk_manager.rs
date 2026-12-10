//! Disk manager — retention, cleanup, fallback archival, and back-pressure.
//!
//! Owns the receiver's local-disk footprint. Each disk manager `sweep` (driven off the
//! controller poller's slow tick) runs ONE sequence:
//! 1. **prune** retained `<seg>` files already durable in S3 — the primary archived
//!    them (`<= gate`) or we self-archived them (`<seg>.done` marker);
//! 2. **fallback-archive** the un-archived backlog IF the control plane has pushed a
//!    DR-tail (`shared_state.archive_backlog_requested` OR the primary's archiver has
//!    stalled — detected here from the backlog's size (a share of the retention
//!    budget) or the age of its oldest segment — by driving the [`Uploader`] inline;
//! 3. **prune** again what step 2 just made durable;
//! 4. **hard-cap** the oldest as a last-resort disk guard, and apply **back-pressure**
//!    by pinning the reported flush ACK (`shared_state.ack_ceiling`) when what remains still
//!    outgrows the budget — so the primary stops recycling WAL rather than letting our
//!    disk grow unbounded.
//!
//! The whole sweep runs on one detached task so it never delays the peer-health poll;
//! all fs access goes through [`super::DiskFs`] (`tokio::fs`) and uploads through the
//! [`Uploader`]. The pure decisions (`durable_prefix_len`, `fallback_needed`,
//! `backpressure_ceiling`) are unit-tested here.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::Result;
use tokio::sync::Mutex;

use super::DiskFs;
use super::archive_mark;
use crate::listener::{SharedState, Uploader};
use walrus::pg::wal::segment::SegmentName;

/// A complete segment left un-archived locally this long ⇒ the primary's archiver has
/// stalled, so the fallback lane uploads the backlog itself. It bounds how long WAL
/// sits only on the receiver's local disk, well before any disk pressure. Chosen so a
/// healthy idle primary (which switches + archives roughly every `archive_timeout`,
/// ~1 min) never trips it, while a genuine stall is caught within a few minutes.
const FALLBACK_MAX_AGE: Duration = Duration::from_secs(5 * 60);

/// Max segments the fallback lane uploads in one sweep. Bounds a sweep's upload phase
/// so a slow object store can't stall the disk-reclaim work that runs after it (the
/// second prune + hard-cap + back-pressure) — the next sweep resumes the backlog where
/// this one stopped. Sized to clear a freshly-tripped backlog in a pass or two while
/// keeping the worst-case sweep latency (this many sequential PUTs) bounded.
const FALLBACK_BATCH_MAX: usize = 128;

/// Retained-segment thresholds (all counts in whole segments), derived once from the
/// configured byte budget + the segment size in [`DiskManager::new`].
#[derive(Clone, Copy)]
struct RetainBudgets {
    /// Back-pressure engages once retained exceeds this.
    budget: usize,
    /// Back-pressure releases once retained drains to/below this (hysteresis).
    release: usize,
    /// Last-resort disk guard: drop the oldest retained beyond this.
    hard_cap: usize,
    /// Fallback archival fires once the un-archived backlog reaches this many segments
    /// — a share of the budget, so it kicks in with headroom before back-pressure
    /// (`budget`) / the hard cap, leaving time to drain before disk-full.
    fallback_share: usize,
}

/// Tracks the receiver's retained-WAL disk footprint: prune what's durable, fallback-
/// archive the backlog when the primary's archiver stalls, and pin the ACK (back-
/// pressure) when it still outgrows the budget. Built by the controller; its `sweep`
/// runs off the poller's slow tick.
pub(crate) struct DiskManager {
    shared_state: Arc<SharedState>,
    /// The local partials store — scans + prunes go through it (the only fs owner).
    /// The self-archived set (segments made durable in S3 by fallback archival, so safe
    /// to prune above the primary's gate) is read from their on-disk `<seg>.done`
    /// markers via `DiskFs`, so it survives restart.
    disk: DiskFs,
    /// The S3 upload handle; fallback archival drives its `archive_completed_segments` lane inline
    /// during the sweep when the primary's archiver looks stalled.
    uploader: Arc<Uploader>,
    /// Retained-segment thresholds, sized from the configured max-retained-bytes budget
    /// (resolved once at config init) and the segment size.
    budgets: RetainBudgets,
    sweep_lock: Mutex<()>,
}

impl DiskManager {
    pub(crate) fn new(
        shared_state: Arc<SharedState>,
        disk: DiskFs,
        uploader: Arc<Uploader>,
        max_retained_bytes: u64,
    ) -> Self {
        // Retention thresholds in whole segments, from the byte budget + segment size.
        let budget = (max_retained_bytes / disk.seg_size()).max(1) as usize;
        // release low-water: 3/4 of the budget (hysteresis, avoids flapping)
        let release = (budget * 3 / 4).max(1);
        // hard cap: 1.4× the budget — a last-resort disk guard
        let hard_cap = budget * 7 / 5;
        // fallback at 2/3 of the budget — proactive, leaves runway before back-pressure
        let fallback_share = (budget * 2 / 3).max(1);
        Self {
            shared_state,
            disk,
            uploader,
            sweep_lock: Mutex::new(()),
            budgets: RetainBudgets {
                budget,
                release,
                hard_cap,
                fallback_share,
            },
        }
    }

    /// Persist the merged archived gate so a restart knows it before the control loop
    /// reconnects. Best-effort: a failure only costs a redundant re-fetch.
    async fn persist_archived_gate(&self) {
        let gate = self.shared_state.archived_gate.load(Ordering::Acquire);
        if gate != 0
            && let Err(e) = archive_mark::write(self.disk.root(), gate).await
        {
            tracing::warn!(target = "sync_replica", "record archived gate: {e:#}");
        }
    }

    /// One retention pass, given the primary's `last_archived` gate and if it's handling
    /// forced requested archival.
    pub(crate) fn sweep(self: &Arc<Self>, last_archived: Option<SegmentName>, requested: bool) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let Ok(_guard) = this.sweep_lock.try_lock() else {
                if requested {
                    this.shared_state
                        .archive_backlog_requested
                        .store(true, Ordering::Release);
                }
                return;
            };
            let frontier = this.shared_state.fsyncd_lsn.load(Ordering::Acquire);
            let current_ceiling = this.shared_state.ack_ceiling.load(Ordering::Acquire);
            match this
                .sweep_inner(last_archived, frontier, current_ceiling, requested)
                .await
            {
                Ok(ceiling) => {
                    let prev = this
                        .shared_state
                        .ack_ceiling
                        .swap(ceiling, Ordering::Release);
                    if prev == u64::MAX && ceiling != u64::MAX {
                        tracing::warn!(
                            target = "sync_replica",
                            "back-pressure ENGAGED: ACK pinned at {ceiling:#x} (retained over budget)"
                        );
                    } else if prev != u64::MAX && ceiling == u64::MAX {
                        tracing::info!(target = "sync_replica", "back-pressure released");
                    }
                }
                Err(e) => tracing::warn!(target = "sync_replica", "disk manager sweep: {e:#}"),
            }
        });
    }

    /// The retention sequence proper (runs as a detached async task): prune → fallback-
    /// archive the stalled backlog → prune again → hard-cap → back-pressure. Returns the
    /// ACK ceiling (`frontier` to freeze the ACK, else `u64::MAX`). All fs work goes
    /// through [`DiskFs`]; each removal drops the segment's `<seg>.done` marker.
    async fn sweep_inner(
        &self,
        last_archived: Option<SegmentName>,
        frontier: u64,
        current_ceiling: u64,
        requested: bool,
    ) -> Result<u64> {
        // 1. Prune what the primary (or a prior fallback) already made durable.
        let remaining = self.prune_durable(last_archived).await?;

        // 2. Fallback archival: either a DR-tail push `requested` it (consumed by `sweep`),
        // or the archiver looks stalled on its own.
        let mut drained = true;
        let remaining = if requested || self.archiver_fallback_needed(&remaining).await? {
            match self
                .uploader
                .archive_completed_segments(last_archived, FALLBACK_BATCH_MAX)
                .await
            {
                Ok(outcome) => {
                    let why = if requested {
                        "DR-tail request"
                    } else {
                        "archiver stall"
                    };
                    tracing::info!(
                        target = "sync_replica",
                        "fallback archival ({why}): uploaded {}, skipped {} \
                         already-present segment(s) to the shared archive",
                        outcome.uploaded,
                        outcome.skipped
                    );
                    drained = outcome.drained;
                    if let Some(seg) = outcome.updated_gate {
                        self.shared_state.archived_gate.fetch_max(
                            seg.start_lsn(self.disk.seg_size()) + self.disk.seg_size(),
                            Ordering::Release,
                        );
                    }
                    self.persist_archived_gate().await;
                    // 3. Prune what we just made durable.
                    self.prune_durable(last_archived).await?
                }
                Err(e) => {
                    tracing::warn!(target = "sync_replica", "fallback archival: {e:#}");
                    drained = false;
                    remaining
                }
            }
        } else {
            remaining
        };

        // If the forced requested upload didn't drain its candidates, re-request it.
        // Re-request archive_backlog until fully drained state reached.
        if requested {
            if drained {
                tracing::info!(
                    target = "sync_replica",
                    "DR-tail archive request satisfied: backlog fully promoted to the shared archive"
                );
            } else {
                self.shared_state
                    .archive_backlog_requested
                    .store(true, Ordering::Release);
                tracing::info!(
                    target = "sync_replica",
                    "DR-tail archive request re-armed: batch full or upload failed"
                );
            }
        }

        // 4. Hard cap (last resort) + back-pressure on what truly remains.
        let remaining = self.hard_cap(remaining).await;
        Ok(self.backpressure_ceiling(remaining.len(), frontier, current_ceiling))
    }

    /// Prune the contiguous run of retained segments already durable in S3 — those the
    /// primary's archived `gate` proves, or self-archived (`<seg>.done`). `take_while`
    /// stops at the first not-yet-durable segment so a `wal-fetch` chain keeps no hole;
    /// each removal drops the segment's marker. Returns the still-retained tail.
    async fn prune_durable(&self, gate: Option<SegmentName>) -> Result<Vec<SegmentName>> {
        let complete = self.disk.list_complete().await?;
        let archived = self.disk.list_archived().await?;
        let durable = complete
            .iter()
            .copied()
            .take_while(|s| {
                gate.is_some_and(|g| s.timeline == g.timeline && *s <= g) || archived.contains(s)
            })
            .count();
        if durable > 0 {
            let n = self.disk.remove_segments(&complete[..durable]).await;
            tracing::info!(
                target = "sync_replica",
                "disk manager pruned {n} archived segment(s)"
            );
        }
        Ok(complete[durable..].to_vec())
    }

    /// Whether the primary's archiver looks stalled: the un-archived `backlog` is too
    /// large (>= the budget share) or its oldest segment has sat un-archived longer than
    /// [`FALLBACK_MAX_AGE`]
    async fn archiver_fallback_needed(&self, backlog: &[SegmentName]) -> Result<bool> {
        let Some(oldest) = backlog.first() else {
            return Ok(false);
        };
        let oldest_age = self.disk.segment_age(oldest).await?;
        let fallback_needed =
            backlog.len() >= self.budgets.fallback_share || oldest_age >= FALLBACK_MAX_AGE;
        Ok(fallback_needed)
    }

    /// Last-resort disk guard: drop the oldest retained beyond the hard cap.
    async fn hard_cap(&self, remaining: Vec<SegmentName>) -> Vec<SegmentName> {
        if remaining.len() <= self.budgets.hard_cap {
            return remaining;
        }
        let cut = remaining.len() - self.budgets.hard_cap; // oldest, over the cap
        let n = self.disk.remove_segments(&remaining[..cut]).await;
        tracing::warn!(
            target = "sync_replica",
            "disk manager hard-cap dropped {n} retained segment(s) — DR-tail sacrificed"
        );
        remaining[cut..].to_vec()
    }

    /// Decide the ACK ceiling from the retained count against `self.budgets`. PIN at
    /// `frontier` when retained first exceeds `budget`.
    fn backpressure_ceiling(&self, remaining: usize, frontier: u64, current_ceiling: u64) -> u64 {
        let engaged = current_ceiling != u64::MAX;
        if engaged {
            if remaining <= self.budgets.release {
                u64::MAX // drained enough — release
            } else {
                current_ceiling // hold the pin (do NOT track the frontier)
            }
        } else if remaining > self.budgets.budget {
            frontier // engage — pin the ACK at the current frontier
        } else {
            u64::MAX // stay released
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use walrus::config::Settings as WalrusSettings;
    use walrus::storage::DynStorage;

    fn seg(n: u32) -> SegmentName {
        SegmentName {
            timeline: 1,
            log_id: 0,
            seg_no: n,
        }
    }

    /// A `DiskManager` over a fresh tempdir seeded with full-size (complete) segments
    /// `segs`; `max_retained_bytes` sizes its budgets via `new` (seg size 16). The
    /// uploader is file-backed (a `store/` subdir), so fallback archival works without
    /// S3 — object bytes land under `<dir>/store/` and never collide with the segments
    /// (`list_complete` scans `<dir>` non-recursively and skips the sub-directory).
    fn manager_with(dir: &std::path::Path, segs: &[u32], max_retained_bytes: u64) -> DiskManager {
        for n in segs {
            std::fs::write(dir.join(seg(*n).format()), vec![0u8; 16]).unwrap();
        }
        let disk = DiskFs::new(dir.to_path_buf(), 16);
        let store = dir.join("store");
        let storage: DynStorage =
            Arc::new(crate::listener::test_support::CreateIfAbsentFs::new(store));
        let uploader = Arc::new(Uploader::new(
            storage,
            WalrusSettings::default(),
            disk.clone(),
        ));
        DiskManager::new(
            Arc::new(SharedState::default()),
            disk,
            uploader,
            max_retained_bytes,
        )
    }

    #[test]
    fn backpressure_ceiling_pins_holds_and_releases() {
        let dir = tempfile::tempdir().unwrap();
        // budget 128, release 96 (2048 bytes / 16-byte segments).
        let dm = manager_with(dir.path(), &[], 2048);
        let max = u64::MAX;
        let (over, between, under) = (129, 97, 96); // vs budget 128 / release 96

        // not engaged: under budget stays released; over budget pins the frontier
        assert_eq!(dm.backpressure_ceiling(under, 0x5000, max), max);
        assert_eq!(dm.backpressure_ceiling(over, 0x5000, max), 0x5000);

        // engaged: HOLD the pin even as the frontier advances (the bug was tracking
        // it) — still above the release low-water mark
        assert_eq!(dm.backpressure_ceiling(over, 0x9000, 0x5000), 0x5000);
        assert_eq!(dm.backpressure_ceiling(between, 0x9000, 0x5000), 0x5000);

        // engaged: release once drained to/below the low-water mark
        assert_eq!(dm.backpressure_ceiling(under, 0x9000, 0x5000), max);
    }

    #[tokio::test]
    async fn sweep_inner_prunes_durable_run_contiguously_and_drops_markers() {
        let dir = tempfile::tempdir().unwrap();
        let dm = manager_with(dir.path(), &[1, 2, 3, 4, 5], 1600); // roomy budgets (share 50)
        // primary archived through 2; the receiver self-archived 3 and 4.
        dm.disk.mark_archived(&seg(3)).await.unwrap();
        dm.disk.mark_archived(&seg(4)).await.unwrap();

        let ceiling = dm
            .sweep_inner(Some(seg(2)), 0x1000, u64::MAX, false)
            .await
            .unwrap();

        // 1,2 (<= gate) + 3,4 (self-archived, contiguous) pruned; 5 kept. Backlog (1) is
        // well under the share (50) and freshly written, so fallback does not fire.
        assert_eq!(dm.disk.list_complete().await.unwrap(), vec![seg(5)]);
        // markers removed with their segments; none linger.
        assert!(dm.disk.list_archived().await.unwrap().is_empty());
        // well under budget ⇒ no back-pressure.
        assert_eq!(ceiling, u64::MAX);
    }

    #[tokio::test]
    async fn sweep_inner_stops_prune_at_a_hole() {
        let dir = tempfile::tempdir().unwrap();
        let dm = manager_with(dir.path(), &[1, 2, 3, 4, 5], 1600);
        // gate at 1; 3,4 self-archived, but 2 is a hole (neither) → the run stops at 1
        // even though 3/4 are durable — archive contiguity must be preserved.
        dm.disk.mark_archived(&seg(3)).await.unwrap();
        dm.disk.mark_archived(&seg(4)).await.unwrap();

        dm.sweep_inner(Some(seg(1)), 0x1000, u64::MAX, false)
            .await
            .unwrap();

        assert_eq!(
            dm.disk.list_complete().await.unwrap(),
            vec![seg(2), seg(3), seg(4), seg(5)]
        );
        // 3,4 kept, so their markers survive.
        let markers = dm.disk.list_archived().await.unwrap();
        assert_eq!(markers.len(), 2);
        assert!(markers.contains(&seg(3)) && markers.contains(&seg(4)));
    }

    /// After a failover the gate sits on the NEW primary's timeline. SegmentName orders
    /// timeline-first, so a bare `*s <= gate` declared the whole un-archived OLD-timeline
    /// backlog durable and deleted it — destroying the only copy of the segments needed
    /// to close the archive hole. Nothing here is archived, so nothing may be pruned.
    #[tokio::test]
    async fn prune_durable_keeps_older_timeline_segments_under_a_newer_gate() {
        let dir = tempfile::tempdir().unwrap();
        let dm = manager_with(dir.path(), &[1, 2, 3], 4096); // timeline 1
        let newer_timeline_gate = SegmentName {
            timeline: 3,
            log_id: 0,
            seg_no: 5,
        };

        let remaining = dm.prune_durable(Some(newer_timeline_gate)).await.unwrap();

        assert_eq!(remaining.len(), 3, "a newer-timeline gate proves nothing");
        assert_eq!(dm.disk.list_complete().await.unwrap().len(), 3);
    }

    /// The other direction: a same-timeline gate must still prune, or retention grows
    /// without bound and back-pressure engages forever.
    #[tokio::test]
    async fn prune_durable_still_prunes_same_timeline_at_or_below_gate() {
        let dir = tempfile::tempdir().unwrap();
        let dm = manager_with(dir.path(), &[1, 2, 3], 4096);

        let remaining = dm.prune_durable(Some(seg(2))).await.unwrap();

        assert_eq!(remaining, vec![seg(3)], "1 and 2 are at/below the gate");
    }

    /// The self-healing path, and the guard against the retention deadlock: with the
    /// timeline fix in place the old-timeline backlog must be ARCHIVABLE as well as
    /// unprunable. If only the prune were fixed, this backlog would be stuck forever
    /// (no `.done`, filtered out of archival) and back-pressure would pin commits.
    #[tokio::test]
    async fn sweep_after_failover_archives_the_old_timeline_backlog_then_prunes_it() {
        let dir = tempfile::tempdir().unwrap();
        // budget 3 → fallback_share 2; 5 un-archived timeline-1 segments trips the stall.
        let dm = manager_with(dir.path(), &[1, 2, 3, 4, 5], 48);
        let newer_timeline_gate = SegmentName {
            timeline: 4,
            log_id: 0,
            seg_no: 9,
        };

        let ceiling = dm
            .sweep_inner(Some(newer_timeline_gate), 0x7000, u64::MAX, false)
            .await
            .unwrap();

        assert!(
            dm.disk.list_complete().await.unwrap().is_empty(),
            "backlog must be archived then pruned, not stranded"
        );
        assert_eq!(
            ceiling,
            u64::MAX,
            "no back-pressure once the backlog drains"
        );
    }

    /// The request is retired on the ARCHIVE outcome, not on what is still retained — the
    /// two genuinely differ under live ingest.
    ///
    /// The storage double finishes a new segment mid-upload, so it misses that pass's
    /// candidate scan but is present for the prune after it, where (gate-less, no `.done`)
    /// it pins `remaining` non-empty. The requested backlog is nonetheless fully archived.
    /// Keying retirement off `remaining` would re-arm here, and every re-armed sweep would
    /// meet another fresh segment — re-arming forever and leaving the listener a permanent
    /// co-archiver of the live stream.
    #[tokio::test]
    async fn a_request_is_retired_on_the_archive_outcome_not_the_retained_tail() {
        let dir = tempfile::tempdir().unwrap();
        for n in [1u32, 2] {
            std::fs::write(dir.path().join(seg(n).format()), vec![0u8; 16]).unwrap();
        }
        let disk = DiskFs::new(dir.path().to_path_buf(), 16);
        let storage: DynStorage = Arc::new(
            crate::listener::test_support::CreateIfAbsentFs::new(dir.path().join("store"))
                .spawning_segment(dir.path().to_path_buf(), &seg(9).format(), 16),
        );
        let dm = DiskManager::new(
            Arc::new(SharedState::default()),
            disk.clone(),
            Arc::new(Uploader::new(storage, WalrusSettings::default(), disk)),
            1600,
        );

        dm.sweep_inner(None, 0x7000, u64::MAX, true).await.unwrap();

        assert_eq!(
            dm.disk.list_complete().await.unwrap(),
            vec![seg(9)],
            "precondition: the segment that arrived mid-upload stays retained"
        );
        assert!(
            !dm.shared_state
                .archive_backlog_requested
                .load(Ordering::Acquire),
            "the requested backlog drained ⇒ retire, despite seg 9 still retained"
        );
    }

    /// A sweep the poller did NOT hand a request must not touch the flag — the poller
    /// consumed it for exactly one sweep, and a stray write here would either resurrect a
    /// satisfied request or swallow one armed mid-sweep.
    #[tokio::test]
    async fn an_unrequested_sweep_leaves_the_flag_alone() {
        let dir = tempfile::tempdir().unwrap();
        // Backlog over the share (2) so the stall heuristic drives this sweep on its own.
        let dm = manager_with(dir.path(), &[1, 2, 3, 4, 5], 48);
        dm.shared_state
            .archive_backlog_requested
            .store(true, Ordering::Release);

        dm.sweep_inner(None, 0x7000, u64::MAX, false).await.unwrap();

        assert!(
            dm.shared_state
                .archive_backlog_requested
                .load(Ordering::Acquire),
            "a request armed while an unrequested sweep runs must survive it"
        );
    }

    /// The variant's core mechanism: a dr-tail push arms `archive_backlog_requested`, and
    /// the next sweep promotes the backlog into the main archive EVEN THOUGH the stall
    /// heuristic would not fire — a small, freshly-written backlog well under the share.
    /// Without the signal these segments would sit local until `FALLBACK_MAX_AGE`, and be
    /// deleted outright once the promote bumped the timeline.
    #[tokio::test]
    async fn a_dr_tail_request_archives_a_backlog_the_stall_heuristic_would_ignore() {
        let dir = tempfile::tempdir().unwrap();
        // Roomy budget (share 50) and 2 fresh segments ⇒ size and age both say "no".
        let dm = manager_with(dir.path(), &[1, 2], 1600);
        assert!(
            !dm.archiver_fallback_needed(&[seg(1), seg(2)])
                .await
                .unwrap(),
            "precondition: the stall heuristic must NOT fire on its own"
        );

        // `requested` — `sweep` consumed the flag at dispatch and passes it in.
        let ceiling = dm.sweep_inner(None, 0x7000, u64::MAX, true).await.unwrap();

        assert!(
            dm.disk.list_complete().await.unwrap().is_empty(),
            "the armed sweep must archive the backlog and prune it"
        );
        assert!(
            !dm.shared_state
                .archive_backlog_requested
                .load(Ordering::Acquire),
            "drained ⇒ the consumed request is NOT re-armed"
        );
        assert_eq!(ceiling, u64::MAX);
    }

    /// The request must outlive a failed archive attempt, or a transient S3 error would
    /// silently reopen the hole. `PutIfAbsentFails` fails every create-if-absent, so the
    /// backlog survives and the consumed request is RE-ARMED for the next sweep.
    #[tokio::test]
    async fn a_dr_tail_request_survives_a_failed_archive_attempt() {
        let dir = tempfile::tempdir().unwrap();
        for n in [1u32, 2] {
            std::fs::write(dir.path().join(seg(n).format()), vec![0u8; 16]).unwrap();
        }
        let disk = DiskFs::new(dir.path().to_path_buf(), 16);
        let failing: DynStorage = Arc::new(crate::listener::test_support::PutIfAbsentFails::new(
            dir.path().join("store"),
        ));
        let dm = DiskManager::new(
            Arc::new(SharedState::default()),
            disk.clone(),
            Arc::new(Uploader::new(
                failing,
                WalrusSettings::default(),
                disk.clone(),
            )),
            1600,
        );
        // Consumed at dispatch, so it starts CLEAR — only the re-arm can set it.
        assert!(
            !dm.shared_state
                .archive_backlog_requested
                .load(Ordering::Acquire)
        );

        dm.sweep_inner(None, 0x7000, u64::MAX, true).await.unwrap();

        assert_eq!(
            dm.disk.list_complete().await.unwrap(),
            vec![seg(1), seg(2)],
            "nothing durable ⇒ nothing pruned"
        );
        assert!(
            dm.shared_state
                .archive_backlog_requested
                .load(Ordering::Acquire),
            "not drained ⇒ the request is re-armed so a later sweep retries"
        );
    }

    #[tokio::test]
    async fn sweep_inner_fallback_uploads_the_backlog_then_prunes() {
        let dir = tempfile::tempdir().unwrap();
        // budget 3 → fallback_share 2; seed 5 un-archived segments, no primary gate.
        let dm = manager_with(dir.path(), &[1, 2, 3, 4, 5], 48);

        // Primary archived nothing (gate None) and the backlog (5) is at/over the share
        // (2) ⇒ archiver looks stalled ⇒ fallback fires: upload all 5 to the shared
        // archive, mark them, then prune them locally — all in this one sweep.
        let ceiling = dm.sweep_inner(None, 0x7000, u64::MAX, false).await.unwrap();

        // Local disk fully drained by the fallback → prune cycle …
        assert!(dm.disk.list_complete().await.unwrap().is_empty());
        // … and the `<seg>.done` markers went with their segments.
        assert!(dm.disk.list_archived().await.unwrap().is_empty());
        // nothing left ⇒ no back-pressure.
        assert_eq!(ceiling, u64::MAX);
    }

    /// The gate is shared: the primary's `pg_stat_archiver` value is not the only way
    /// it moves. Segments we fallback-archive ourselves are equally durable in S3, and
    /// with the primary gone its value freezes -- so ours has to raise the same number,
    /// and land in `archive.mark` for the next startup to read.
    #[tokio::test]
    async fn our_own_archival_raises_the_shared_gate_and_is_persisted() {
        let dir = tempfile::tempdir().unwrap();
        let dm = manager_with(dir.path(), &[1, 2, 3], 48);
        assert_eq!(dm.shared_state.archived_gate.load(Ordering::Acquire), 0);

        dm.sweep_inner(None, 0x7000, u64::MAX, false).await.unwrap();

        // Segments 1..=3 archived ⇒ durable through the end of 3.
        let expected = seg(3).start_lsn(16) + 16;
        assert_eq!(
            dm.shared_state.archived_gate.load(Ordering::Acquire),
            expected,
            "our own uploads must raise the shared gate"
        );
        assert_eq!(
            archive_mark::read(dir.path()).await,
            Some(expected),
            "and be readable before the control loop reconnects"
        );
    }

    /// The primary's gate must not pull the shared value below what we already know is
    /// in S3 -- a lower reading is staleness, not a retraction.
    #[tokio::test]
    async fn a_lower_primary_gate_does_not_lower_the_shared_gate() {
        let dir = tempfile::tempdir().unwrap();
        let dm = manager_with(dir.path(), &[1, 2, 3], 48);
        dm.sweep_inner(None, 0x7000, u64::MAX, false).await.unwrap();
        let ours = dm.shared_state.archived_gate.load(Ordering::Acquire);

        dm.shared_state
            .archived_gate
            .fetch_max(ours / 2, Ordering::Release);

        assert_eq!(dm.shared_state.archived_gate.load(Ordering::Acquire), ours);
    }

    #[tokio::test]
    async fn list_complete_finds_complete_segments_only() {
        let dir = tempfile::tempdir().unwrap();
        let seg_size = 16u64;
        // complete retained segment
        std::fs::write(dir.path().join(seg(3).format()), vec![0u8; 16]).unwrap();
        // in-progress partial (rejected by parse) + wrong-size file (skipped)
        std::fs::write(
            dir.path().join(format!("{}.partial", seg(4).format())),
            vec![0u8; 16],
        )
        .unwrap();
        std::fs::write(dir.path().join(seg(5).format()), vec![0u8; 4]).unwrap();
        let found = DiskFs::new(dir.path().to_path_buf(), seg_size)
            .list_complete()
            .await
            .unwrap();
        assert_eq!(found, vec![seg(3)]);
    }
}
