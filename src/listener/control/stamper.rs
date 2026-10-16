//! Keeps the state log in step with what this receiver may acknowledge: a `streaming`
//! record before the first ack, and a `fenced` record once the primary has been
//! unreachable for [`PRIMARY_LOST_MS`].

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::Result;
use tokio::sync::oneshot;

use crate::listener::state_log::{Bound, Record, State, StateLog};
use crate::listener::{SharedState, Uploader, process_ms};
use walrus::pg::backup::format_pg_lsn;

const TICK: Duration = Duration::from_millis(250);
/// The control poller has not reached the primary for this long => fence.
const PRIMARY_LOST_MS: u64 = 5000;
/// Longer than the hot path's longest wait between status checks (10 s).
const APPLY_WAIT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// The state log has not been read yet.
    Init,
    /// Acks are capped; the next step is a `streaming` record.
    Unstamped,
    /// Our `streaming` record is the latest at this generation.
    Streaming(u64),
    Fenced,
}

pub(crate) struct Stamper {
    log: StateLog,
    uploader: Arc<Uploader>,
    state: Arc<SharedState>,
    run: String,
    /// The local disk recovered its exact position, so `fsyncd_lsn` already bounds
    /// every earlier ack made from it.
    recovered: bool,
    phase: Phase,
    /// Bound on earlier processes' acks and their dr-tail. `None`: unknown.
    inherited: Option<Bound>,
}

impl Stamper {
    pub(crate) fn new(
        log: StateLog,
        uploader: Arc<Uploader>,
        state: Arc<SharedState>,
        run: String,
        recovered: bool,
    ) -> Self {
        Self {
            log,
            uploader,
            state,
            run,
            recovered,
            phase: Phase::Init,
            inherited: Some(Bound::default()),
        }
    }

    pub(crate) async fn run(mut self, mut stop: oneshot::Receiver<()>) {
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    if let Err(e) = self.step(process_ms()).await {
                        tracing::warn!(target = "sync_replica", "state log: {e:#}");
                    }
                }
                _ = &mut stop => break,
            }
        }
        if let Err(e) = self.fence_on_shutdown().await {
            tracing::warn!(
                target = "sync_replica",
                "state log: fence on shutdown: {e:#}"
            );
        }
    }

    /// Read the state log once, so the API answers from an earlier fence from the start.
    pub(crate) async fn load(&mut self) -> Result<()> {
        let latest = self.log.latest().await?;
        self.inherit(latest.as_ref());
        self.phase = Phase::Unstamped;
        Ok(())
    }

    async fn step(&mut self, now: u64) -> Result<()> {
        let seen = self.state.primary_seen_ms.load(Ordering::Acquire);
        let reachable = seen != 0 && now.saturating_sub(seen) < PRIMARY_LOST_MS;
        match self.phase {
            Phase::Init => self.load().await?,
            Phase::Unstamped | Phase::Fenced if reachable => self.stamp_streaming().await?,
            Phase::Streaming(_) if reachable => {
                if self.state.stamp_ceiling.load(Ordering::Acquire) != u64::MAX {
                    self.state.set_stamp_ceiling(u64::MAX);
                }
            }
            Phase::Streaming(generation) => self.fence(generation).await?,
            Phase::Unstamped | Phase::Fenced => {}
        }
        Ok(())
    }

    /// Fold the record we found into what earlier processes may have acked, and
    /// publish it for the API.
    fn inherit(&mut self, latest: Option<&Record>) {
        match latest {
            None => {}
            Some(Record {
                state: State::Fenced(b),
                ..
            }) => {
                self.inherited = Some(max(self.inherited.unwrap_or_default(), *b));
            }
            Some(r) if r.run == self.run => {}
            // A receiver that died while streaming: its own acks are on our disk only
            // if the disk survived; what it inherited is in the record.
            Some(Record {
                state: State::Streaming { inherited },
                ..
            }) => {
                self.inherited = match (self.recovered, self.inherited, *inherited) {
                    (true, Some(a), Some(b)) => Some(max(a, b)),
                    _ => None,
                };
            }
        }
        self.publish();
    }

    fn publish(&self) {
        let inh = self.inherited.unwrap_or_default();
        self.state
            .inherited_frontier
            .store(inh.frontier_lsn, Ordering::Release);
        self.state
            .inherited_delivered
            .store(inh.delivered_lsn, Ordering::Release);
    }

    /// Replace an unknown bound with the primary's flushed position, sampled while our
    /// stream holds the slot: no receiver can ack WAL the primary has not flushed, and
    /// only one can hold the slot. `false` until such a sample exists.
    fn bound_from_primary(&mut self, latest: Option<&Record>) -> bool {
        self.state.bound_wanted.store(true, Ordering::Release);
        let held = self.state.slot_held_ms.load(Ordering::Acquire);
        let asked = self.state.primary_flush_asked_ms.load(Ordering::Acquire);
        if held == 0 || asked <= held {
            return false;
        }
        let flushed = self.state.primary_flush_lsn.load(Ordering::Acquire);
        let dead = match latest {
            Some(Record {
                state: State::Streaming { inherited: Some(b) },
                ..
            }) => *b,
            _ => Bound::default(),
        };
        self.inherited = Some(Bound {
            frontier_lsn: flushed.max(dead.frontier_lsn),
            delivered_lsn: dead.delivered_lsn,
        });
        self.publish();
        self.state.bound_wanted.store(false, Ordering::Release);
        tracing::info!(
            target = "sync_replica",
            "state log: earlier acks bounded by the primary's flush at {}",
            format_pg_lsn(flushed)
        );
        true
    }

    async fn stamp_streaming(&mut self) -> Result<()> {
        let latest = self.log.latest().await?;
        self.inherit(latest.as_ref());
        if self.inherited.is_none() && !self.bound_from_primary(latest.as_ref()) {
            return Ok(()); // acks stay capped until the bound is known
        }
        let generation = latest.map_or(1, |r| r.generation + 1);
        let state = State::Streaming {
            inherited: self.inherited,
        };
        let record = Record {
            generation,
            run: self.run.clone(),
            state,
        };
        if !self.log.create(&record).await? {
            return Ok(()); // someone took the generation; re-read next tick
        }
        self.phase = Phase::Streaming(generation);
        self.state.set_stamp_ceiling(u64::MAX);
        tracing::info!(
            target = "sync_replica",
            "state log: streaming at generation {generation}"
        );
        Ok(())
    }

    async fn fence(&mut self, generation: u64) -> Result<()> {
        let Some(inh) = self.inherited else {
            return Ok(()); // an earlier process's acks are unknown, so a fence would lie
        };
        let ceiling = self.state.fsyncd_lsn.load(Ordering::Acquire);
        let epoch = self.state.set_stamp_ceiling(ceiling);
        let deadline = tokio::time::Instant::now() + APPLY_WAIT;
        while !self.state.stamp_applied(epoch) {
            if tokio::time::Instant::now() >= deadline {
                anyhow::bail!("the receiver has not applied the ack cap; retrying");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // Every ack sent so far was at most `fsyncd_lsn` when sent, and it only grows.
        let local = self.state.fsyncd_lsn.load(Ordering::Acquire);
        let frontier = local.max(inh.frontier_lsn);
        // Below `delivered_lsn` the local disk may be missing WAL an earlier process
        // already put in the dr-tail; never overwrite it with less.
        let delivered = if local > inh.delivered_lsn {
            let from = inh
                .delivered_lsn
                .max(self.state.archived_gate.load(Ordering::Acquire));
            let (_, durable) = self.uploader.upload_tail(from, local).await?;
            durable.max(inh.delivered_lsn)
        } else {
            inh.delivered_lsn
        };
        self.create_fence(generation, frontier, delivered).await
    }

    /// The receiver has stopped, so no ack can pass `fsyncd_lsn` any more.
    async fn fence_on_shutdown(&mut self) -> Result<()> {
        let (Phase::Streaming(generation), Some(inh)) = (self.phase, self.inherited) else {
            return Ok(());
        };
        let frontier = self
            .state
            .fsyncd_lsn
            .load(Ordering::Acquire)
            .max(inh.frontier_lsn);
        self.create_fence(generation, frontier, inh.delivered_lsn)
            .await
    }

    async fn create_fence(&mut self, generation: u64, frontier: u64, delivered: u64) -> Result<()> {
        let latest = self.log.latest().await?;
        let ours = latest.is_some_and(|r| {
            r.generation == generation
                && r.run == self.run
                && matches!(r.state, State::Streaming { .. })
        });
        if !ours {
            tracing::warn!(
                target = "sync_replica",
                "state log: moved past our streaming record; not fencing"
            );
            self.phase = Phase::Unstamped;
            return Ok(());
        }
        let state = State::Fenced(Bound {
            frontier_lsn: frontier,
            delivered_lsn: delivered,
        });
        let record = Record {
            generation: generation + 1,
            run: self.run.clone(),
            state,
        };
        if !self.log.create(&record).await? {
            self.phase = Phase::Unstamped;
            return Ok(());
        }
        self.phase = Phase::Fenced;
        self.inherit(Some(&record));
        tracing::info!(
            target = "sync_replica",
            "state log: fenced at generation {} (frontier {}, delivered {})",
            generation + 1,
            format_pg_lsn(frontier),
            format_pg_lsn(delivered),
        );
        Ok(())
    }
}

fn max(a: Bound, b: Bound) -> Bound {
    Bound {
        frontier_lsn: a.frontier_lsn.max(b.frontier_lsn),
        delivered_lsn: a.delivered_lsn.max(b.delivered_lsn),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::listener::localstore::DiskFs;
    use crate::listener::test_support::CreateIfAbsentFs;
    use walrus::pg::wal::segment::SegmentName;
    use walrus::storage::DynStorage;

    const SEEN: u64 = 1000;
    const LOST: u64 = SEEN + PRIMARY_LOST_MS;

    fn stamper(dir: &std::path::Path, segs: &[u32], recovered: bool) -> (Stamper, StateLog) {
        let (s, log, _) = stamper_with_store(dir, segs, recovered);
        (s, log)
    }

    /// A stamper over a tempdir holding complete 16-byte segments `segs`, plus its store
    /// so a test can make it fail.
    fn stamper_with_store(
        dir: &std::path::Path,
        segs: &[u32],
        recovered: bool,
    ) -> (Stamper, StateLog, Arc<CreateIfAbsentFs>) {
        for n in segs {
            let name = SegmentName {
                timeline: 1,
                log_id: 0,
                seg_no: *n,
            }
            .format();
            std::fs::write(dir.join(name), vec![0u8; 16]).unwrap();
        }
        let fs = Arc::new(CreateIfAbsentFs::new(dir.join("store")));
        let store: DynStorage = fs.clone();
        let uploader = Arc::new(Uploader::new(
            store.clone(),
            walrus::config::Settings::default(),
            DiskFs::new(dir.to_path_buf(), 16),
        ));
        let state = Arc::new(SharedState::default());
        state.set_stamp_ceiling(0);
        state.primary_seen_ms.store(SEEN, Ordering::Release);
        let s = Stamper::new(
            StateLog::new(store.clone()),
            uploader,
            state,
            "me".into(),
            recovered,
        );
        (s, StateLog::new(store), fs)
    }

    /// Stands in for the hot path, which loads the ceiling between status sends.
    fn hot_path(state: Arc<SharedState>) {
        tokio::spawn(async move {
            loop {
                state.load_stamp_ceiling();
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
    }

    fn record(generation: u64, run: &str, state: State) -> Record {
        Record {
            generation,
            run: run.into(),
            state,
        }
    }

    fn bound(frontier_lsn: u64, delivered_lsn: u64) -> Bound {
        Bound {
            frontier_lsn,
            delivered_lsn,
        }
    }

    #[tokio::test]
    async fn streams_while_the_primary_answers_and_fences_once_it_is_lost() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, log) = stamper(dir.path(), &[1, 2, 3], false);
        s.state.fsyncd_lsn.store(56, Ordering::Release);
        hot_path(s.state.clone());
        s.load().await.unwrap();

        s.step(SEEN).await.unwrap();
        let streaming = State::Streaming {
            inherited: Some(Bound::default()),
        };
        assert_eq!(
            log.latest().await.unwrap(),
            Some(record(1, "me", streaming))
        );
        assert_eq!(s.state.stamp_ceiling.load(Ordering::Acquire), u64::MAX);

        s.step(LOST - 1).await.unwrap();
        assert_eq!(
            log.latest().await.unwrap().unwrap().generation,
            1,
            "not lost yet"
        );

        s.step(LOST).await.unwrap();
        let fenced = State::Fenced(bound(56, 56));
        assert_eq!(log.latest().await.unwrap(), Some(record(2, "me", fenced)));
        assert_eq!(s.state.stamp_ceiling.load(Ordering::Acquire), 56);
        assert_eq!(s.state.inherited_frontier.load(Ordering::Acquire), 56);
    }

    #[tokio::test]
    async fn a_primary_that_comes_back_reopens_streaming_and_keeps_the_fence() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, log) = stamper(dir.path(), &[1, 2, 3], false);
        s.state.fsyncd_lsn.store(56, Ordering::Release);
        hot_path(s.state.clone());
        s.load().await.unwrap();
        s.step(SEEN).await.unwrap();
        s.step(LOST).await.unwrap();

        s.state.primary_seen_ms.store(LOST + 500, Ordering::Release);
        s.step(LOST + 500).await.unwrap();
        let streaming = State::Streaming {
            inherited: Some(bound(56, 56)),
        };
        assert_eq!(
            log.latest().await.unwrap(),
            Some(record(3, "me", streaming))
        );
        assert_eq!(s.state.stamp_ceiling.load(Ordering::Acquire), u64::MAX);
    }

    #[tokio::test]
    async fn a_surviving_disk_still_honours_what_a_dead_run_inherited() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, log) = stamper(dir.path(), &[], true);
        s.state.fsyncd_lsn.store(0x30, Ordering::Release);
        assert!(
            log.create(&record(1, "z", State::Fenced(bound(0x500, 0x400))))
                .await
                .unwrap()
        );
        let dead = State::Streaming {
            inherited: Some(bound(0x500, 0x400)),
        };
        assert!(log.create(&record(2, "a", dead)).await.unwrap());
        hot_path(s.state.clone());
        s.load().await.unwrap();
        assert_eq!(s.state.inherited_frontier.load(Ordering::Acquire), 0x500);

        s.step(SEEN).await.unwrap();
        s.step(LOST).await.unwrap();
        let fenced = State::Fenced(bound(0x500, 0x400));
        assert_eq!(log.latest().await.unwrap(), Some(record(4, "me", fenced)));
    }

    #[tokio::test]
    async fn does_not_fence_once_the_log_has_moved_past_our_streaming() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, log) = stamper(dir.path(), &[], false);
        hot_path(s.state.clone());
        s.load().await.unwrap();
        s.step(SEEN).await.unwrap();
        let other = record(2, "other", State::Fenced(bound(0x10, 0)));
        assert!(log.create(&other).await.unwrap());

        s.step(LOST).await.unwrap();
        assert_eq!(log.latest().await.unwrap(), Some(other));
        assert_eq!(s.phase, Phase::Unstamped);
    }

    #[tokio::test]
    async fn shutdown_fences_at_the_final_frontier_without_uploading() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, log) = stamper(dir.path(), &[1, 2], false);
        s.load().await.unwrap();
        s.step(SEEN).await.unwrap();
        s.state.fsyncd_lsn.store(40, Ordering::Release);

        s.fence_on_shutdown().await.unwrap();
        let fenced = State::Fenced(bound(40, 0));
        assert_eq!(log.latest().await.unwrap(), Some(record(2, "me", fenced)));
    }

    #[tokio::test]
    async fn the_cap_is_lifted_when_the_primary_returns_after_a_failed_fence() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, log, fs) = stamper_with_store(dir.path(), &[], false);
        hot_path(s.state.clone());
        s.load().await.unwrap();
        s.step(SEEN).await.unwrap();

        fs.fail_creates.store(true, Ordering::Release);
        assert!(
            s.step(LOST).await.is_err(),
            "the fenced record could not be written"
        );
        assert_eq!(
            s.state.stamp_ceiling.load(Ordering::Acquire),
            0,
            "acks stay capped"
        );
        assert_eq!(s.phase, Phase::Streaming(1));

        fs.fail_creates.store(false, Ordering::Release);
        s.state.primary_seen_ms.store(LOST + 100, Ordering::Release);
        s.step(LOST + 100).await.unwrap();
        assert_eq!(s.state.stamp_ceiling.load(Ordering::Acquire), u64::MAX);
        assert_eq!(log.latest().await.unwrap().unwrap().generation, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn no_fence_until_the_receiver_has_applied_the_cap() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, log) = stamper(dir.path(), &[], false);
        s.state.fsyncd_lsn.store(0x30, Ordering::Release);
        s.load().await.unwrap();
        s.step(SEEN).await.unwrap();

        assert!(s.step(LOST).await.is_err(), "nothing loaded the cap");
        assert_eq!(s.state.stamp_ceiling.load(Ordering::Acquire), 0x30);
        assert_eq!(
            log.latest().await.unwrap().unwrap().generation,
            1,
            "no fence"
        );

        hot_path(s.state.clone());
        s.step(LOST).await.unwrap();
        let fenced = State::Fenced(bound(0x30, 0));
        assert_eq!(log.latest().await.unwrap(), Some(record(2, "me", fenced)));
    }

    #[tokio::test]
    async fn a_failed_dr_tail_upload_fences_with_only_what_was_delivered() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, log, fs) = stamper_with_store(dir.path(), &[1, 2, 3], false);
        s.state.fsyncd_lsn.store(56, Ordering::Release);
        hot_path(s.state.clone());
        s.load().await.unwrap();
        s.step(SEEN).await.unwrap();

        fs.fail_puts.store(true, Ordering::Release);
        s.step(LOST).await.unwrap();
        let fenced = State::Fenced(bound(56, 0));
        assert_eq!(log.latest().await.unwrap(), Some(record(2, "me", fenced)));
    }

    #[tokio::test]
    async fn nothing_is_written_before_the_primary_has_answered_once() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, log) = stamper(dir.path(), &[], false);
        s.state.primary_seen_ms.store(0, Ordering::Release);
        s.load().await.unwrap();

        s.step(SEEN).await.unwrap();
        assert_eq!(log.latest().await.unwrap(), None);
        assert_eq!(s.state.stamp_ceiling.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn acks_stay_capped_when_the_streaming_record_cannot_be_written() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, log, fs) = stamper_with_store(dir.path(), &[], false);
        s.load().await.unwrap();

        fs.fail_creates.store(true, Ordering::Release);
        assert!(s.step(SEEN).await.is_err());
        assert_eq!(s.state.stamp_ceiling.load(Ordering::Acquire), 0);
        assert_eq!(s.phase, Phase::Unstamped);

        fs.fail_creates.store(false, Ordering::Release);
        s.step(SEEN).await.unwrap();
        assert_eq!(s.state.stamp_ceiling.load(Ordering::Acquire), u64::MAX);
        assert_eq!(log.latest().await.unwrap().unwrap().generation, 1);
    }

    #[tokio::test]
    async fn a_fenced_receiver_stays_fenced_while_the_primary_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, log) = stamper(dir.path(), &[], false);
        hot_path(s.state.clone());
        s.load().await.unwrap();
        s.step(SEEN).await.unwrap();
        s.step(LOST).await.unwrap();

        s.step(LOST + 10_000).await.unwrap();
        assert_eq!(log.latest().await.unwrap().unwrap().generation, 2);
        assert_eq!(s.phase, Phase::Fenced);
    }

    #[tokio::test]
    async fn shutdown_writes_nothing_unless_we_are_streaming_with_a_known_bound() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, log) = stamper(dir.path(), &[], false);
        s.load().await.unwrap();
        s.fence_on_shutdown().await.unwrap();
        assert_eq!(log.latest().await.unwrap(), None, "never streamed");

        let dir = tempfile::tempdir().unwrap();
        let (mut s, log) = stamper(dir.path(), &[], false);
        let dead = State::Streaming { inherited: None };
        assert!(log.create(&record(1, "dead", dead)).await.unwrap());
        s.load().await.unwrap();
        s.step(SEEN).await.unwrap();
        s.fence_on_shutdown().await.unwrap();
        assert_eq!(
            log.latest().await.unwrap().unwrap().generation,
            1,
            "unknown bound"
        );
    }

    #[tokio::test]
    async fn the_loop_reads_the_log_when_startup_did_not() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, log) = stamper(dir.path(), &[], false);
        assert!(
            log.create(&record(1, "z", State::Fenced(bound(0x500, 0x400))))
                .await
                .unwrap()
        );

        s.step(SEEN).await.unwrap();
        assert_eq!(s.phase, Phase::Unstamped);
        assert_eq!(s.state.inherited_frontier.load(Ordering::Acquire), 0x500);
    }

    #[tokio::test]
    async fn the_loop_streams_and_fences_on_stop() {
        let dir = tempfile::tempdir().unwrap();
        let (s, log) = stamper(dir.path(), &[], false);
        s.state
            .primary_seen_ms
            .store(process_ms(), Ordering::Release);
        s.state.fsyncd_lsn.store(0x20, Ordering::Release);
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(s.run(stopped));

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while log.latest().await.unwrap().is_none() {
            assert!(tokio::time::Instant::now() < deadline, "never streamed");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        stop.send(()).unwrap();
        task.await.unwrap();
        let fenced = State::Fenced(bound(0x20, 0));
        assert_eq!(log.latest().await.unwrap(), Some(record(2, "me", fenced)));
    }

    #[tokio::test]
    async fn a_writer_that_lands_first_wins_the_streaming_generation() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, log, fs) = stamper_with_store(dir.path(), &[], false);
        s.load().await.unwrap();
        let other = record(1, "other", State::Streaming { inherited: None });
        assert!(log.create(&other).await.unwrap());
        *fs.hidden.lock().unwrap() = Some("listener-state/00000000000000000001.json".into());

        s.step(SEEN).await.unwrap();
        assert_eq!(s.phase, Phase::Unstamped);
        assert_eq!(
            s.state.stamp_ceiling.load(Ordering::Acquire),
            0,
            "still capped"
        );
    }

    #[tokio::test]
    async fn a_writer_that_lands_first_wins_the_fence_generation() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, log, fs) = stamper_with_store(dir.path(), &[], false);
        hot_path(s.state.clone());
        s.load().await.unwrap();
        s.step(SEEN).await.unwrap();
        let other = record(2, "other", State::Streaming { inherited: None });
        assert!(log.create(&other).await.unwrap());
        *fs.hidden.lock().unwrap() = Some("listener-state/00000000000000000002.json".into());

        s.step(LOST).await.unwrap();
        assert_eq!(s.phase, Phase::Unstamped);
        *fs.hidden.lock().unwrap() = None;
        assert_eq!(
            log.latest().await.unwrap(),
            Some(other),
            "ours was not written"
        );
    }

    /// A sample of the primary's flushed position, sent `asked_ms` after start.
    fn sample(state: &SharedState, held_ms: u64, asked_ms: u64, lsn: u64) {
        state.slot_held_ms.store(held_ms, Ordering::Release);
        state.record_primary_flush(lsn, asked_ms);
    }

    #[tokio::test]
    async fn an_unknown_bound_keeps_acks_capped_until_the_primary_is_sampled() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, log) = stamper(dir.path(), &[], false);
        let dead = State::Streaming { inherited: None };
        assert!(log.create(&record(1, "dead", dead.clone())).await.unwrap());
        hot_path(s.state.clone());
        s.load().await.unwrap();

        s.step(SEEN).await.unwrap();
        assert!(s.state.bound_wanted.load(Ordering::Acquire));
        assert_eq!(log.latest().await.unwrap(), Some(record(1, "dead", dead)));
        assert_eq!(s.state.stamp_ceiling.load(Ordering::Acquire), 0);

        sample(&s.state, 900, 950, 0x900);
        s.step(SEEN).await.unwrap();
        let ours = State::Streaming {
            inherited: Some(bound(0x900, 0)),
        };
        assert_eq!(log.latest().await.unwrap(), Some(record(2, "me", ours)));
        assert!(!s.state.bound_wanted.load(Ordering::Acquire));
        assert_eq!(s.state.inherited_frontier.load(Ordering::Acquire), 0x900);

        s.step(LOST).await.unwrap();
        let fenced = State::Fenced(bound(0x900, 0));
        assert_eq!(log.latest().await.unwrap(), Some(record(3, "me", fenced)));
    }

    #[tokio::test]
    async fn a_sample_sent_before_we_held_the_slot_is_not_a_bound() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, log) = stamper(dir.path(), &[], false);
        let dead = State::Streaming { inherited: None };
        assert!(log.create(&record(1, "dead", dead)).await.unwrap());
        s.load().await.unwrap();

        sample(&s.state, 900, 900, 0x900);
        s.step(SEEN).await.unwrap();
        sample(&s.state, 0, 950, 0x900);
        s.step(SEEN).await.unwrap();
        assert_eq!(log.latest().await.unwrap().unwrap().generation, 1);
        assert_eq!(s.phase, Phase::Unstamped);
    }

    #[tokio::test]
    async fn the_primary_bound_keeps_what_the_dead_run_inherited() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, log) = stamper(dir.path(), &[], false);
        let dead = State::Streaming {
            inherited: Some(bound(0x500, 0x400)),
        };
        assert!(log.create(&record(1, "dead", dead)).await.unwrap());
        s.load().await.unwrap();

        sample(&s.state, 900, 950, 0x300);
        s.step(SEEN).await.unwrap();
        let ours = State::Streaming {
            inherited: Some(bound(0x500, 0x400)),
        };
        assert_eq!(log.latest().await.unwrap(), Some(record(2, "me", ours)));
    }
}
