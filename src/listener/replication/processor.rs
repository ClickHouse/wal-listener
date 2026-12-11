//! The processor streams Postgres WAL as a synchronous standby: recv a WAL frame
//! → write it to the local segment file → `fdatasync` → ack the flushed LSN.
//!
//! Operates in 2 modes (controlled by control loop):
//! - Regular (batch) mode - Buffer the batch window of WAL for a single fsync,
//!   reports flushed LSN after fsync (up to one window of additional delay)
//! - Sole quorum acker, fsync every block keeping flushed LSN advance
//!   without delay for fast primary commit. The admin API can force batching
//!   here too, so a busy tenant can't take a shared disk's IOPS.
//!
//! Runs in a fully synchronous loop to minimize dispatching overhead.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::Result;

use super::{STATUS_UPDATE_INTERVAL, SyncReplicationConn, WalEvent, WalRecv};
use crate::listener::SharedState;
use crate::listener::localstore::SyncSegmentWriter;
use walrus::pg::backup::format_pg_lsn;
use walrus::pg::replication::conn::PgConfig;

/// Backoff between reconnect attempts while a primary is unreachable.
const RECONNECT_BACKOFF: Duration = Duration::from_secs(2);

/// Poll for the stamper to remove an old stamp, for up to `UNSTAMP_WAIT`.
const UNSTAMP_POLL: Duration = Duration::from_millis(25);
const UNSTAMP_WAIT: Duration = Duration::from_secs(2);

/// How long to wait for more frames before the fsync, or `None` to fsync now.
fn batch_window(state: &SharedState) -> Option<Duration> {
    let b = state.batching();
    let ms = if !state.sole_acker.load(Ordering::Relaxed) {
        b.window_ms
    } else if b.force_sole_acker {
        b.sole_acker_window_ms
    } else {
        return None;
    };
    Some(Duration::from_millis(ms.into()))
}

/// Round an LSN down to its segment boundary.
fn align(lsn: u64, seg_size: u64) -> u64 {
    lsn - (lsn % seg_size)
}

/// How far behind the primary the stream may resume before it skips forward instead of
/// backfilling.
const CATCHUP_CAP_SEGMENTS: u64 = 16;

/// Where the stream resumes, and how much WAL the catch-up cap skipped to get there.
fn stream_start_lsn(
    recovery_lsn: Option<u64>,
    fsyncd_lsn: u64,
    archived_lsn: u64,
    primary_lsn: Option<u64>,
    seg_size: u64,
) -> Option<(u64, u64)> {
    let Some(resume) = recovery_lsn else {
        return primary_lsn.map(|p| (align(p, seg_size), 0));
    };
    let floor = align(
        resume.max(align(fsyncd_lsn, seg_size)).max(archived_lsn),
        seg_size,
    );
    let cap = primary_lsn.map_or(0, |p| {
        align(p.saturating_sub(CATCHUP_CAP_SEGMENTS * seg_size), seg_size)
    });
    Some(if cap > floor {
        (cap, cap - floor)
    } else {
        (floor, 0)
    })
}

/// Hot-path batch instrumentation: the recent (windowed) frames coalesced per
/// fsync, logged every `BATCH_STATS_EVERY` fsyncs so ops can confirm the 2-acker
/// window is coalescing (≈1.0 in sole-acker, several in 2-acker).
static BATCH_FSYNCS: AtomicU64 = AtomicU64::new(0);
static BATCH_FRAMES: AtomicU64 = AtomicU64::new(0);
static BATCH_LOG_FSYNCS: AtomicU64 = AtomicU64::new(0);
static BATCH_LOG_FRAMES: AtomicU64 = AtomicU64::new(0);
const BATCH_STATS_EVERY: u64 = 32768;

fn record_batch_stats(frames: u64, sole_acker: bool, window_ms: u64) {
    let tf = BATCH_FRAMES.fetch_add(frames, Ordering::Relaxed) + frames;
    let tb = BATCH_FSYNCS.fetch_add(1, Ordering::Relaxed) + 1;
    if tb.is_multiple_of(BATCH_STATS_EVERY) {
        let lf = BATCH_LOG_FRAMES.swap(tf, Ordering::Relaxed);
        let lb = BATCH_LOG_FSYNCS.swap(tb, Ordering::Relaxed);
        tracing::info!(
            target = "wal_receive",
            "batch_stats recent_frames_per_fsync={:.2} sole_acker={sole_acker} window_ms={window_ms}",
            (tf - lf) as f64 / (tb - lb).max(1) as f64,
        );
    }
}

/// Outcome of one streaming session (one primary connection).
enum SessionEnd {
    Shutdown,
    Retarget,
}

pub(crate) struct WalProcessor {
    /// Local directory that holds retained + partial WAL segments and history files
    archive_dir: PathBuf,
    /// The primary connection parameters; mutated on re-target (primary failover)
    cfg: PgConfig,
    /// Physical replication slot name
    slot_name: String,
    /// WAL segment size
    seg_size: u64,
    /// The lock-free variables shared with the control loop
    shared_state: Arc<SharedState>,
    /// SIGINT/SIGTERM flag to terminate the hot loop
    shutdown: Arc<AtomicBool>,
    /// `SharedState::target_primary_epoch` this loop has applied to `cfg`.
    applied_target_epoch: AtomicU64,
    tcp_user_timeout: Duration,
    stamp_delay: Duration,
    /// The name the primary's server cert must carry; kept across re-targets.
    server_name: Option<String>,
}

/// Settings fixed at startup. The primary's `PgConfig` stays apart: re-target changes it.
pub(crate) struct ProcessorConfig {
    pub archive_dir: PathBuf,
    pub slot_name: String,
    pub seg_size: u64,
    pub tcp_user_timeout: Duration,
    pub stamp_delay: Duration,
    /// `WAL_LISTENER_PRIMARY_SERVER_NAME`: verified in place of the dial host.
    pub server_name: Option<String>,
}

impl WalProcessor {
    pub(crate) fn new(
        config: ProcessorConfig,
        cfg: PgConfig,
        shared_state: Arc<SharedState>,
        shutdown: Arc<AtomicBool>,
    ) -> Self {
        let ProcessorConfig {
            archive_dir,
            slot_name,
            seg_size,
            tcp_user_timeout,
            stamp_delay,
            server_name,
        } = config;
        let applied_target_epoch =
            AtomicU64::new(shared_state.target_primary_epoch.load(Ordering::Acquire));
        Self {
            archive_dir,
            cfg,
            slot_name,
            seg_size,
            shared_state,
            shutdown,
            applied_target_epoch,
            tcp_user_timeout,
            stamp_delay,
            server_name,
        }
    }

    /// `recovery_lsn` is last fsynced LSN as known from the local file system
    /// at the recovery time.
    pub(crate) fn run(mut self, recovery_lsn: Option<u64>) -> Result<()> {
        let mut recovery_lsn = recovery_lsn.map(|r| align(r, self.seg_size));
        let mut writer = SyncSegmentWriter::new(
            1,
            self.archive_dir.clone(),
            self.seg_size,
            recovery_lsn.unwrap_or(0),
        )?;

        let mut last_timeline: Option<u32> = None;
        let mut stamp_needed = false;
        let mut session_lost_at = Instant::now();
        // Main receiver loop. Re-connect on disconnections or re-target
        // and invoke a single session loop
        'session: loop {
            if self.shutdown_requested() {
                break 'session;
            }

            // 1. Apply a pending re-target (failover) to the connect params.
            if self.target_changed() {
                let epoch = self
                    .shared_state
                    .target_primary_epoch
                    .load(Ordering::Acquire);
                let rt = self.shared_state.target_primary.lock().unwrap().clone();
                tracing::info!(
                    target = "wal_receive",
                    "re-targeting primary to {}:{}",
                    rt.host,
                    rt.port
                );
                self.cfg.host = rt.host;
                self.cfg.port = rt.port;
                self.applied_target_epoch.store(epoch, Ordering::Release);
                stamp_needed = false; // a new primary: nothing of its to stamp yet
                // Drop the old primary's pending stamp.
                let persisted = self
                    .shared_state
                    .persisted_stamp_frontier
                    .load(Ordering::SeqCst);
                self.shared_state
                    .requested_stamp_frontier
                    .store(persisted, Ordering::SeqCst);
            }

            // 2. Connect + ensure the slot; retry with backoff while unreachable.
            let mut conn = match self.connect() {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(
                        target = "wal_receive",
                        "connect to {}:{} failed: {e:#}; retrying",
                        self.cfg.host,
                        self.cfg.port
                    );
                    // No session, so no ack can pass what this stamp records.
                    if stamp_needed && session_lost_at.elapsed() >= self.stamp_delay {
                        let timeline = last_timeline.unwrap_or_default();
                        self.shared_state
                            .stamp_timeline
                            .store(timeline, Ordering::SeqCst);
                        let frontier = self.shared_state.fsyncd_lsn.load(Ordering::Acquire);
                        self.shared_state
                            .requested_stamp_frontier
                            .store(frontier, Ordering::SeqCst);
                        self.shared_state.stamp_request_changed.notify_one();
                        stamp_needed = false;
                    }
                    self.sleep_interruptible(RECONNECT_BACKOFF);
                    continue 'session;
                }
            };

            // 3. Resolve where to stream from: our own durable position wins whenever
            //    we have one. Only a receiver holding nothing asks the primary, once —
            //    the answer is kept so a reconnect resumes from it, skipping nothing.
            let fsyncd_lsn = self.shared_state.fsyncd_lsn.load(Ordering::Acquire);
            let archived_lsn = self.shared_state.archived_gate.load(Ordering::Acquire);
            let primary_lsn = match conn.current_wal_position() {
                Ok(p) => Some(p),
                Err(e) => {
                    tracing::warn!(
                        target = "wal_receive",
                        "read current WAL position from {}:{} failed: {e:#}",
                        self.cfg.host,
                        self.cfg.port
                    );
                    None
                }
            };
            let Some((start, skipped)) = stream_start_lsn(
                recovery_lsn,
                fsyncd_lsn,
                archived_lsn,
                primary_lsn,
                self.seg_size,
            ) else {
                self.sleep_interruptible(RECONNECT_BACKOFF);
                continue 'session;
            };
            if skipped > 0 {
                tracing::warn!(
                    target = "wal_receive",
                    "catch-up cap: skipping {skipped} bytes of un-archived WAL ({} -> {}) to stay within {CATCHUP_CAP_SEGMENTS} segments of the primary",
                    format_pg_lsn(start - skipped),
                    format_pg_lsn(start),
                );
            }
            recovery_lsn = Some(start);

            // 4. Resolve the stream timeline covering that position
            let mut timeline = match conn.identify_timeline(start) {
                Ok(t) => t,
                Err(e) => {
                    tracing::warn!(
                        target = "wal_receive",
                        "identify timeline on {}:{} failed: {e:#}; retrying",
                        self.cfg.host,
                        self.cfg.port
                    );
                    self.sleep_interruptible(RECONNECT_BACKOFF);
                    continue 'session;
                }
            };

            // A gate carried over from a previous timeline reads too high on the new
            // one, and too high makes the resume floor skip un-archived WAL. Drop it
            // and let the live values refill it.
            if last_timeline.replace(timeline) != Some(timeline) {
                self.shared_state.archived_gate.store(0, Ordering::Release);
            }

            // 5. Remove the stamp and wait for it to be removed before acking.
            self.shared_state
                .requested_stamp_frontier
                .store(0, Ordering::SeqCst);
            self.shared_state.stamp_request_changed.notify_one();
            let deadline = Instant::now() + UNSTAMP_WAIT;
            while self
                .shared_state
                .persisted_stamp_frontier
                .load(Ordering::SeqCst)
                != 0
            {
                if Instant::now() >= deadline || self.shutdown_requested() || self.target_changed()
                {
                    continue 'session;
                }
                self.sleep_interruptible(UNSTAMP_POLL);
            }
            stamp_needed = false;

            self.shared_state.set_stream_start();

            // 6. Re-point the writer to the new timeline
            let mut next_start = start;
            writer.reset_for_timeline(timeline, next_start);
            tracing::info!(
                target = "wal_receive",
                "streaming from {}:{} timeline {timeline} at {}",
                self.cfg.host,
                self.cfg.port,
                format_pg_lsn(next_start),
            );

            // 7. Stream until the session ends, then loop to reconnect.
            match self.run_session(&mut conn, &mut writer, &mut timeline, &mut next_start) {
                Ok(SessionEnd::Shutdown) => break 'session,
                Ok(SessionEnd::Retarget) => {
                    tracing::info!(target = "wal_receive", "connect: re-target requested")
                }
                Err(e) => {
                    stamp_needed = true;
                    session_lost_at = Instant::now();
                    tracing::warn!(
                        target = "wal_receive",
                        "stream session ended: {e:#}; reconnecting"
                    )
                }
            }

            // 8. Retain the in-flight partial.
            writer.finalize_partial(&self.shared_state.fsyncd_lsn)?;
        }

        // Graceful shutdown: flush the tail.
        writer.finalize_partial(&self.shared_state.fsyncd_lsn)?;
        Ok(())
    }

    /// Whether `/v1/connect` has published a target newer than the one in `cfg`.
    /// An atomic load, so the recv tick and the backoff sleep can check it without
    /// taking the target lock.
    fn target_changed(&self) -> bool {
        self.shared_state
            .target_primary_epoch
            .load(Ordering::Acquire)
            != self.applied_target_epoch.load(Ordering::Acquire)
    }

    /// Open the replication connection and ensure the slot exists.
    fn connect(&self) -> Result<SyncReplicationConn> {
        tracing::info!(
            target = "wal_receive",
            "connecting to {}:{} as {} (db={})",
            self.cfg.host,
            self.cfg.port,
            self.cfg.user,
            self.cfg.database
        );
        let mut conn = SyncReplicationConn::connect(
            &self.cfg,
            self.server_name.as_deref(),
            STATUS_UPDATE_INTERVAL,
            self.tcp_user_timeout,
            self.shared_state.clone(),
        )?;
        conn.create_physical_replication_slot(&self.slot_name)?;
        Ok(conn)
    }

    /// Stream one primary connection across timeline switches until the stream
    /// breaks, a re-target is requested, or shutdown.
    fn run_session(
        &self,
        conn: &mut SyncReplicationConn,
        writer: &mut SyncSegmentWriter,
        timeline: &mut u32,
        next_start: &mut u64,
    ) -> Result<SessionEnd> {
        conn.start_replication(Some(self.slot_name.as_str()), *next_start, *timeline)?;

        let mut pending_event: Option<WalRecv> = None;
        loop {
            let (write, flush) = self.status_lsns(writer);
            let event = match pending_event.take() {
                // Process already pending event from the previous iteration
                Some(ev) => ev,

                // Wait for the next event from the transport, pass write and flush
                // LSN to report to the transport
                None => conn.recv_wal(write, flush, None)?,
            };

            match event {
                WalRecv::Timeout => {
                    // Stream quiet (recv_wal already ticked the keepalive if due):
                    // poll signals.
                    if self.shutdown_requested() {
                        tracing::info!(target = "wal_receive", "shutdown signal received");
                        return Ok(SessionEnd::Shutdown);
                    }
                    if self.target_changed() {
                        tracing::info!(target = "wal_receive", "re-target pending; ending session");
                        return Ok(SessionEnd::Retarget);
                    }
                }
                WalRecv::Event(WalEvent::TimelineSwitch) => {
                    // Server closed CopyOut: finalize + retain the partial, advance
                    // the timeline, re-point the writer, and restart the stream.
                    tracing::info!(
                        target = "wal_receive",
                        "server closed CopyOut (timeline switch)"
                    );
                    conn.end_copy()?;
                    let restart = writer
                        .finalize_partial(&self.shared_state.fsyncd_lsn)?
                        .unwrap_or_else(|| writer.write_position());
                    *timeline += 1;
                    *next_start = align(restart, self.seg_size);
                    writer.reset_for_timeline(*timeline, *next_start);
                    tracing::info!(
                        target = "wal_receive",
                        "switched to timeline {}, restarting at {}",
                        *timeline,
                        format_pg_lsn(*next_start),
                    );
                    // Re-open the stream on the new timeline and keep receiving.
                    conn.start_replication(Some(self.slot_name.as_str()), *next_start, *timeline)?;
                }
                WalRecv::Event(WalEvent::Wal { start_lsn, data }) => {
                    // Write the first received frame
                    writer.write(start_lsn, &data)?;
                    let mut frames = 1u64;

                    // Accumulate the rest of the batch, saving the last event from
                    // the stream for the next outer loop iteration.
                    pending_event =
                        Some(self.process_batch(conn, writer, write, flush, &mut frames)?);

                    // Fsync batch and report receive/flush LSN
                    writer.sync(&self.shared_state.fsyncd_lsn)?;
                    // Plain stores: this loop is the only writer, and the totals include
                    // the segment rotations inside write().
                    let st = &self.shared_state;
                    st.fsyncs_total.store(writer.fsyncs, Ordering::Relaxed);
                    st.fsync_us_total.store(writer.fsync_us, Ordering::Relaxed);
                    let (write, flush) = self.status_lsns(writer);
                    conn.report_durable(write, flush)?;

                    // Report the batch into the frames-per-fsync instrumentation.
                    record_batch_stats(
                        frames,
                        self.shared_state.sole_acker.load(Ordering::Relaxed),
                        batch_window(&self.shared_state).map_or(0, |w| w.as_millis() as u64),
                    );
                }
            }
        }
    }

    /// Accumulate a group-fsync batch:
    /// - drain everything already buffered
    /// - wait up to the batch window, unless the sole acker isn't batching
    ///
    /// Returns the event that ended accumulation
    fn process_batch(
        &self,
        conn: &mut SyncReplicationConn,
        writer: &mut SyncSegmentWriter,
        write: u64,
        flush: u64,
        frames: &mut u64,
    ) -> Result<WalRecv> {
        // Drain everything already buffered from the last read (both modes). A
        // CopyDone here ends the batch immediately — the caller re-dispatches it.
        while let Some(ev) = conn.recv_buffered_wal(write, flush)? {
            match ev {
                WalEvent::Wal { start_lsn, data } => {
                    writer.write(start_lsn, &data)?;
                    *frames += 1;
                }
                WalEvent::TimelineSwitch => return Ok(WalRecv::Event(WalEvent::TimelineSwitch)),
            }
        }

        // Sole-acker: every commit blocks on our ack, so we fsync per frame unless
        // batching is forced. Report "no more frames" so the caller flushes now.
        let Some(window) = batch_window(&self.shared_state) else {
            return Ok(WalRecv::Timeout);
        };

        // Batch mode
        let deadline = Instant::now() + window;
        // Also bound the read itself: after poll() wakes on part of a TLS record,
        // rustls blocks until the rest arrives.
        conn.set_read_timeout(window)?;
        let buffer_result = loop {
            if Instant::now() >= deadline {
                break WalRecv::Timeout;
            }
            match conn.recv_wal(write, flush, Some(deadline))? {
                WalRecv::Event(WalEvent::Wal { start_lsn, data }) => {
                    writer.write(start_lsn, &data)?;
                    *frames += 1;
                }
                ev => break ev,
            }
        };
        conn.set_read_timeout(STATUS_UPDATE_INTERVAL)?;
        Ok(buffer_result)
    }

    /// The `(write, flush)` LSNs to report in a standby status update. `flush` is the
    /// fsync'd durable frontier, capped by the backpressure set by the disk manager.
    fn status_lsns(&self, writer: &SyncSegmentWriter) -> (u64, u64) {
        let write = writer.write_position();
        let flush = self
            .shared_state
            .fsyncd_lsn
            .load(Ordering::Acquire)
            .min(self.shared_state.ack_ceiling.load(Ordering::Relaxed))
            .min(write);
        (write, flush)
    }

    /// Sleep up to `dur`, waking early on shutdown or a pending re-target.
    fn sleep_interruptible(&self, duration: Duration) {
        let deadline = Instant::now() + duration;
        while Instant::now() < deadline {
            if self.shutdown_requested() || self.target_changed() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50).min(deadline - Instant::now()));
        }
    }

    /// Whether a SIGINT/SIGTERM has been observed.
    fn shutdown_requested(&self) -> bool {
        self.shutdown.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEG: u64 = 16;
    const CAP: u64 = CATCHUP_CAP_SEGMENTS * SEG;

    #[test]
    fn the_sole_acker_batches_only_when_forced() {
        let st = SharedState::default();
        st.update_batching(|b| b.sole_acker_window_ms = 10);
        assert_eq!(batch_window(&st), Some(Duration::from_millis(2)));

        st.sole_acker.store(true, Ordering::Relaxed);
        assert_eq!(batch_window(&st), None);

        st.update_batching(|b| b.force_sole_acker = true);
        assert_eq!(batch_window(&st), Some(Duration::from_millis(10)));
    }

    /// Both loops follow the target by comparing epochs rather than consuming a
    /// one-shot slot -- a slot would leave whichever loop read second on the old host.
    #[test]
    fn a_new_target_is_visible_until_this_loop_applies_it() {
        let shared_state = Arc::new(SharedState::default());
        let p = processor_for(shared_state.clone());
        assert!(!p.target_changed(), "nothing published yet");

        *shared_state.target_primary.lock().unwrap() = crate::listener::TargetPrimary {
            host: "promoted".into(),
            port: 5433,
        };
        shared_state
            .target_primary_epoch
            .fetch_add(1, Ordering::AcqRel);
        assert!(p.target_changed(), "published but not yet applied");

        // Reading it does not clear it; only recording the epoch does, which is what
        // lets the other loop still see it.
        assert!(p.target_changed());
        p.applied_target_epoch.store(
            shared_state.target_primary_epoch.load(Ordering::Acquire),
            Ordering::Release,
        );
        assert!(!p.target_changed());
    }

    #[test]
    fn stream_start_cold_start_uses_the_primary_tip() {
        assert_eq!(
            stream_start_lsn(None, 0, 0, Some(1000), SEG),
            Some((992, 0))
        );
        assert_eq!(
            stream_start_lsn(None, 0, 0, None, SEG),
            None,
            "a cold start has nothing of its own; without a tip it must retry"
        );
    }

    #[test]
    fn stream_start_never_refetches_below_the_archived_gate() {
        // Local position 256, but the primary archived through 512: everything under
        // the gate is in S3, so re-streaming it would hold it briefly and prune it.
        assert_eq!(
            stream_start_lsn(Some(256), 0, 512, Some(600), SEG),
            Some((512, 0))
        );
        // ...and a gate behind us never drags the stream backwards.
        assert_eq!(
            stream_start_lsn(Some(512), 0, 256, Some(600), SEG),
            Some((512, 0))
        );
    }

    #[test]
    fn stream_start_caps_how_far_behind_the_primary_it_resumes() {
        // Holding nothing useful while the primary is at 4096: backfilling all of it
        // would keep the receiver unable to ack current commits for the whole catch-up.
        let (start, skipped) = stream_start_lsn(Some(0), 0, 0, Some(4096), SEG).unwrap();
        assert_eq!(start, 4096 - CAP);
        assert_eq!(
            skipped,
            4096 - CAP,
            "the skipped range is reported, not silent"
        );
    }

    #[test]
    fn stream_start_cap_never_pulls_a_current_receiver_backwards() {
        // Already at the tip: the cap floor is below us and must not apply.
        assert_eq!(
            stream_start_lsn(Some(4096), 0, 0, Some(4096), SEG),
            Some((4096, 0))
        );
        // Within the cap window: backfill the remainder rather than skipping it.
        assert_eq!(
            stream_start_lsn(Some(4096 - SEG), 0, 0, Some(4096), SEG),
            Some((4096 - SEG, 0))
        );
    }

    #[test]
    fn stream_start_falls_back_to_the_local_floor_without_a_tip() {
        // The tip read failed: keep streaming from what we hold rather than stalling.
        assert_eq!(stream_start_lsn(Some(512), 0, 0, None, SEG), Some((512, 0)));
        // The fsync frontier still raises the floor, aligned down to its segment.
        assert_eq!(
            stream_start_lsn(Some(256), 600, 0, None, SEG),
            Some((592, 0))
        );
    }

    /// A minimal processor for exercising `self`-only helpers like `status_lsns`;
    /// the connection params are dummies (nothing here connects).
    fn processor_for(shared_state: Arc<SharedState>) -> WalProcessor {
        use walrus::pg::replication::tls::{SslMode, TlsParams};
        WalProcessor {
            archive_dir: PathBuf::from("."),
            cfg: PgConfig {
                host: "localhost".into(),
                port: 5432,
                user: "u".into(),
                password: None,
                database: "d".into(),
                application_name: "walrus".into(),
                sslmode: SslMode::Disable,
                tls: TlsParams::default(),
            },
            slot_name: "test".into(),
            seg_size: 16,
            shared_state,
            shutdown: Arc::new(AtomicBool::new(false)),
            applied_target_epoch: AtomicU64::new(0),
            tcp_user_timeout: Duration::from_secs(15),
            stamp_delay: Duration::from_secs(30),
            server_name: None,
        }
    }

    #[test]
    fn status_lsns_caps_flush_at_ceiling_and_write() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = SyncSegmentWriter::new(1, dir.path().to_path_buf(), 16, 0).unwrap();
        w.write(0, &[0xAB; 8]).unwrap(); // received/write position = 8
        let shared_state = Arc::new(SharedState::default());
        shared_state.fsyncd_lsn.store(6, Ordering::Release);
        let r = processor_for(shared_state.clone());

        // no ceiling: flush = min(fsyncd=6, MAX, write=8) = 6
        let (write, flush) = r.status_lsns(&w);
        assert_eq!(write, 8);
        assert_eq!(flush, 6, "flush follows the durable frontier");

        // back-pressure ceiling below the frontier pins the reported flush
        shared_state.ack_ceiling.store(4, Ordering::Release);
        assert_eq!(r.status_lsns(&w).1, 4, "ceiling caps the flush");

        // fsyncd ahead of the write position (guarded): flush never exceeds write
        shared_state.ack_ceiling.store(u64::MAX, Ordering::Release);
        shared_state.fsyncd_lsn.store(100, Ordering::Release);
        assert_eq!(
            r.status_lsns(&w).1,
            8,
            "flush never exceeds the received write position"
        );
    }
}
