//! The bridge between the receiver hot path and the control plane.
//!
//! Lives in its own module so the control loop, the disk manager, and the API are
//! siblings that read/write this state without any one owning it. Every field is
//! single-writer, so the hot path uses plain load/store, no locks
//! (see `sync_pair/docs/sync-replica-controller.md`).

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

/// Process start, the origin for every `*_ms` stamp in [`SharedState`].
static STARTED_TIMESTAMP: std::sync::LazyLock<Instant> = std::sync::LazyLock::new(Instant::now);

/// Milliseconds between the process started and the provided timestamp.
pub(crate) fn process_ms_at(at: Instant) -> u64 {
    (at.saturating_duration_since(*STARTED_TIMESTAMP).as_millis() as u64).max(1)
}

/// Milliseconds since process start
pub(crate) fn process_ms() -> u64 {
    (STARTED_TIMESTAMP.elapsed().as_millis() as u64).max(1)
}

/// PostgreSQL's WAL segment size. Hardcoded rather than queried: we only support
/// PG17+ managed clusters, which are always `initdb`'d with the 16 MiB default
/// (`--wal-segsize` is never overridden), so reading `wal_segment_size` from the
/// server at startup would only ever return this value.
pub(crate) const WAL_SEGMENT_SIZE: u64 = 16 * 1024 * 1024;

/// A new primary to stream from, set by `POST /v1/connect`.
#[derive(Clone, Debug)]
pub(crate) struct TargetPrimary {
    pub host: String,
    pub port: u16,
}

/// State shared across the runtime boundary between the receiver hot path and
/// the sync-replica controller. The atomic fields are single-writer (plain
/// load/store, no locks); `target_primary` is a `Mutex` because it carries a `String`
/// and is touched only on failover (off the per-frame path).
pub(crate) struct SharedState {
    /// Durable fsync frontier. WRITER: hot path (`writer.sync` at fsync time).
    /// READERS: control loop (poller) + disk manager + hot path `status_lsns`
    pub fsyncd_lsn: AtomicU64,
    /// Receiver is the only live sync acker. WRITER: control loop (poller).
    /// READER: hot path drain gate (sole acker ⇒ per-frame fsync)
    pub sole_acker: AtomicBool,
    /// Timestamp when the `sole_acker` last changed, either direction; `0` = never
    /// observed.
    pub sole_acker_since_ms: AtomicU64,
    /// Cumulative ms spent as sole acker, credited every poller tick so a reader gets
    /// a whole number from one load. WRITER: poller.
    pub sole_acker_ms_total: AtomicU64,
    /// When the total above was last credited; `0` = never. WRITER: poller.
    pub sole_acker_acct_ms: AtomicU64,
    /// Max flush the hot path may advertise (back-pressure). `u64::MAX` = no cap.
    /// WRITER: disk manager sweep. READER: hot path `status_lsns`
    pub ack_ceiling: AtomicU64,
    /// Current target primary to stream from, set by `POST /v1/connect`.
    pub target_primary: Mutex<TargetPrimary>,
    /// Bumped on every replacement of `target_primary`, so each loop can notice its copy is
    /// stale with an atomic load instead of taking the lock on its hot path.
    pub target_primary_epoch: AtomicU64,
    /// A flag set if archival to the object store is requested. Set during the
    /// dr-tail upload, i.e. as a part of PG primary failover.
    pub archive_backlog_requested: AtomicBool,
    /// In-flight requested wal archive in progress.
    pub archive_api_inprogress: AtomicU64,
    /// Highest LSN known durable in the archive by either this listener or the primary.
    pub archived_gate: AtomicU64,
    /// Timestamp the current replication session started; `0` = never streamed.
    pub stream_up_since_ms: AtomicU64,
    /// Timestamp of the last heartbeat from inside the session.
    pub stream_last_heartbeat_ms: AtomicU64,
    /// The highest flush the hot path may report: capped before this process has a
    /// `streaming` record in the state log and after it fences. `u64::MAX` = no cap.
    /// WRITER: stamper.
    pub stamp_ceiling: AtomicU64,
    /// Bumped after every `stamp_ceiling` change. WRITER: stamper.
    pub stamp_epoch: AtomicU64,
    /// The `stamp_epoch` the hot path has loaded; once stored, no ack above that
    /// epoch's ceiling can still be sent. WRITER: hot path.
    pub stamp_applied_epoch: AtomicU64,
    /// From a fence left by an earlier process: no ack ever went past this frontier,
    /// and the dr-tail holds WAL up to the delivered LSN. `0` = none. WRITER: stamper.
    pub inherited_frontier: AtomicU64,
    pub inherited_delivered: AtomicU64,
    /// When the control poller last reached the primary; `0` = never. WRITER: poller.
    pub primary_seen_ms: AtomicU64,
    /// When our stream last took the replication slot; `0` while no session holds it.
    /// WRITER: hot path.
    pub slot_held_ms: AtomicU64,
    /// Set while the stamper needs the primary's flushed position. WRITER: stamper.
    pub bound_wanted: AtomicBool,
    /// The primary's flushed WAL position, and when the query for it was sent.
    /// WRITER: poller.
    pub primary_flush_lsn: AtomicU64,
    pub primary_flush_asked_ms: AtomicU64,
}

impl SharedState {
    /// Publish `sole_acker` state, update the set moment.
    pub(crate) fn set_sole_acker(&self, sole: bool) -> bool {
        self.set_sole_acker_at(sole, process_ms())
    }

    /// Clock injected so tests can drive it, like `check_sole_acker`. The poller calls
    /// this every tick, so crediting the elapsed interval here keeps the exported total
    /// to one atomic that a scrape always reads whole.
    pub(crate) fn set_sole_acker_at(&self, sole: bool, now: u64) -> bool {
        let prev = self.sole_acker.swap(sole, Ordering::Relaxed);
        let last = self.sole_acker_acct_ms.swap(now, Ordering::AcqRel);
        if prev && last != 0 {
            self.sole_acker_ms_total
                .fetch_add(now.saturating_sub(last), Ordering::AcqRel);
        }
        let since = self.sole_acker_since_ms.load(Ordering::Acquire);
        if prev != sole || since == 0 {
            self.sole_acker_since_ms.store(now, Ordering::Release);
        }
        prev
    }

    /// Publish a new ack ceiling and return its epoch. The ceiling is stored before the
    /// epoch, so a reader that sees the epoch sees the ceiling.
    pub(crate) fn set_stamp_ceiling(&self, ceiling: u64) -> u64 {
        self.stamp_ceiling.store(ceiling, Ordering::Release);
        self.stamp_epoch.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// The hot path's view of the ack ceiling. Recording the epoch here is the
    /// handshake: every status sent before this call used an older ceiling, and every
    /// one after it uses this one.
    pub(crate) fn load_stamp_ceiling(&self) -> u64 {
        let epoch = self.stamp_epoch.load(Ordering::Acquire);
        let ceiling = self.stamp_ceiling.load(Ordering::Acquire);
        self.stamp_applied_epoch.store(epoch, Ordering::Release);
        ceiling
    }

    /// Publish a flushed-position sample; the time goes last, so a reader that sees it
    /// sees a position at least that fresh.
    pub(crate) fn record_primary_flush(&self, lsn: u64, asked_ms: u64) {
        self.primary_flush_lsn.store(lsn, Ordering::Release);
        self.primary_flush_asked_ms
            .store(asked_ms, Ordering::Release);
    }

    /// Whether a ceiling is waiting for the hot path to load it.
    pub(crate) fn stamp_pending(&self) -> bool {
        self.stamp_epoch.load(Ordering::Acquire) > self.stamp_applied_epoch.load(Ordering::Acquire)
    }

    /// Whether the hot path has loaded the ceiling of `epoch` (or a later one).
    pub(crate) fn stamp_applied(&self, epoch: u64) -> bool {
        self.stamp_applied_epoch.load(Ordering::Acquire) >= epoch
    }

    /// Mark a new replication session: restarts the up-since clock and seeds the
    /// heartbeat.
    pub(crate) fn set_stream_start(&self) {
        let now = process_ms();
        self.stream_up_since_ms.store(now, Ordering::Release);
        self.stream_last_heartbeat_ms.store(now, Ordering::Release);
    }
}

impl Default for SharedState {
    fn default() -> Self {
        Self {
            fsyncd_lsn: AtomicU64::new(0),
            sole_acker: AtomicBool::new(false),
            ack_ceiling: AtomicU64::new(u64::MAX),
            target_primary: Mutex::new(TargetPrimary {
                host: String::new(),
                port: 0,
            }),
            target_primary_epoch: AtomicU64::new(0),
            archive_backlog_requested: AtomicBool::new(false),
            archive_api_inprogress: AtomicU64::new(0),
            archived_gate: AtomicU64::new(0),
            stream_up_since_ms: AtomicU64::new(0),
            sole_acker_since_ms: AtomicU64::new(0),
            sole_acker_ms_total: AtomicU64::new(0),
            sole_acker_acct_ms: AtomicU64::new(0),
            stream_last_heartbeat_ms: AtomicU64::new(0),
            stamp_ceiling: AtomicU64::new(u64::MAX),
            stamp_epoch: AtomicU64::new(0),
            stamp_applied_epoch: AtomicU64::new(0),
            inherited_frontier: AtomicU64::new(0),
            inherited_delivered: AtomicU64::new(0),
            primary_seen_ms: AtomicU64::new(0),
            slot_held_ms: AtomicU64::new(0),
            bound_wanted: AtomicBool::new(false),
            primary_flush_lsn: AtomicU64::new(0),
            primary_flush_asked_ms: AtomicU64::new(0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The stamp has to be usable as "how long has this held", which means the first
    /// publish must stamp even when it agrees with the startup default. Credit-back to
    /// non-sole-acker only fires when the peer's LSN advances, so on a quiet cluster
    /// `sole_acker` may never change — and an unstamped `0` is indistinguishable from
    /// "never observed".
    #[test]
    fn the_first_sole_acker_publish_stamps_even_when_unchanged() {
        let st = SharedState::default();
        assert_eq!(st.sole_acker_since_ms.load(Ordering::Acquire), 0);

        assert!(!st.set_sole_acker(false), "reports the previous value");
        let first = st.sole_acker_since_ms.load(Ordering::Acquire);
        assert_ne!(
            first, 0,
            "agreeing with the default is still an observation"
        );
    }

    #[test]
    fn repeating_a_sole_acker_value_does_not_restamp() {
        let st = SharedState::default();
        st.set_sole_acker(true);
        // Backdate it: a test runs inside the first millisecond, so `now_ms()` is 1
        // and there is nothing to subtract from.
        const LONG_AGO: u64 = 1_000_000;
        st.sole_acker_since_ms.store(LONG_AGO, Ordering::Release);

        st.set_sole_acker(true);
        assert_eq!(
            st.sole_acker_since_ms.load(Ordering::Acquire),
            LONG_AGO,
            "an unchanged value must keep aging, not look freshly set"
        );

        assert!(st.set_sole_acker(false), "the change is reported");
        assert_ne!(
            st.sole_acker_since_ms.load(Ordering::Acquire),
            LONG_AGO,
            "a real change restamps"
        );
    }

    #[test]
    fn a_new_session_restarts_the_up_clock_and_seeds_the_heartbeat() {
        let st = SharedState::default();
        assert_eq!(st.stream_up_since_ms.load(Ordering::Acquire), 0);

        st.set_stream_start();
        let up = st.stream_up_since_ms.load(Ordering::Acquire);
        assert_ne!(up, 0);
        assert_eq!(
            st.stream_last_heartbeat_ms.load(Ordering::Acquire),
            up,
            "seeding the heartbeat is what makes a fresh session read as running \
             before its first iteration"
        );
    }

    fn total(st: &SharedState) -> u64 {
        st.sole_acker_ms_total.load(Ordering::Acquire)
    }

    /// Every tick credits only what elapsed since the previous one, so repeated
    /// verdicts cannot double count and a gap between ticks is not lost.
    #[test]
    fn each_tick_credits_the_elapsed_sole_acker_interval() {
        let st = SharedState::default();
        st.set_sole_acker_at(true, 1_000);
        assert_eq!(total(&st), 0, "nothing has elapsed yet");
        st.set_sole_acker_at(true, 1_500);
        assert_eq!(total(&st), 500);
        st.set_sole_acker_at(false, 2_000);
        assert_eq!(
            total(&st),
            1_000,
            "the interval that just ended is credited"
        );
        st.set_sole_acker_at(false, 9_999);
        assert_eq!(total(&st), 1_000, "and stops accruing with a peer covering");
    }

    #[test]
    fn the_sole_acker_total_never_decreases_across_a_flip() {
        let st = SharedState::default();
        st.set_sole_acker_at(true, 1_000);
        st.set_sole_acker_at(false, 3_000);
        let first = total(&st);
        st.set_sole_acker_at(true, 4_000);
        assert_eq!(
            total(&st),
            first,
            "re-entering sole-acker starts from the total"
        );
        st.set_sole_acker_at(false, 4_500);
        assert_eq!(total(&st), first + 500);
    }

    #[test]
    fn a_new_ceiling_counts_as_applied_only_once_the_hot_path_loads_it() {
        let st = SharedState::default();
        assert_eq!(st.load_stamp_ceiling(), u64::MAX, "no cap by default");

        let epoch = st.set_stamp_ceiling(0x500);
        assert!(!st.stamp_applied(epoch), "the hot path has not seen it yet");
        assert_eq!(st.load_stamp_ceiling(), 0x500);
        assert!(st.stamp_applied(epoch));

        let later = st.set_stamp_ceiling(u64::MAX);
        assert!(later > epoch);
        assert!(!st.stamp_applied(later));
        assert!(st.stamp_pending());
        st.load_stamp_ceiling();
        assert!(!st.stamp_pending());
    }
}
