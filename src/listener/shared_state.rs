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
pub(crate) struct Retarget {
    pub host: String,
    pub port: u16,
}

/// State shared across the runtime boundary between the receiver hot path and
/// the sync-replica controller. The atomic fields are single-writer (plain
/// load/store, no locks); `retarget` is a `Mutex` because it carries a `String`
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
    /// Max flush the hot path may advertise (back-pressure). `u64::MAX` = no cap.
    /// WRITER: disk manager sweep. READER: hot path `status_lsns`
    pub ack_ceiling: AtomicU64,
    /// Pending re-target. WRITER: control API (`connect`). READER: hot
    /// path reconnect loop, which applies + clears it on its next connect (polled
    /// on the recv-timeout tick — the tokio-free hot path can't await a `Notify`).
    pub retarget: Mutex<Option<Retarget>>,
    /// A flag set if archival to the object store is requested. Set during the
    /// dr-tail upload, i.e. as a part of PG primary failover.
    pub archive_backlog_requested: AtomicBool,
    /// Highest LSN known durable in the archive by either this listener or the primary.
    pub archived_gate: AtomicU64,
    /// Timestamp the current replication session started; `0` = never streamed.
    pub stream_up_since_ms: AtomicU64,
    /// In-flight `POST /v1/upload` requests. Non-zero means a failover is actively
    /// pulling the tail through us, so the staging dir is load-bearing RIGHT NOW.
    ///
    /// Not redundant with the archived gate. The durability arm already blocks a
    /// failover on its own -- the main archive never takes the in-flight partial, so
    /// `fsyncd_lsn > archived_gate` while one exists -- but the availability arm never
    /// consults the archive at all, and `/v1/upload` is served on a healthy stack too.
    /// This covers that path.
    /// WRITER: upload route. READER: disruption gate.
    pub dr_tail_upload_active: AtomicU64,
    /// Timestamp of the last heartbeat from inside the session.
    pub stream_last_heartbeat_ms: AtomicU64,
}

impl SharedState {
    /// Publish `sole_acker` state, update the set moment.
    pub(crate) fn set_sole_acker(&self, sole: bool) -> bool {
        let prev = self.sole_acker.swap(sole, Ordering::Relaxed);
        if prev != sole || self.sole_acker_since_ms.load(Ordering::Acquire) == 0 {
            self.sole_acker_since_ms
                .store(process_ms(), Ordering::Release);
        }
        prev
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
            retarget: Mutex::new(None),
            archive_backlog_requested: AtomicBool::new(false),
            archived_gate: AtomicU64::new(0),
            stream_up_since_ms: AtomicU64::new(0),
            sole_acker_since_ms: AtomicU64::new(0),
            stream_last_heartbeat_ms: AtomicU64::new(0),
            dr_tail_upload_active: AtomicU64::new(0),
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
}
