//! The bridge between the receiver hot path and the control plane.
//!
//! Lives in its own module so the control loop, the disk manager, and the API are
//! siblings that read/write this state without any one owning it. Every field is
//! single-writer, so the hot path uses plain load/store, no locks
//! (see `sync_pair/docs/sync-replica-controller.md`).

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

/// Process start, the origin for every `*_ms` stamp in [`SharedState`]. Monotonic, so
/// the ages the disruption gate computes cannot be skewed by a wall-clock jump.
static STARTED: std::sync::LazyLock<Instant> = std::sync::LazyLock::new(Instant::now);

/// Milliseconds since process start, never `0` — the stamps use `0` to mean "never
/// observed", and within the first millisecond of the process the two would otherwise
/// be indistinguishable.
pub(crate) fn now_ms() -> u64 {
    (STARTED.elapsed().as_millis() as u64).max(1)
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
    /// Highest LSN known durable in the S3 archive, by listener or the primary
    /// archiver.
    pub archived_gate: AtomicU64,
    /// Timestamp the current replication session started; `0` = never streamed.
    /// Compared as an AGE: how long the stream has been up.
    pub stream_up_since_ms: AtomicU64,
    /// Timestamp of the last heartbeat from inside the session. Compared for
    /// FRESHNESS: whether the stream is still running at all, which covers both a
    /// gone primary and a wedged receive thread.
    pub stream_last_heartbeat_ms: AtomicU64,
    /// In-flight `POST /v1/dr-tail` requests. Non-zero means a failover is actively
    /// waiting for the API to complete.
    pub dr_tail_upload_active: AtomicU64,
}

impl SharedState {
    /// Publish `sole_acker` state, update the set moment.
    pub(crate) fn set_sole_acker(&self, sole: bool) -> bool {
        let prev = self.sole_acker.swap(sole, Ordering::Relaxed);
        if prev != sole || self.sole_acker_since_ms.load(Ordering::Acquire) == 0 {
            self.sole_acker_since_ms.store(now_ms(), Ordering::Release);
        }
        prev
    }

    /// Mark a new replication session: restarts the up-since clock and seeds the
    /// heartbeat.
    pub(crate) fn set_stream_start(&self) {
        let now = now_ms();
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
