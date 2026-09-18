//! The bridge between the receiver hot path and the control plane.
//!
//! Lives in its own module so the control loop, the disk manager, and the API are
//! siblings that read/write this state without any one owning it. Every field is
//! single-writer, so the hot path uses plain load/store, no locks
//! (see `sync_pair/docs/sync-replica-controller.md`).

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::time::Instant;

/// Process start, the origin for every `*_ms` stamp in [`SharedState`]. Monotonic, so
/// the ages the disruption gate computes cannot be skewed by a wall-clock jump.
static STARTED: std::sync::LazyLock<Instant> = std::sync::LazyLock::new(Instant::now);

/// Milliseconds since process start.
pub(crate) fn now_ms() -> u64 {
    STARTED.elapsed().as_millis() as u64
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
    /// End LSN of the primary's last archived segment.
    pub archived_gate: AtomicU64,
    /// Whether the replication stream is connected to a primary. WRITER: hot path
    /// (session start/end). READER: disruption gate.
    pub primary_connected: AtomicBool,
    /// [`now_ms`] when `primary_connected` last changed, either direction; `0` = never
    /// observed. WRITER: hot path. READER: disruption gate.
    pub primary_connected_since_ms: AtomicU64,
    /// [`now_ms`] when `sole_acker` last changed, either direction; `0` = never
    /// observed, which the disruption gate treats as unsafe. WRITER: control loop
    /// (poller). READER: disruption gate.
    pub sole_acker_since_ms: AtomicU64,
    /// [`now_ms`] of the hot path's last loop iteration -- the liveness heartbeat. The
    /// disruption gate answers from the tokio runtime, which stays responsive when the
    /// tokio-free receive thread wedges, so a stale stamp is the only way to catch it.
    /// WRITER: hot path. READER: disruption gate.
    pub replication_alive_ms: AtomicU64,
    /// End LSN of the highest segment THIS receiver put into the main archive; `0`
    /// until it fallback-archives anything. Complements `archived_gate`, which tracks
    /// only the primary's archiver and freezes when the primary is gone.
    /// WRITER: uploader. READER: disruption gate.
    pub self_archived_lsn: AtomicU64,
    /// In-flight `POST /v1/dr-tail` requests. Non-zero means a failover is actively
    /// pulling the tail through us, so the staging dir is load-bearing RIGHT NOW.
    /// WRITER: dr-tail route. READER: disruption gate.
    pub dr_tail_active: AtomicU64,
    /// [`now_ms`] the last dr-tail request finished; `0` = never served one. The
    /// control plane retries on a 5s nap, so consent must stay withheld through the
    /// gaps between requests, not just during them.
    /// WRITER: dr-tail route. READER: disruption gate.
    pub dr_tail_last_active_ms: AtomicU64,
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
            primary_connected: AtomicBool::new(false),
            primary_connected_since_ms: AtomicU64::new(0),
            sole_acker_since_ms: AtomicU64::new(0),
            replication_alive_ms: AtomicU64::new(0),
            self_archived_lsn: AtomicU64::new(0),
            dr_tail_active: AtomicU64::new(0),
            dr_tail_last_active_ms: AtomicU64::new(0),
        }
    }
}
