//! The bridge between the receiver hot path and the control plane.
//!
//! Lives in its own module so the control loop, the disk manager, and the API are
//! siblings that read/write this state without any one owning it. Every field is
//! single-writer, so the hot path uses plain load/store, no locks
//! (see `sync_pair/docs/sync-replica-controller.md`).

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64};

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
    /// A DR-tail push has happened, so the primary will NOT archive its backlog and the
    /// disk manager must promote it into the shared archive itself. The one field with
    /// two writers: SET by the control API (`upload`), CLEARED by the disk manager sweep
    /// once the backlog is provably drained. Safe because the only transitions are
    /// set-true and clear-once-empty, so a set landing mid-sweep is either honoured by
    /// that sweep or survives it — the clear is conditional on an empty backlog, which is
    /// precisely the request already being satisfied.
    pub archive_backlog_requested: AtomicBool,
}

impl Default for SharedState {
    fn default() -> Self {
        Self {
            fsyncd_lsn: AtomicU64::new(0),
            sole_acker: AtomicBool::new(false),
            ack_ceiling: AtomicU64::new(u64::MAX),
            retarget: Mutex::new(None),
            archive_backlog_requested: AtomicBool::new(false),
        }
    }
}
