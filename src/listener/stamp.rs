//! The listener's state in object storage, for a failover that can't reach it.
//!
//! When the primary has been unreachable for [`STAMP_AFTER`], the listener stops
//! acking, uploads its tail and writes `listener-state.json` with how far it acked
//! (`frontier`), all of it in object storage. The control plane reads it only when
//! the listener itself is gone. Before acking again it overwrites the file with
//! `streaming`, so a stamp is never older than an ack.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::Result;
use serde::Serialize;
use walrus::pg::backup::format_pg_lsn;

use super::{SharedState, Uploader};

/// Object key under the timeline prefix, next to `wal_005/` and `dr-tail/`.
pub(crate) const KEY: &str = "listener-state.json";

/// How long the primary must be unreachable before we stamp.
pub(crate) const STAMP_AFTER: Duration = Duration::from_secs(5);

#[derive(Serialize)]
struct State<'a> {
    /// `sealed` (trust it) or `streaming` (acking; nothing to trust).
    state: &'a str,
    /// The primary we lost (its address, as configured).
    primary: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    frontier: Option<String>,
}

pub(crate) struct Stamper {
    shared_state: Arc<SharedState>,
    uploader: Arc<Uploader>,
    unreachable_since: Option<Instant>,
    stamped: bool,
    /// The primary's record of how far we acked (our slot's `restart_lsn`), from a
    /// poll by this process. A restarted process may hold less than it acked.
    slot_lsn: Option<u64>,
}

impl Stamper {
    pub(crate) fn new(shared_state: Arc<SharedState>, uploader: Arc<Uploader>) -> Self {
        Self {
            shared_state,
            uploader,
            unreachable_since: None,
            stamped: false,
            slot_lsn: None,
        }
    }

    /// The primary answered. Clear any stamp, then let acks through.
    pub(crate) async fn reachable(&mut self, primary: &str, slot_lsn: Option<u64>) {
        self.unreachable_since = None;
        self.stamped = false;
        // Keep the highest: a restarted process acks below its predecessor, and the
        // primary lowers the slot to match.
        self.slot_lsn = self.slot_lsn.max(slot_lsn);
        if self.shared_state.stamp_cap.load(Ordering::SeqCst) == u64::MAX {
            return;
        }
        match self.put("streaming", primary, None).await {
            Ok(()) => self
                .shared_state
                .stamp_cap
                .store(u64::MAX, Ordering::SeqCst),
            Err(e) => tracing::warn!(target = "sync_replica", "clear stamp: {e:#}"),
        }
    }

    /// The primary didn't answer. Once that has lasted [`STAMP_AFTER`], stamp (retried
    /// each call until it lands).
    pub(crate) async fn unreachable(&mut self, primary: &str, now: Instant) {
        let since = *self.unreachable_since.get_or_insert(now);
        if self.stamped || now.duration_since(since) < STAMP_AFTER {
            return;
        }
        let shared = &self.shared_state;
        // Cap first, then read: an ack sent before the cap is at most this frontier,
        // since acks never pass fsyncd and fsyncd only grows (fetch_max).
        let cap = shared.fsyncd_lsn.load(Ordering::SeqCst);
        shared.stamp_cap.fetch_min(cap, Ordering::SeqCst);
        let frontier = shared.fsyncd_lsn.load(Ordering::SeqCst);
        // We may hold less than this process, or one before it, acked: leave any
        // older stamp alone.
        if frontier == 0 || self.slot_lsn.is_none_or(|acked| frontier < acked) {
            return;
        }
        // What the primary archived is restorable from the main archive already.
        let archived = shared.archived_gate.load(Ordering::Acquire);
        match self.uploader.upload_tail(archived, frontier).await {
            Ok((_, d)) if d.max(archived) >= frontier => {}
            Ok((_, d)) => {
                return tracing::warn!(
                    target = "sync_replica",
                    "stamp upload stopped at {}, retrying",
                    format_pg_lsn(d)
                );
            }
            Err(e) => return tracing::warn!(target = "sync_replica", "stamp upload: {e:#}"),
        }
        match self.put("sealed", primary, Some(frontier)).await {
            Ok(()) => {
                self.stamped = true;
                tracing::info!(
                    target = "sync_replica",
                    "primary {primary} unreachable: stamped sealed at {}",
                    format_pg_lsn(frontier)
                );
            }
            Err(e) => tracing::warn!(target = "sync_replica", "stamp: {e:#}"),
        }
    }

    async fn put(&self, state: &str, primary: &str, frontier: Option<u64>) -> Result<()> {
        let body = serde_json::to_vec(&State {
            state,
            primary,
            frontier: frontier.map(|f| format_pg_lsn(f).to_string()),
        })?;
        self.uploader.put_object(KEY, body).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::listener::localstore::DiskFs;
    use walrus::config::Settings as WalrusSettings;
    use walrus::storage::DynStorage;

    /// A stamper over a tempdir holding one 16-byte segment (LSNs 16..32), with acks
    /// at `fsyncd`. Objects land in `<dir>/store`.
    fn stamper(dir: &std::path::Path, fsyncd: u64) -> Stamper {
        std::fs::write(dir.join("000000010000000000000001"), vec![0u8; 16]).unwrap();
        let store: DynStorage = Arc::new(crate::listener::test_support::CreateIfAbsentFs::new(
            dir.join("store"),
        ));
        let uploader = Uploader::new(
            store,
            WalrusSettings::default(),
            DiskFs::new(dir.to_path_buf(), 16),
        );
        let shared = Arc::new(SharedState::default());
        shared.fsyncd_lsn.store(fsyncd, Ordering::SeqCst);
        Stamper::new(shared, Arc::new(uploader))
    }

    fn stamp(dir: &std::path::Path) -> Option<serde_json::Value> {
        let raw = std::fs::read(dir.join("store").join(KEY)).ok()?;
        Some(serde_json::from_slice(&raw).unwrap())
    }

    #[tokio::test]
    async fn stamps_once_the_primary_has_been_gone_long_enough() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = stamper(dir.path(), 20);
        s.reachable("10.0.0.1", Some(20)).await;
        let t0 = Instant::now();

        s.unreachable("10.0.0.1", t0).await;
        s.unreachable("10.0.0.1", t0 + STAMP_AFTER / 2).await;
        assert!(stamp(dir.path()).is_none(), "too early to stamp");

        s.unreachable("10.0.0.1", t0 + STAMP_AFTER).await;
        let v = stamp(dir.path()).unwrap();
        assert_eq!(v["state"], "sealed");
        assert_eq!(v["primary"], "10.0.0.1");
        assert_eq!(v["frontier"], "0/14");
        assert!(
            dir.path().join("store/dr-tail").exists(),
            "the tail was uploaded first"
        );
        assert_eq!(
            s.shared_state.stamp_cap.load(Ordering::SeqCst),
            20,
            "acks capped at the stamp"
        );
    }

    /// A restarted process may hold less than its predecessor acked; the slot says how
    /// much. It then writes nothing, so a predecessor's stamp stays as it was.
    #[tokio::test]
    async fn leaves_an_older_stamp_alone_when_it_cannot_vouch() {
        let older = r#"{"state":"sealed","primary":"10.0.0.1","frontier":"0/18"}"#;
        let cases: [&[Option<u64>]; 3] = [
            &[Some(24)],           // the primary saw an ack past what we hold
            &[],                   // never saw the primary at all
            &[Some(24), Some(20)], // re-acked lower after an empty-disk restart
        ];
        for seen in cases {
            let dir = tempfile::tempdir().unwrap();
            let mut s = stamper(dir.path(), 20);
            std::fs::create_dir_all(dir.path().join("store")).unwrap();
            std::fs::write(dir.path().join("store").join(KEY), older).unwrap();
            for slot in seen {
                s.reachable("10.0.0.1", *slot).await;
            }
            let t0 = Instant::now();
            s.unreachable("10.0.0.1", t0).await;
            s.unreachable("10.0.0.1", t0 + STAMP_AFTER).await;
            let left = std::fs::read_to_string(dir.path().join("store").join(KEY)).unwrap();
            assert_eq!(left, older, "slot readings {seen:?}");
        }
    }

    /// An overloaded primary: queries time out, but it still accepts connections.
    #[tokio::test]
    async fn a_primary_that_still_accepts_connections_is_not_stamped() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = stamper(dir.path(), 20);
        s.reachable("10.0.0.1", Some(20)).await;
        let t0 = Instant::now();
        for i in 0..4 {
            let t = t0 + STAMP_AFTER * i;
            s.unreachable("10.0.0.1", t).await; // the query timed out
            s.reachable("10.0.0.1", None).await; // the reconnect worked
        }
        s.unreachable("10.0.0.1", t0 + STAMP_AFTER * 4).await;
        assert!(
            stamp(dir.path()).is_none(),
            "never gone for a whole STAMP_AFTER"
        );
        assert_eq!(
            s.shared_state.stamp_cap.load(Ordering::SeqCst),
            u64::MAX,
            "acks never capped"
        );
        assert_eq!(
            s.slot_lsn,
            Some(20),
            "a connect without a slot reading keeps what we saw"
        );
    }

    #[tokio::test]
    async fn trusts_what_the_primary_already_archived() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = stamper(dir.path(), 20);
        s.shared_state.archived_gate.store(32, Ordering::SeqCst); // archived past our frontier
        s.reachable("10.0.0.1", Some(20)).await;
        let t0 = Instant::now();
        s.unreachable("10.0.0.1", t0).await;
        s.unreachable("10.0.0.1", t0 + STAMP_AFTER).await;
        let v = stamp(dir.path()).unwrap();
        assert_eq!(
            v["state"], "sealed",
            "nothing left to upload, all of it is archived"
        );
        assert_eq!(v["frontier"], "0/14");
        assert!(
            !dir.path().join("store/dr-tail").exists(),
            "archived WAL isn't re-uploaded"
        );
    }

    #[tokio::test]
    async fn clears_the_stamp_before_acking_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = stamper(dir.path(), 20);
        s.shared_state.stamp_cap.store(16, Ordering::SeqCst); // as a fresh process starts
        s.reachable("10.0.0.2", Some(20)).await;
        let v = stamp(dir.path()).unwrap();
        assert_eq!(v["state"], "streaming");
        assert_eq!(v["primary"], "10.0.0.2");
        assert!(v.get("frontier").is_none());
        assert_eq!(
            s.shared_state.stamp_cap.load(Ordering::SeqCst),
            u64::MAX,
            "acks flow again"
        );
    }
}
