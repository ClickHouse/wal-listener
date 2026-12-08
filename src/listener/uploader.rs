//! Object-storage upload for retained WAL.
//! Uploads in 2 modes:
//! - **DR-tail** ([`Uploader::upload_tail`]). Uploads retained wal, including the
//!   partial file, to the disaster-recovery tail (`dr-tail/`) AND requesting async
//!   upload to the main archive for the new standby setup.
//! - **Fallback archival** ([`Uploader::archive_completed_segments`]) — uploads complete
//!   retained segments to the MAIN archive (`wal_005/`), create-if-absent, to keep disk
//!   use under control when the primary's archiver stalls.

use std::path::Path;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use tokio::fs;
use tokio::io::AsyncReadExt;

use walrus::compression;
use walrus::config::Settings as WalrusSettings;
use walrus::pg;
use walrus::pg::backup::{format_pg_lsn, parse_pg_lsn};
use walrus::pg::wal::segment::SegmentName;
use walrus::storage::{DynStorage, PutIfAbsentOutcome};

use super::SharedState;
use super::localstore::{DiskFs, RetainedSeg, upload_mark};

/// The dedicated DR-tail prefix under the configured object-store prefix.
const DR_TAIL_SUBDIR: &str = "dr-tail";

/// Result of one fallback-archival pass. `drained` = no candidate was left behind.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ArchiveOutcome {
    pub uploaded: usize,
    pub skipped: usize,
    pub drained: bool,
    pub updated_gate: Option<SegmentName>,
}

/// How a segment object is written: `Overwrite` (DR-tail, last-write-wins) vs
/// `IfAbsent` (fallback archival, create-if-absent — never clobber the primary).
#[derive(Clone, Copy)]
enum PutMode {
    Overwrite,
    IfAbsent,
}

/// Next to `wal_005/` and `dr-tail/`.
const STAMP_KEY: &str = "listener-state.json";
const STAMP_RETRY: Duration = Duration::from_secs(1);
const READ_STAMP_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) struct Uploader {
    storage: DynStorage,
    settings: WalrusSettings,
    seg_size: u64,
    disk: DiskFs,
}

impl Uploader {
    pub(crate) fn new(storage: DynStorage, settings: WalrusSettings, disk: DiskFs) -> Self {
        Self {
            storage,
            settings,
            seg_size: disk.seg_size(),
            disk,
        }
    }

    /// DR-tail lane: upload the retained tail in `(from_lsn, to_lsn]` and return
    /// `(objects_written, durable_contiguous_gate)`. `from_lsn` is an optional hint
    /// (0 = none); `upload.mark` records what previous calls already delivered, so a
    /// retry resumes above it and the gate never regresses.
    pub(crate) async fn upload_tail(&self, from_lsn: u64, to_lsn: u64) -> Result<(usize, u64)> {
        let all = self
            .disk
            .list_retained()
            .await
            .context("list retained segments")?;
        let delivered = upload_mark::read(self.disk.root()).await;

        // Restrict to to_lsn's timeline
        let Some(gate_timeline) = timeline_from_lsn(&all, to_lsn, self.seg_size)
            .or_else(|| delivered.map(|(seg, _)| seg.timeline))
        else {
            tracing::warn!(
                target = "sync_replica_api",
                "dr-tail: no retained segment contains gate {to_lsn:#x}; reporting empty gate"
            );
            return Ok((0, 0));
        };
        let resumed = delivered
            .filter(|(seg, _)| seg.timeline == gate_timeline)
            .map_or(0, |(_, lsn)| lsn);

        let on_timeline: Vec<RetainedSeg> = all
            .into_iter()
            .filter(|s| s.name.timeline == gate_timeline)
            .collect();

        // The contiguous run to upload, anchored at whichever is higher: what a
        // previous call already delivered, or the candidate's replay-start hint.
        let anchor = from_lsn.max(resumed - resumed % self.seg_size);
        let run = Self::build_durable_sequence(&on_timeline, anchor, to_lsn, self.seg_size);
        let mut uploaded_cnt = 0usize;
        let mut durable_ceiling = resumed;
        for segment in &run {
            let key = self.object_key(&segment.name, Some(DR_TAIL_SUBDIR));
            // Last-write-wins: the tail may be re-pushed as the frontier advances.
            if let Err(e) = self
                .put_segment(&segment.path, &key, PutMode::Overwrite)
                .await
            {
                // A failed PUT breaks the durable run — every segment above it is
                // unreachable for the candidate. Stop
                tracing::warn!(
                    target = "sync_replica_api",
                    "dr-tail: put {} failed: {e:#}",
                    segment.name.format()
                );
                break;
            }
            uploaded_cnt += 1;
            // Raise and record S3 uploaded LSN to the end of uploaded segment.
            durable_ceiling =
                (segment.name.start_lsn(self.seg_size) + self.seg_size).max(durable_ceiling);
            if let Err(e) =
                upload_mark::write(self.disk.root(), &segment.name, durable_ceiling.min(to_lsn))
                    .await
            {
                tracing::warn!(
                    target = "sync_replica_api",
                    "dr-tail: record upload mark: {e:#}"
                );
            }
        }
        // Never report more than asked; 0 (nothing durable) stays 0.
        let durable_ceiling = durable_ceiling.min(to_lsn);
        tracing::info!(
            target = "sync_replica_api",
            "dr-tail: PUT {uploaded_cnt} object(s) (timeline {gate_timeline:08X}, from {from_lsn:#x}, frontier {to_lsn:#x}, durable gate {durable_ceiling:#x})"
        );
        Ok((uploaded_cnt, durable_ceiling))
    }

    /// Upload up to `max_segments` complete retained segments the primary has not
    /// archived, in ascending order, each via a create-if-absent PUT. Stops at the first
    /// hard PUT error (the next sweep retries from there). Each success drops the segment's
    /// `<seg>.done` marker so the disk manager can free the local copy and a restart won't
    /// re-upload it (the marker set is read back from disk).
    ///
    /// `max_segments` bounds the batch so a slow object store can't stall the disk manager's
    /// prune and back-pressure steps that run after it.
    pub(crate) async fn archive_completed_segments(
        &self,
        last_archived: Option<SegmentName>,
        max_segments: usize,
    ) -> Result<ArchiveOutcome> {
        let retained = self
            .disk
            .list_complete()
            .await
            .context("scan retained segments")?;
        let already = self.disk.list_archived().await?;

        // Candidates: complete segments the primary's archived gate does not already prove
        // durable (or all of them when it has archived nothing) that we haven't archived
        // ourselves, capped at `max_segments`. `retained` is sorted ascending, so the
        // cap keeps the lowest (oldest) segments — the ones nearest the prune frontier.
        let candidates = retained
            .iter()
            .copied()
            .filter(|s| !last_archived.is_some_and(|g| s.timeline == g.timeline && *s <= g))
            .filter(|s| !already.contains(s))
            .take(max_segments);

        let mut uploaded = 0usize;
        let mut skipped = 0usize;
        let mut failed = false;
        let mut archived_gate = None;
        for seg in candidates {
            let key = self.object_key(&seg, None);
            let path = self.disk.segment_path(&seg);
            match self.put_segment(&path, &key, PutMode::IfAbsent).await {
                Ok(PutIfAbsentOutcome::Created) => uploaded += 1,
                // Someone (usually the primary) already archived it;
                // mark it archived too.
                Ok(PutIfAbsentOutcome::AlreadyExists) => skipped += 1,
                Err(e) => {
                    tracing::warn!(
                        target = "sync_replica",
                        "fallback archive {}: {e:#}",
                        seg.format()
                    );
                    failed = true;
                    break;
                }
            }
            // Record the durable `<seg>.done` marker.
            if let Err(e) = self.disk.mark_archived(&seg).await {
                tracing::warn!(
                    target = "sync_replica",
                    "mark archived {}: {e:#}",
                    seg.format()
                );
            }
            archived_gate = Some(seg);
        }
        // `drained`: every candidate this pass could see is now durable in the shared
        // archive. A filled batch may have left more behind, and an error definitely did.
        let drained = !failed && uploaded + skipped < max_segments;
        Ok(ArchiveOutcome {
            updated_gate: archived_gate,
            uploaded,
            skipped,
            drained,
        })
    }

    /// Make the stored stamp match the replication loop's request, retrying until it does.
    pub(crate) async fn run_stamper(&self, shared: &SharedState) {
        let persisted = &shared.persisted_stamp_frontier;
        loop {
            let requested = shared.requested_stamp_frontier.load(SeqCst);
            if requested == persisted.load(SeqCst) {
                shared.stamp_request_changed.notified().await;
                continue;
            }
            let result = if requested == 0 {
                self.remove_stamp()
                    .await
                    .map(|()| persisted.store(0, SeqCst))
            } else {
                let timeline = shared.stamp_timeline.load(SeqCst);
                let archived = shared.archived_gate.load(SeqCst);
                // Mark stored, then recheck: pairs with the loop's clear.
                let claim = || {
                    persisted.store(requested, SeqCst);
                    shared.requested_stamp_frontier.load(SeqCst) == requested
                };
                let written = self
                    .upload_and_write_stamp(timeline, archived, requested, claim)
                    .await;
                if let Ok(true) = written {
                    let at = format_pg_lsn(requested);
                    tracing::info!(
                        target = "wal_receive",
                        "primary lost: stamped {at} on timeline {timeline}"
                    );
                }
                // It may have landed; unknown forces a retry or a delete.
                if written.is_err() && persisted.load(SeqCst) == requested {
                    persisted.store(u64::MAX, SeqCst);
                }
                written.map(|_| ())
            };
            if let Err(e) = result {
                tracing::warn!(target = "wal_receive", "stamp: {e:#}");
                tokio::time::sleep(STAMP_RETRY).await;
            }
        }
    }

    /// Upload `(archived, frontier]`, then stamp it if `claim` still wants it.
    pub(crate) async fn upload_and_write_stamp(
        &self,
        timeline: u32,
        archived: u64,
        frontier: u64,
        claim: impl FnOnce() -> bool,
    ) -> Result<bool> {
        let (_, delivered) = self.upload_tail(archived, frontier).await?;
        ensure!(
            delivered.max(archived) >= frontier,
            "tail upload stopped at {}",
            format_pg_lsn(delivered)
        );
        if !claim() {
            return Ok(false);
        }
        let lsn = format_pg_lsn(frontier).to_string();
        let body = serde_json::to_vec(&serde_json::json!({"timeline": timeline, "frontier": lsn}))?;
        let len = body.len() as u64;
        self.storage
            .put(STAMP_KEY, Box::pin(std::io::Cursor::new(body)), Some(len))
            .await
            .context("put stamp")?;
        Ok(true)
    }

    /// Remove the stamp once acks resume: it no longer bounds them.
    pub(crate) async fn remove_stamp(&self) -> Result<()> {
        // No HEAD first: without s3:ListBucket, S3 answers HEAD on a missing key with 403.
        self.storage.delete(STAMP_KEY).await.context("delete stamp")
    }

    /// The frontier a predecessor stamped, if the store holds one.
    pub(crate) async fn read_stamp(&self) -> Result<Option<u64>> {
        let read = async {
            if !self
                .storage
                .exists(STAMP_KEY)
                .await
                .context("check stamp")?
            {
                return Ok(None);
            }
            let mut raw = Vec::new();
            let mut body = self.storage.get(STAMP_KEY).await.context("get stamp")?;
            body.read_to_end(&mut raw).await.context("read stamp")?;
            let s: serde_json::Value = serde_json::from_slice(&raw).context("parse stamp")?;
            let frontier = s["frontier"].as_str().context("stamp has no frontier")?;
            Ok(Some(parse_pg_lsn(frontier)?))
        };
        tokio::time::timeout(READ_STAMP_TIMEOUT, read)
            .await
            .context("timed out")?
    }

    /// Per-segment PUT shared by both lanes: build the object body once (the
    /// `wal-push` pipeline), then write it at `key` with the lane's PUT semantics.
    /// `Overwrite` (DR-tail, last-write-wins) always reports `Created`; `IfAbsent`
    /// (fallback) reports whether it created the object or found it already present.
    async fn put_segment(
        &self,
        path: &Path,
        key: &str,
        mode: PutMode,
    ) -> Result<PutIfAbsentOutcome> {
        let (file, size) = self.disk.open_reader(path).await?;
        let (body, size_hint) = archive_object_body(&self.settings, file, size);
        match mode {
            PutMode::Overwrite => {
                self.storage
                    .put(key, body, size_hint)
                    .await
                    .with_context(|| format!("put {key}"))?;
                Ok(PutIfAbsentOutcome::Created)
            }
            PutMode::IfAbsent => self
                .storage
                .put_if_absent(key, body, size_hint)
                .await
                .with_context(|| format!("put {key}")),
        }
    }

    /// Object key for `seg`: `[<subdir>/]wal_005/<name>[.<ext>]`. The DR-tail lane
    /// passes `Some("dr-tail")`; the fallback lane passes `None` (bare archive key).
    fn object_key(&self, seg: &SegmentName, subdir: Option<&str>) -> String {
        let name = seg.format();
        let ext = self.settings.compression.extension();
        let base = match subdir {
            Some(sd) => format!("{sd}/{}", pg::WAL_FOLDER),
            None => pg::WAL_FOLDER.to_string(),
        };
        if ext.is_empty() {
            format!("{base}/{name}")
        } else {
            format!("{base}/{name}.{ext}")
        }
    }

    /// The contiguous run of retained segments to upload for a `(from_lsn, to_lsn]`
    /// request. First drop everything below `from_lsn`'s segment — the candidate
    /// already restored `[0, from)` from S3, and stale low cruft from a prior failover
    /// must not anchor the run. Then, from the lowest remaining segment, take the
    /// maximal gap-free run and stop at the in-flight segment (the one holding
    /// `to_lsn`); nothing above it matters.
    ///
    /// We do NOT require the run to start exactly at `from`'s segment: when the
    /// disk manager has pruned `[from, lowest)` (it only prunes ARCHIVED segments), the
    /// candidate bridges that gap from the S3 archive, so delivering `[lowest, to]` is
    /// correct — the common standby-behind shape (the lagging `from` sits below
    /// `last_archived`, which the disk manager pruned).
    fn build_durable_sequence(
        segs: &[RetainedSeg],
        from_lsn: u64,
        to_lsn: u64,
        seg_size: u64,
    ) -> Vec<RetainedSeg> {
        // 1. Calculate first and last segments
        let index = |s: &RetainedSeg| s.name.start_lsn(seg_size) / seg_size;
        let (from_seg, gate_seg) = (from_lsn / seg_size, to_lsn / seg_size);

        // 2. Sort segments starting with from_seg
        let mut anchored: Vec<RetainedSeg> = segs
            .iter()
            .filter(|&s| index(s) >= from_seg)
            .cloned()
            .collect();
        anchored.sort_by_key(|s| index(s));

        // 3. Walk the maximal contiguous run, stopping before the first hole and at the gate.
        let mut run: Vec<RetainedSeg> = Vec::new();
        for s in anchored {
            let i = index(&s);
            if run.last().is_some_and(|prev| i != index(prev) + 1) {
                break; // hole: every segment above is an orphan the candidate can't reach
            }
            run.push(s);
            if i == gate_seg {
                break; // the in-flight (gate) segment tops the run
            }
        }
        run
    }
}

/// Build the archive-object body for a file
fn archive_object_body(
    settings: &WalrusSettings,
    file: fs::File,
    size: u64,
) -> (compression::AsyncReader, Option<u64>) {
    let method = settings.compression;
    let reader: compression::AsyncReader = settings.throttle_disk(Box::pin(file));
    let compressed = compression::encode(method, reader, settings.compression_level);
    let encrypted = settings.encrypt(compressed);
    let body = settings.throttle_network(encrypted);

    // Size hint only when neither compression nor encryption varies length.
    let size_hint = if matches!(method, compression::Method::None) && settings.crypter.is_none() {
        Some(size)
    } else {
        None
    };
    (body, size_hint)
}

/// The timeline of the retained segment whose LSN range contains `lsn` (the
/// in-flight gate segment). `None` when no retained segment covers it. (An LSN
/// carries no timeline of its own, so it's resolved via the covering segment.)
/// Resolve the timeline of the segment covering `lsn`, preferring the latest timeline.
fn timeline_from_lsn(segs: &[RetainedSeg], lsn: u64, seg_size: u64) -> Option<u32> {
    segs.iter()
        .filter(|s| {
            let start = s.name.start_lsn(seg_size);
            lsn >= start && lsn < start + seg_size
        })
        .map(|s| s.name.timeline)
        .max()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const SEG: u64 = 16 * 1024 * 1024; // 16 MiB

    /// Build a RetainedSeg for timeline 1, global segment `g` (16 MiB segs).
    fn seg(g: u64) -> RetainedSeg {
        let log_id = (g * SEG) >> 32;
        let seg_no = ((g * SEG) & 0xFFFF_FFFF) / SEG;
        let name =
            SegmentName::parse(&format!("{:08X}{:08X}{:08X}", 1u32, log_id, seg_no)).unwrap();
        RetainedSeg {
            path: PathBuf::from(format!("/x/{}", name.format())),
            name,
        }
    }

    fn lsn_in(g: u64, off: u64) -> u64 {
        g * SEG + off
    }

    #[test]
    fn seg_start_lsn_roundtrips() {
        assert_eq!(seg(5).name.start_lsn(SEG), 5 * SEG);
        assert_eq!(seg(5).name.timeline, 1);
    }

    #[test]
    fn build_durable_sequence_stops_before_a_hole_below_the_gate() {
        // 3,4 then a hole (no 5), gate is inside 6 → run stops at 4; 6 unreachable.
        // from = 0 (unanchored), so the whole retained run is considered.
        let segs = [seg(3), seg(4), seg(6)];
        let run = Uploader::build_durable_sequence(&segs, 0, lsn_in(6, 0), SEG);
        let starts: Vec<u64> = run.iter().map(|s| s.name.start_lsn(SEG) / SEG).collect();
        assert_eq!(starts, vec![3, 4]);
    }

    #[test]
    fn build_durable_sequence_takes_whole_run_when_gate_beyond_retained() {
        // gate beyond all retained segments → no in-flight; take the whole run.
        let segs = [seg(3), seg(4)];
        let run = Uploader::build_durable_sequence(&segs, 0, lsn_in(9, 0), SEG);
        let starts: Vec<u64> = run.iter().map(|s| s.name.start_lsn(SEG) / SEG).collect();
        assert_eq!(starts, vec![3, 4]);
    }

    #[test]
    fn build_durable_sequence_anchors_at_from_dropping_stale_low_cruft() {
        // The total-loss shape: a stale low segment (3) left from a prior
        // failover, a pruned hole, then the real tail (10,11,12). from is in 10.
        // An unanchored run from the lowest (3) would stop at the hole → gate 4.
        // build_durable_sequence anchors at `from`, dropping 3, and delivers 10..=12.
        let segs = [seg(3), seg(10), seg(11), seg(12)];
        let run = Uploader::build_durable_sequence(&segs, lsn_in(10, 0), lsn_in(12, 4096), SEG);
        let starts: Vec<u64> = run.iter().map(|s| s.name.start_lsn(SEG) / SEG).collect();
        assert_eq!(starts, vec![10, 11, 12]);
    }

    #[test]
    fn build_durable_sequence_delivers_above_from_when_from_was_pruned() {
        // standby-behind shape: the candidate's `from` (in 10) was archived and
        // pruned, so the lowest retained is 11. The candidate bridges [from, 11)
        // from the S3 archive, so we deliver the retained contiguous tail 11..=12
        // (the old gap-at-from guard wrongly returned empty here → RPO loss).
        let segs = [seg(11), seg(12)];
        let run = Uploader::build_durable_sequence(&segs, lsn_in(10, 0), lsn_in(12, 0), SEG);
        let starts: Vec<u64> = run.iter().map(|s| s.name.start_lsn(SEG) / SEG).collect();
        assert_eq!(starts, vec![11, 12]);
    }

    #[test]
    fn build_durable_sequence_from_zero_is_unanchored() {
        // from = 0 (absent fromLsn) → no anchor: take the contiguous run from the
        // lowest segment, stopping at the in-flight (gate) segment.
        let segs = [seg(3), seg(4), seg(5)];
        let run = Uploader::build_durable_sequence(&segs, 0, lsn_in(5, 4096), SEG);
        let starts: Vec<u64> = run.iter().map(|s| s.name.start_lsn(SEG) / SEG).collect();
        assert_eq!(starts, vec![3, 4, 5]);
    }

    #[test]
    fn build_durable_sequence_stops_at_a_hole_within_the_needed_range() {
        // Anchored at from (in 10), but a hole at 11 → honest stop at 10; the
        // gate stays below `to` (RPO>0 reported truthfully, not over-claimed).
        let segs = [seg(10), seg(12)];
        let run = Uploader::build_durable_sequence(&segs, lsn_in(10, 0), lsn_in(12, 4096), SEG);
        let starts: Vec<u64> = run.iter().map(|s| s.name.start_lsn(SEG) / SEG).collect();
        assert_eq!(starts, vec![10]);
    }

    #[test]
    fn timeline_from_lsn_finds_the_gate_segment() {
        let segs = [seg(3), seg(4), seg(5)];
        assert_eq!(timeline_from_lsn(&segs, lsn_in(4, 10), SEG), Some(1));
        // beyond all retained → None
        assert_eq!(timeline_from_lsn(&segs, lsn_in(99, 0), SEG), None);
    }

    /// Build a RetainedSeg on an explicit timeline, so overlapping windows can be modelled.
    fn seg_tl(tl: u32, g: u64, partial: bool) -> RetainedSeg {
        let log_id = (g * SEG) >> 32;
        let seg_no = ((g * SEG) & 0xFFFF_FFFF) / SEG;
        let name = SegmentName::parse(&format!("{tl:08X}{log_id:08X}{seg_no:08X}")).unwrap();
        let suffix = if partial { ".partial" } else { "" };
        RetainedSeg {
            path: PathBuf::from(format!("/x/{}{}", name.format(), suffix)),
            name,
        }
    }

    /// A timeline switch leaves the retired timeline's abandoned partial describing the
    /// SAME LSN window as the live timeline's segment. Resolution must pick the live
    /// (highest) timeline regardless of iteration order, or `upload_tail` ships WAL from a
    /// diverged history as the recovery tail.
    #[test]
    fn timeline_from_lsn_prefers_the_live_timeline_on_overlapping_windows() {
        let gate = lsn_in(7, 128);

        // retired partial first in iteration order
        let segs = [seg_tl(3, 7, true), seg_tl(4, 7, false)];
        assert_eq!(timeline_from_lsn(&segs, gate, SEG), Some(4));

        // and with the order reversed — the result must not depend on readdir order
        let segs = [seg_tl(4, 7, false), seg_tl(3, 7, true)];
        assert_eq!(timeline_from_lsn(&segs, gate, SEG), Some(4));

        // three-deep history resolves to the newest
        let segs = [seg_tl(2, 7, true), seg_tl(5, 7, false), seg_tl(3, 7, true)];
        assert_eq!(timeline_from_lsn(&segs, gate, SEG), Some(5));
    }

    #[tokio::test]
    async fn list_retained_collects_bare_and_partial_skips_others() {
        let dir = tempfile::tempdir().unwrap();
        let bare = SegmentName::parse("000000010000000000000003")
            .unwrap()
            .format();
        let partial = SegmentName::parse("000000010000000000000004")
            .unwrap()
            .format();
        std::fs::write(dir.path().join(&bare), b"x").unwrap();
        std::fs::write(dir.path().join(format!("{partial}.partial")), b"x").unwrap();
        std::fs::write(dir.path().join("00000001.history"), b"x").unwrap();
        std::fs::write(dir.path().join("garbage.txt"), b"x").unwrap();
        // The recovery watermark is sidecar metadata, never an uploadable segment
        std::fs::write(dir.path().join("recovery.mark"), b"x").unwrap();

        let mut got = DiskFs::new(dir.path().to_path_buf(), SEG)
            .list_retained()
            .await
            .unwrap();
        got.sort_by_key(|s| s.name.start_lsn(SEG));
        let names: Vec<String> = got.iter().map(|s| s.name.format()).collect();
        assert_eq!(names, vec![bare, partial]);
    }

    #[tokio::test]
    async fn list_retained_missing_dir_is_empty() {
        let got = DiskFs::new(PathBuf::from("/no/such/dir/walrus-test"), SEG)
            .list_retained()
            .await
            .unwrap();
        assert!(got.is_empty());
    }
}

#[cfg(test)]
mod fallback_tests {
    use super::*;
    use std::sync::Arc;
    use walrus::storage::DynStorage;

    fn seg(n: u32) -> SegmentName {
        SegmentName {
            timeline: 1,
            log_id: 0,
            seg_no: n,
        }
    }

    /// An uploader over a fresh tempdir seeded with complete (16-byte) segments
    /// `segs`, backed by a `store/` subdir so create-if-absent PUTs land there and
    /// never collide with the retained segments (a non-recursive scan skips the dir).
    fn uploader_with(dir: &std::path::Path, segs: &[u32]) -> Uploader {
        for n in segs {
            std::fs::write(dir.join(seg(*n).format()), vec![0u8; 16]).unwrap();
        }
        let disk = DiskFs::new(dir.to_path_buf(), 16);
        let store: DynStorage = Arc::new(crate::listener::test_support::CreateIfAbsentFs::new(
            dir.join("store"),
        ));
        Uploader::new(store, WalrusSettings::default(), disk)
    }

    fn stamp_in(dir: &std::path::Path) -> Option<serde_json::Value> {
        let raw = std::fs::read(dir.join("store").join(STAMP_KEY)).ok()?;
        Some(serde_json::from_slice(&raw).unwrap())
    }

    #[tokio::test]
    async fn stamp_uploads_the_tail_then_records_its_frontier() {
        let dir = tempfile::tempdir().unwrap();
        let up = uploader_with(dir.path(), &[1]); // LSNs 16..32
        up.upload_and_write_stamp(1, 0, 20, || true).await.unwrap();
        assert!(dir.path().join("store/dr-tail").exists(), "tail first");
        assert_eq!(
            stamp_in(dir.path()).unwrap(),
            serde_json::json!({"timeline": 1, "frontier": "0/14"})
        );

        up.remove_stamp().await.unwrap();
        assert!(stamp_in(dir.path()).is_none());
        up.remove_stamp().await.unwrap(); // already gone is fine
    }

    #[tokio::test]
    async fn removing_the_stamp_needs_no_head() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(seg(1).format()), vec![0u8; 16]).unwrap();
        let store: DynStorage = Arc::new(
            crate::listener::test_support::CreateIfAbsentFs::new(dir.path().join("store"))
                .forbidding_head(),
        );
        let disk = DiskFs::new(dir.path().to_path_buf(), 16);
        let up = Uploader::new(store, WalrusSettings::default(), disk);
        up.upload_and_write_stamp(1, 0, 20, || true).await.unwrap();

        up.remove_stamp().await.unwrap();
        assert!(stamp_in(dir.path()).is_none());
        up.remove_stamp().await.unwrap();
    }

    #[tokio::test]
    async fn a_restart_reads_the_stamped_frontier() {
        let dir = tempfile::tempdir().unwrap();
        let up = uploader_with(dir.path(), &[1]);
        assert_eq!(up.read_stamp().await.unwrap(), None, "no stamp");

        up.upload_and_write_stamp(1, 0, 20, || true).await.unwrap();
        assert_eq!(up.read_stamp().await.unwrap(), Some(20));
    }

    #[tokio::test]
    async fn stamp_writes_nothing_when_the_tail_is_short() {
        let dir = tempfile::tempdir().unwrap();
        let up = uploader_with(dir.path(), &[1]);
        assert!(
            up.upload_and_write_stamp(1, 0, 40, || true).await.is_err(),
            "40 is past what we hold"
        );
        assert!(stamp_in(dir.path()).is_none());
    }

    /// An earlier run's stamp stays until the loop asks: empty-disk restarts serve it.
    #[tokio::test]
    async fn the_stamper_leaves_an_earlier_runs_stamp_until_asked() {
        let dir = tempfile::tempdir().unwrap();
        let up = uploader_with(dir.path(), &[1]);
        up.upload_and_write_stamp(1, 0, 20, || true).await.unwrap();
        let shared = SharedState::default();
        let run = up.run_stamper(&shared);
        let _ = tokio::time::timeout(Duration::from_millis(500), run).await;
        assert!(stamp_in(dir.path()).is_some());
    }

    fn ask(shared: &SharedState, requested: u64) {
        shared.requested_stamp_frontier.store(requested, SeqCst);
        shared.stamp_request_changed.notify_one();
    }

    async fn eventually(done: impl Fn() -> bool) {
        while !done() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn the_stamper_stamps_then_deletes_on_request() {
        let dir = tempfile::tempdir().unwrap();
        let up = uploader_with(dir.path(), &[1]);
        let shared = SharedState::default();
        shared.stamp_timeline.store(1, SeqCst);
        let checks = async {
            ask(&shared, 20);
            eventually(|| stamp_in(dir.path()).is_some()).await;
            assert_eq!(stamp_in(dir.path()).unwrap()["frontier"], "0/14");
            ask(&shared, 0);
            eventually(|| shared.persisted_stamp_frontier.load(SeqCst) == 0).await;
            assert!(stamp_in(dir.path()).is_none());
        };
        tokio::select! {
            _ = up.run_stamper(&shared) => unreachable!(),
            r = tokio::time::timeout(Duration::from_secs(5), checks) => r.unwrap(),
        }
    }

    #[tokio::test]
    async fn a_refused_claim_writes_no_stamp() {
        let dir = tempfile::tempdir().unwrap();
        let up = uploader_with(dir.path(), &[1]);
        let stamped = up.upload_and_write_stamp(1, 0, 20, || false);
        assert!(!stamped.await.unwrap());
        assert!(stamp_in(dir.path()).is_none());
    }

    #[tokio::test]
    async fn stamp_trusts_what_the_primary_already_archived() {
        let dir = tempfile::tempdir().unwrap();
        let up = uploader_with(dir.path(), &[1]);
        up.upload_and_write_stamp(1, 32, 20, || true).await.unwrap();
        assert!(
            !dir.path().join("store/dr-tail").exists(),
            "archived WAL isn't re-uploaded"
        );
        assert_eq!(stamp_in(dir.path()).unwrap()["frontier"], "0/14");
    }

    #[tokio::test]
    async fn archives_above_gate_skips_self_archived_and_caps() {
        let dir = tempfile::tempdir().unwrap();
        let up = uploader_with(dir.path(), &[1, 2, 3, 4, 5]);
        // 3 is already self-archived; primary gate at 1 → candidates are 2, 4, 5.
        up.disk.mark_archived(&seg(3)).await.unwrap();

        // Cap at 2 → only the two lowest candidates (2, 4) upload this pass; 5 waits.
        let o = up
            .archive_completed_segments(Some(seg(1)), 2)
            .await
            .unwrap();
        assert_eq!((o.uploaded, o.skipped), (2, 0));
        assert!(!o.drained, "the batch filled, so 5 may still be waiting");

        // 2 and 4 now carry `.done` markers (plus the pre-existing 3); 1 is below the
        // gate and 5 is beyond the cap, so neither is archived.
        let archived = up.disk.list_archived().await.unwrap();
        assert_eq!(archived.len(), 3);
        assert!(archived.contains(&seg(2)));
        assert!(archived.contains(&seg(3)));
        assert!(archived.contains(&seg(4)));
        assert!(!archived.contains(&seg(1)) && !archived.contains(&seg(5)));
    }

    /// A gate from a NEWER timeline must not exclude an older timeline's backlog.
    /// SegmentName orders timeline-first, so a plain `s > gate` comparison drops every
    /// old-timeline segment — which is why a dr-tail failover left them un-archived
    /// forever. These are exactly the segments that fill the hole.
    #[tokio::test]
    async fn archive_completed_segments_ignores_a_gate_from_a_newer_timeline() {
        let dir = tempfile::tempdir().unwrap();
        let up = uploader_with(dir.path(), &[1, 2, 3]); // timeline 1
        let newer_timeline_gate = SegmentName {
            timeline: 3,
            log_id: 0,
            seg_no: 0,
        };

        let o = up
            .archive_completed_segments(Some(newer_timeline_gate), 128)
            .await
            .unwrap();

        assert_eq!(
            (o.uploaded, o.skipped),
            (3, 0),
            "a newer-timeline gate proves nothing about timeline 1"
        );
    }

    /// The whole bug in one test: complete segments reach the MAIN archive, the
    /// zero-padded in-flight partial reaches ONLY dr-tail. Under create-if-absent a
    /// partial at a bare `wal_005/` key could never be replaced, so this is the
    /// difference between fixing the hole and poisoning the archive.
    #[tokio::test]
    async fn archive_phase_promotes_complete_segments_and_never_the_partial() {
        let dir = tempfile::tempdir().unwrap();
        let up = uploader_with(dir.path(), &[1, 2, 3]);
        // The in-flight segment: full-size on disk (pre-extended) but still `.partial`.
        std::fs::write(
            dir.path().join(format!("{}.partial", seg(4).format())),
            vec![0u8; 16],
        )
        .unwrap();

        // What `POST /v1/upload` does, then what the armed sweep does.
        up.upload_tail(0, 4 * 16).await.unwrap();
        let archived = up
            .archive_completed_segments(None, 128)
            .await
            .unwrap()
            .uploaded;

        // dr-tail carries all four, the partial under its BARE name (what the candidate
        // replays); the main archive carries only the three complete ones.
        let dr_tail = objects_under(dir.path(), "dr-tail/wal_005");
        let main = objects_under(dir.path(), "wal_005");
        assert_eq!(dr_tail.len(), 4, "dr-tail: {dr_tail:?}");
        assert!(dr_tail.iter().any(|k| k.starts_with(&seg(4).format())));
        assert_eq!(archived, 3);
        assert_eq!(main.len(), 3, "main archive: {main:?}");
        assert!(
            !main.iter().any(|k| k.starts_with(&seg(4).format())),
            "the partial must never reach the main archive: {main:?}"
        );
        // No `.done` for the partial either — it is not durable in the shared archive.
        assert!(!up.disk.list_archived().await.unwrap().contains(&seg(4)));
    }

    /// A recoverability failure must never become an RPO failure. Here that is
    /// structural — the archive runs on a later sweep, not in the request — so this
    /// pins the other half: a totally failing create-if-absent leaves the dr-tail
    /// objects and gate untouched, and reports nothing archived.
    #[tokio::test]
    async fn a_failing_main_archive_leaves_the_dr_tail_result_intact() {
        let dir = tempfile::tempdir().unwrap();
        let baseline = uploader_with(dir.path(), &[1, 2, 3])
            .upload_tail(0, 3 * 16)
            .await
            .unwrap();

        // Same content, but create-if-absent now fails for every key.
        let dir2 = tempfile::tempdir().unwrap();
        for n in [1u32, 2, 3] {
            std::fs::write(dir2.path().join(seg(n).format()), vec![0u8; 16]).unwrap();
        }
        let failing: DynStorage = Arc::new(crate::listener::test_support::PutIfAbsentFails::new(
            dir2.path().join("store"),
        ));
        let up2 = Uploader::new(
            failing,
            WalrusSettings::default(),
            DiskFs::new(dir2.path().to_path_buf(), 16),
        );

        let tail = up2.upload_tail(0, 3 * 16).await.unwrap();
        let o = up2.archive_completed_segments(None, 128).await.unwrap();

        assert_eq!(
            tail, baseline,
            "dr-tail result must be unaffected by the archive lane"
        );
        assert_eq!((o.uploaded, o.skipped), (0, 0));
        assert!(
            !o.drained,
            "a failed PUT must not report the backlog drained"
        );
        // Nothing was marked durable, so the next sweep retries the whole backlog.
        assert!(up2.disk.list_archived().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn upload_tail_resumes_above_the_mark_and_re_puts_the_grown_gate() {
        let dir = tempfile::tempdir().unwrap();
        let up = uploader_with(dir.path(), &[1, 2]);
        assert_eq!(
            up.upload_tail(0, 2 * 16 + 8).await.unwrap(),
            (2, 2 * 16 + 8)
        );

        for n in [3u32, 4] {
            std::fs::write(dir.path().join(seg(n).format()), vec![0u8; 16]).unwrap();
        }

        assert_eq!(
            up.upload_tail(0, 4 * 16 + 8).await.unwrap(),
            (3, 4 * 16 + 8),
            "re-put the gate segment that has since grown, skip everything below it"
        );
    }

    #[tokio::test]
    async fn upload_tail_reports_the_delivered_gate_when_the_segment_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let up = uploader_with(dir.path(), &[1, 2, 3]);
        let gate = 3 * 16 + 8;
        assert_eq!(up.upload_tail(0, gate).await.unwrap(), (3, gate));

        for n in [1u32, 2, 3] {
            std::fs::remove_file(dir.path().join(seg(n).format())).unwrap();
        }

        assert_eq!(
            up.upload_tail(0, gate).await.unwrap(),
            (0, gate),
            "the objects are in S3; losing the local copies must not collapse the gate"
        );
    }

    #[tokio::test]
    async fn upload_tail_ignores_a_mark_from_another_timeline() {
        let dir = tempfile::tempdir().unwrap();
        let up = uploader_with(dir.path(), &[]);
        let newer = SegmentName {
            timeline: 2,
            log_id: 0,
            seg_no: 1,
        };
        std::fs::write(dir.path().join(newer.format()), vec![0u8; 16]).unwrap();
        upload_mark::write(dir.path(), &seg(9), 9 * 16)
            .await
            .unwrap();

        assert_eq!(
            up.upload_tail(0, 16 + 8).await.unwrap(),
            (1, 16 + 8),
            "a timeline-1 mark must not raise a timeline-2 gate"
        );
    }

    #[tokio::test]
    async fn archiving_reports_the_highest_segment_it_made_durable() {
        // The uploader reports it; the disk manager is what merges it into the shared
        // archived gate and persists it. Candidates ascend, so this is the last one.
        let dir = tempfile::tempdir().unwrap();
        let up = uploader_with(dir.path(), &[1, 2, 3]);

        let outcome = up.archive_completed_segments(None, 128).await.unwrap();
        assert_eq!(outcome.updated_gate, Some(seg(3)));

        let empty = uploader_with(&dir.path().join("none"), &[]);
        assert_eq!(
            empty
                .archive_completed_segments(None, 128)
                .await
                .unwrap()
                .updated_gate,
            None,
            "nothing archived, nothing to report"
        );
    }

    /// `.done` short-circuits before any PUT, so a re-armed sweep is free.
    #[tokio::test]
    async fn archive_phase_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let up = uploader_with(dir.path(), &[1, 2, 3]);

        let first = up.archive_completed_segments(None, 128).await.unwrap();
        let second = up.archive_completed_segments(None, 128).await.unwrap();

        assert_eq!((first.uploaded, first.skipped, first.drained), (3, 0, true));
        assert_eq!(
            (second.uploaded, second.skipped, second.drained),
            (0, 0, true),
            "second pass must not re-PUT anything"
        );
        assert_eq!(objects_under(dir.path(), "wal_005").len(), 3);
    }

    /// The archive phase is ungated, so segments from several timelines all land.
    #[tokio::test]
    async fn archive_phase_covers_past_timelines() {
        let dir = tempfile::tempdir().unwrap();
        let up = uploader_with(dir.path(), &[1]);
        for tl in [2u32, 3] {
            let s = SegmentName {
                timeline: tl,
                log_id: 0,
                seg_no: 1,
            };
            std::fs::write(dir.path().join(s.format()), vec![0u8; 16]).unwrap();
        }

        let uploaded = up
            .archive_completed_segments(None, 128)
            .await
            .unwrap()
            .uploaded;

        assert_eq!(uploaded, 3, "one segment per timeline");
        assert_eq!(objects_under(dir.path(), "wal_005").len(), 3);
    }

    /// Object keys written under `store/<prefix>/`, filenames only.
    fn objects_under(dir: &std::path::Path, prefix: &str) -> Vec<String> {
        let root = dir.join("store").join(prefix);
        let Ok(rd) = std::fs::read_dir(&root) else {
            return vec![];
        };
        let mut out: Vec<String> = rd
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_file())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        out.sort();
        out
    }
}
