//! Object-storage upload for retained WAL.
//! Uploads in 2 modes:
//! - **DR-tail** ([`Uploader::upload_tail`], behind `POST /v1/upload`). Uploads
//!   retained wal, including partial file to disaster recovery tail.
//! - **Fallback archival** ([`Uploader::archive_gap`]) — Uploads earlier files
//!   in the locally retained folder to keep disk space under control.

use std::path::Path;

use anyhow::{Context, Result};
use tokio::fs;

use walrus::compression;
use walrus::config::Settings as WalrusSettings;
use walrus::pg;
use walrus::pg::wal::segment::SegmentName;
use walrus::storage::{DynStorage, PutIfAbsentOutcome};

use super::localstore::{DiskFs, RetainedSeg};

/// The dedicated DR-tail prefix under `WALG_S3_PREFIX`.
const DR_TAIL_SUBDIR: &str = "dr-tail";

/// How a segment object is written: `Overwrite` (DR-tail, last-write-wins) vs
/// `IfAbsent` (fallback archival, create-if-absent — never clobber the primary).
#[derive(Clone, Copy)]
enum PutMode {
    Overwrite,
    IfAbsent,
}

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
    /// `(objects_written, durable_contiguous_gate)`. The gate is 0 when nothing
    /// durable can be offered (no retained segment covers `to_lsn`, or a gap at
    /// the candidate's replay start `from_lsn`).
    pub(crate) async fn upload_tail(&self, from_lsn: u64, to_lsn: u64) -> Result<(usize, u64)> {
        let all = self
            .disk
            .list_retained()
            .await
            .context("list retained segments")?;
        if all.is_empty() {
            return Ok((0, 0));
        }

        // The gate lives on the in-flight segment's timeline. Restrict the walk to
        // THAT timeline: a candidate promoting on the new timeline replays it
        // contiguously, and mixing old-timeline partials (from a prior failover)
        // would fabricate a false gap or let a stale segment masquerade. (An LSN
        // carries no timeline, so it's resolved via the retained segment covering it.)
        let Some(gate_timeline) = timeline_from_lsn(&all, to_lsn, self.seg_size) else {
            tracing::warn!(
                target = "sync_replica_api",
                "dr-tail: no retained segment contains gate {to_lsn:#x}; reporting empty gate"
            );
            return Ok((0, 0));
        };

        let on_timeline: Vec<RetainedSeg> = all
            .into_iter()
            .filter(|s| s.name.timeline == gate_timeline)
            .collect();

        // The contiguous run to upload, anchored at `from_lsn` (the candidate's
        // replay start — it already has `[0, from)` from S3).
        let run = Self::build_durable_sequence(&on_timeline, from_lsn, to_lsn, self.seg_size);
        let mut uploaded_cnt = 0usize;
        let mut durable_ceiling = 0u64;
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
            // Raise the durable gate to this segment's end; the final `.min(to_lsn)`
            // below trims the in-flight (partial) gate segment back to the requested
            // frontier, so the per-segment value needs no special-casing here.
            durable_ceiling = segment.name.start_lsn(self.seg_size) + self.seg_size;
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
    /// archived, in ascending order, each via a create-if-absent PUT. Returns
    /// `(uploaded, skipped_already_present)`; stops at the first hard PUT error (the
    /// next sweep retries from there). Each success drops the segment's `<seg>.done`
    /// marker so the disk manager can free the local copy and a restart won't re-upload
    /// it (the marker set is read back from disk).
    ///
    /// `max_segments` bounds the batch so a slow object store can't stall the disk manager's
    /// disk-reclaim work (prune + hard-cap + back-pressure) that runs after it — the
    /// next sweep resumes the backlog where this one stopped. The disk manager decides
    /// *when* to call this (archiver-stall detection); see
    /// [`crate::listener::localstore::DiskManager`].
    pub(crate) async fn archive_completed_segments(
        &self,
        last_archived: Option<SegmentName>,
        max_segments: usize,
    ) -> Result<(usize, usize)> {
        let retained = self
            .disk
            .list_complete()
            .await
            .context("scan retained segments")?;
        let already = self.disk.list_archived().await?;

        // Candidates: complete segments strictly beyond the primary's archived gate
        // (or all of them when it has archived nothing) that we haven't archived
        // ourselves, capped at `max_segments`. `retained` is sorted ascending, so the
        // cap keeps the lowest (oldest) segments — the ones nearest the prune frontier.
        let candidates = retained
            .iter()
            .copied()
            .filter(|s| last_archived.is_none_or(|gate| *s > gate))
            .filter(|s| !already.contains(s))
            .take(max_segments);

        let mut uploaded = 0usize;
        let mut skipped = 0usize;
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
        }
        Ok((uploaded, skipped))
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
/// Resolve the timeline of the segment covering `lsn`, preferring the HIGHEST timeline
/// when several match.
///
/// LSN windows repeat across timelines: at a switch at LSN X in segment S, the retired
/// timeline's abandoned `<oldTL><S>.partial` and the live `<newTL><S>` describe the
/// *identical* 16 MiB window. A `find_map` over `list_retained()` therefore returned
/// whichever `read_dir` happened to yield first — possibly the dead timeline, whose
/// segments `upload_tail` would then ship as the recovery tail, handing the candidate WAL
/// from a diverged history. The live timeline is always the numerically highest, so pick
/// that.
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
        // deliverable_run anchors at `from`, dropping 3, and delivers 10..=12.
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

    /// Retired-timeline partials are the leak: nothing else deletes them (the pruner walks
    /// complete segments only) and they are excluded from the retention accounting. The
    /// live timeline's in-flight partial and every completed segment must survive.
    #[tokio::test]
    async fn prune_stale_partials_removes_only_retired_timeline_partials() {
        let dir = tempfile::tempdir().unwrap();
        let w = |n: &str| std::fs::write(dir.path().join(n), b"x").unwrap();

        w("000000010000000000000003.partial"); // retired tl 1 → remove
        w("000000020000000000000007.partial"); // retired tl 2 → remove
        w("000000020000000000000005"); // completed on tl 2 → KEEP (archive material)
        w("000000030000000000000009.partial"); // live tl 3 in-flight → KEEP
        w("00000003000000000000000A"); // completed on live tl → KEEP
        w("00000001.history"); // not a segment → untouched

        let fs = DiskFs::new(dir.path().to_path_buf(), SEG);
        assert_eq!(fs.prune_stale_partials().await.unwrap(), 2);

        let mut left: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(
            left,
            vec![
                "00000001.history".to_string(),
                "000000020000000000000005".to_string(),
                "000000030000000000000009.partial".to_string(),
                "00000003000000000000000A".to_string(),
            ]
        );

        // Idempotent: a second pass finds nothing more to do.
        assert_eq!(fs.prune_stale_partials().await.unwrap(), 0);
    }

    /// A single-timeline receiver must never have its in-flight partial collected.
    #[tokio::test]
    async fn prune_stale_partials_keeps_everything_on_one_timeline() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("000000010000000000000003"), b"x").unwrap();
        std::fs::write(dir.path().join("000000010000000000000004.partial"), b"x").unwrap();

        let fs = DiskFs::new(dir.path().to_path_buf(), SEG);
        assert_eq!(fs.prune_stale_partials().await.unwrap(), 0);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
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

    #[tokio::test]
    async fn archives_above_gate_skips_self_archived_and_caps() {
        let dir = tempfile::tempdir().unwrap();
        let up = uploader_with(dir.path(), &[1, 2, 3, 4, 5]);
        // 3 is already self-archived; primary gate at 1 → candidates are 2, 4, 5.
        up.disk.mark_archived(&seg(3)).await.unwrap();

        // Cap at 2 → only the two lowest candidates (2, 4) upload this pass; 5 waits.
        let (uploaded, skipped) = up
            .archive_completed_segments(Some(seg(1)), 2)
            .await
            .unwrap();
        assert_eq!((uploaded, skipped), (2, 0));

        // 2 and 4 now carry `.done` markers (plus the pre-existing 3); 1 is below the
        // gate and 5 is beyond the cap, so neither is archived.
        let archived = up.disk.list_archived().await.unwrap();
        assert_eq!(archived.len(), 3);
        assert!(archived.contains(&seg(2)));
        assert!(archived.contains(&seg(3)));
        assert!(archived.contains(&seg(4)));
        assert!(!archived.contains(&seg(1)) && !archived.contains(&seg(5)));
    }
}
