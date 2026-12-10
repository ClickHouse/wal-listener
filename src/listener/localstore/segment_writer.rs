//! The synchronous WAL segment writer.
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use anyhow::{Context, Result};

use walrus::pg::backup::format_pg_lsn;
use walrus::pg::wal::segment::SegmentName;

use super::{DiskFs, recovery_mark};

pub(crate) struct SyncSegmentWriter {
    seg_size: u64,
    timeline: u32,
    disk: DiskFs,
    current: Option<CurrentSegment>,
    /// Highest WAL LSN received (write position). Reset to the restart LSN on a
    /// timeline switch / reconnect.
    received_lsn: u64,
    /// End of last segment fsynced by rotation
    rotated_lsn: u64,
    /// fsyncs while streaming (batch syncs and rotations) and their total time.
    /// Session-end finalizes are left out: no commit waits on them.
    pub(crate) fsyncs: u64,
    pub(crate) fsync_us: u64,
}

/// In-progress segment, written to `<seg>.partial`; renamed to bare `<seg>`
/// only once full
struct CurrentSegment {
    name: SegmentName,
    file: std::fs::File,
    bytes_written: u64,
}

impl SyncSegmentWriter {
    pub(crate) fn new(timeline: u32, disk: DiskFs, start_lsn: u64) -> Result<Self> {
        std::fs::create_dir_all(disk.root())
            .with_context(|| format!("create_dir_all {}", disk.root().display()))?;
        Ok(Self {
            seg_size: disk.seg_size(),
            timeline,
            disk,
            current: None,
            received_lsn: start_lsn,
            rotated_lsn: 0,
            fsyncs: 0,
            fsync_us: 0,
        })
    }

    fn count_fsync(&mut self, started: Instant) {
        self.fsyncs += 1;
        self.fsync_us += started.elapsed().as_micros() as u64;
    }

    fn segment_for_lsn(&self, lsn: u64) -> SegmentName {
        let seg_no = lsn / self.seg_size;
        let xlog_segs_per_xlog_id = 0x1_0000_0000u64 / self.seg_size;
        SegmentName {
            timeline: self.timeline,
            log_id: (seg_no / xlog_segs_per_xlog_id) as u32,
            seg_no: (seg_no % xlog_segs_per_xlog_id) as u32,
        }
    }

    /// Write `data` starting at `start_lsn`, splitting across segment boundaries
    /// and rotating (fsync + rename, retain) each completed segment. Writes are
    /// positioned by absolute offset — never seek+append — so a reconnect at a
    /// non-zero offset leaves the zero pad intact.
    pub(crate) fn write(&mut self, start_lsn: u64, data: &[u8]) -> Result<()> {
        let mut lsn = start_lsn;
        let mut data = data;
        while !data.is_empty() {
            self.ensure_current(lsn)?;
            let cur = self.current.as_mut().expect("ensure_current set it");
            let cur_seg_start = cur.name.start_lsn(self.seg_size);
            let cur_seg_end = cur_seg_start + self.seg_size;
            let offset_in_seg = lsn - cur_seg_start;
            let space_left = cur_seg_end - lsn;
            let chunk_len = std::cmp::min(space_left as usize, data.len());
            cur.file
                .write_all_at(&data[..chunk_len], offset_in_seg)
                .context("write WAL chunk")?;
            cur.bytes_written = (offset_in_seg + chunk_len as u64).max(cur.bytes_written);
            lsn += chunk_len as u64;
            data = &data[chunk_len..];
            if offset_in_seg + chunk_len as u64 == self.seg_size {
                self.rotate()?;
            }
        }
        self.received_lsn = self.received_lsn.max(lsn);
        Ok(())
    }

    fn ensure_current(&mut self, lsn: u64) -> Result<()> {
        if let Some(cur) = self.current.as_ref() {
            let seg_start = cur.name.start_lsn(self.seg_size);
            if lsn >= seg_start && lsn < seg_start + self.seg_size {
                return Ok(());
            }
            tracing::warn!(
                target = "wal_receive",
                "rotating partial segment {} ({} bytes written, target {})",
                cur.name.format(),
                cur.bytes_written,
                self.seg_size
            );
            self.rotate()?;
        }
        let seg = self.segment_for_lsn(lsn);

        // Clear the recovery mark once new writes starting.
        recovery_mark::clear(self.disk.root());
        let file = self.disk.create_partial(seg)?;
        self.current = Some(CurrentSegment {
            name: seg,
            file,
            bytes_written: 0,
        });
        Ok(())
    }

    /// fsync the full segment and publish `<seg>.partial` -> `<seg>` (retain).
    fn rotate(&mut self) -> Result<()> {
        let Some(cur) = self.current.take() else {
            return Ok(());
        };
        let CurrentSegment { name, file, .. } = cur;
        let started = Instant::now();
        file.sync_all()?;
        self.count_fsync(started);
        drop(file);
        self.disk.complete_partial(name)?;
        self.rotated_lsn = name.start_lsn(self.seg_size) + self.seg_size;
        tracing::info!(
            target = "wal_receive",
            "segment {} complete, retained",
            name.format()
        );
        Ok(())
    }

    /// fdatasync the open partial and raise the durable `frontier` to the synced
    /// write cursor.
    pub(crate) fn sync(&mut self, frontier: &AtomicU64) -> Result<u64> {
        // Reconnect resumes from frontier, so a lagging one restreams complete segments
        frontier.fetch_max(self.rotated_lsn, Ordering::Release);
        let Some(cur) = self.current.as_ref() else {
            return Ok(frontier.load(Ordering::Relaxed));
        };
        let durable = cur.name.start_lsn(self.seg_size) + cur.bytes_written;
        let started = Instant::now();
        cur.file.sync_data()?;
        self.count_fsync(started);
        let raised = frontier.fetch_max(durable, Ordering::Release).max(durable);
        Ok(raised)
    }

    /// Finish the in-progress segment on a timeline switch / reconnect, fsync'd
    /// and retained on disk. Returns its start LSN (the resume point).
    pub(crate) fn finalize_partial(&mut self, frontier: &AtomicU64) -> Result<Option<u64>> {
        frontier.fetch_max(self.rotated_lsn, Ordering::Release);
        let Some(cur) = self.current.take() else {
            return Ok(None);
        };
        let CurrentSegment {
            name,
            file,
            bytes_written,
        } = cur;
        file.sync_all()?;
        let start = name.start_lsn(self.seg_size);
        if bytes_written == 0 {
            drop(file);
            self.disk.remove_partial(name);
            recovery_mark::clear(self.disk.root());
            return Ok(Some(start));
        }
        let durable = start + bytes_written;
        // Persist recovery marker.
        if let Err(e) =
            recovery_mark::record(self.disk.root(), &file, &name, durable, bytes_written)
        {
            tracing::warn!(
                target = "wal_receive",
                "record durable watermark for {}: {e:#}",
                name.format()
            );
        }
        drop(file);
        let raised = frontier.fetch_max(durable, Ordering::Release).max(durable);
        tracing::info!(
            target = "wal_receive",
            "retaining partial segment {} ({} bytes of {}), durable frontier {}",
            name.format(),
            bytes_written,
            self.seg_size,
            format_pg_lsn(raised),
        );
        Ok(Some(start))
    }

    /// Re-aim at a new timeline; `finalize_partial` cleared `current`.
    pub(crate) fn reset_for_timeline(&mut self, timeline: u32, restart_lsn: u64) {
        debug_assert!(self.current.is_none());
        self.timeline = timeline;
        self.received_lsn = restart_lsn;
    }

    pub(crate) fn write_position(&self) -> u64 {
        self.received_lsn
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn writer(dir: &std::path::Path, seg_size: u64) -> SyncSegmentWriter {
        SyncSegmentWriter::new(1, DiskFs::new(dir.to_path_buf(), seg_size).unwrap(), 0).unwrap()
    }

    #[test]
    fn write_and_rotate_retains_complete_segment() {
        let dir = tempfile::tempdir().unwrap();
        let seg_size = 16u64;
        let mut w = writer(dir.path(), seg_size);
        w.write(0, &[0xAB; 16]).unwrap(); // fills the segment -> rotate
        let name = w.segment_for_lsn(0).format();
        // completed segment is fsync'd + renamed, retained on disk (no upload)
        assert_eq!(
            std::fs::read(dir.path().join(&name)).unwrap(),
            vec![0xAB; 16],
            "completed segment retained locally"
        );
        assert!(
            !dir.path().join(format!("{name}.partial")).exists(),
            "partial renamed away"
        );
    }

    #[test]
    fn counts_each_real_fsync_including_rotations() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = writer(dir.path(), 16);
        let frontier = AtomicU64::new(0);
        // A full segment rotates inside write(), leaving nothing open to sync.
        w.write(0, &[0xAB; 16]).unwrap();
        w.sync(&frontier).unwrap();
        assert_eq!(w.fsyncs, 1, "the rotation fsyncs; the empty sync does not");
        assert_eq!(frontier.load(Ordering::Relaxed), 16);
        w.write(16, &[0xAB; 4]).unwrap();
        w.sync(&frontier).unwrap();
        assert_eq!(w.fsyncs, 2);
    }

    #[test]
    fn sync_advances_fsyncd_frontier_after_fdatasync() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = writer(dir.path(), 16);
        let frontier = AtomicU64::new(0);
        w.write(0, &[0xAB; 4]).unwrap();
        assert_eq!(
            frontier.load(Ordering::Relaxed),
            0,
            "buffered, not yet fsync'd: frontier must not move"
        );
        let durable = w.sync(&frontier).unwrap();
        assert_eq!(durable, 4);
        assert_eq!(
            frontier.load(Ordering::Relaxed),
            4,
            "frontier = fsync'd write cursor only AFTER sync_data returns"
        );
    }

    #[test]
    fn finalize_partial_retains_partial_segment() {
        let dir = tempfile::tempdir().unwrap();
        let seg_size = 16u64;
        let mut w = writer(dir.path(), seg_size);
        w.write(0, &[0xCD; 4]).unwrap();
        let name = w.current.as_ref().unwrap().name.format();
        let frontier = AtomicU64::new(0);
        let start = w.finalize_partial(&frontier).unwrap();
        assert_eq!(start, Some(0));
        assert_eq!(
            frontier.load(Ordering::Relaxed),
            4,
            "finalize raises the frontier to the durable end of the partial"
        );
        let partial = dir.path().join(format!("{name}.partial"));
        assert!(partial.exists(), "partial retained: {partial:?}");
        assert!(
            !dir.path().join(&name).exists(),
            "incomplete segment must not carry the bare name"
        );
        let meta = std::fs::metadata(&partial).unwrap();
        assert_eq!(meta.len(), seg_size, "partial keeps the zero pad");
    }

    #[test]
    fn finalize_after_rotation_raises_frontier_past_rotated_segment() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = writer(dir.path(), 16);
        w.write(0, &[0xAB; 16]).unwrap();
        let frontier = AtomicU64::new(0);
        assert_eq!(w.finalize_partial(&frontier).unwrap(), None);
        assert_eq!(frontier.load(Ordering::Relaxed), 16);
    }

    #[test]
    fn failed_rotation_leaves_frontier_behind_segment() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = writer(dir.path(), 16);
        w.write(0, &[0xAB; 4]).unwrap();
        let name = w.current.as_ref().unwrap().name.format();
        std::fs::remove_file(dir.path().join(format!("{name}.partial"))).unwrap();
        assert!(w.write(4, &[0xAB; 12]).is_err());
        let frontier = AtomicU64::new(0);
        assert_eq!(w.finalize_partial(&frontier).unwrap(), None);
        assert_eq!(frontier.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn finalize_partial_drops_empty_placeholder() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = writer(dir.path(), 16);
        w.ensure_current(0).unwrap();
        let name = w.current.as_ref().unwrap().name.format();
        let frontier = AtomicU64::new(7);
        assert_eq!(w.finalize_partial(&frontier).unwrap(), Some(0));
        assert_eq!(
            frontier.load(Ordering::Relaxed),
            7,
            "an empty (dropped) partial leaves the frontier untouched"
        );
        assert!(!dir.path().join(&name).exists());
        assert!(!dir.path().join(format!("{name}.partial")).exists());
    }

    #[test]
    fn positioned_write_after_reconnect_preserves_zero_pad() {
        // Simulate a reconnect at a non-zero offset: write at offset 8 into a
        // fresh segment; bytes [0,8) must stay the zero pad (no seek+append).
        let dir = tempfile::tempdir().unwrap();
        let seg_size = 16u64;
        let mut w = writer(dir.path(), seg_size);
        w.write(8, &[0xEF; 4]).unwrap();
        let name = w.current.as_ref().unwrap().name.format();
        w.finalize_partial(&AtomicU64::new(0)).unwrap();
        let bytes = std::fs::read(dir.path().join(format!("{name}.partial"))).unwrap();
        assert_eq!(bytes.len() as u64, seg_size);
        assert!(
            bytes[..8].iter().all(|&b| b == 0),
            "leading zero pad intact"
        );
        assert_eq!(&bytes[8..12], &[0xEF; 4]);
        assert!(
            bytes[12..].iter().all(|&b| b == 0),
            "trailing zero pad intact"
        );
    }

    /// The full restart contract: finalize stamps the LSN it fsync'd through, and
    /// `DiskFs::recover_position` reads that exact frontier back.
    #[tokio::test]
    async fn finalize_partial_records_a_watermark_recover_position_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let seg_size = 16u64;
        let mut w = writer(dir.path(), seg_size);
        w.write(0, &[0xCD; 5]).unwrap();
        let name = w.current.as_ref().unwrap().name;
        w.finalize_partial(&AtomicU64::new(0)).unwrap();

        let body = std::fs::read_to_string(recovery_mark::path(dir.path())).unwrap();
        assert_eq!(
            body.trim(),
            format!("{} 5 {}", name.format(), crc32c::crc32c(&[0xCD; 5])),
            "the mark names the partial, the LSN, and a CRC of its valid prefix"
        );

        let disk = DiskFs::new(dir.path().to_path_buf(), seg_size).unwrap();
        assert_eq!(
            disk.recover_position().await,
            Some(5),
            "restart recovers the fsync'd LSN"
        );
    }

    #[test]
    fn re_initializing_a_segment_clears_the_watermark() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = writer(dir.path(), 16);
        w.write(0, &[0xCD; 5]).unwrap();
        w.finalize_partial(&AtomicU64::new(0)).unwrap();
        assert!(recovery_mark::path(dir.path()).exists());

        // The primary is back: the writer truncates and refills the same segment, so
        // the mark must be gone BEFORE the refill — it no longer describes the file.
        w.ensure_current(0).unwrap();
        assert!(
            !recovery_mark::path(dir.path()).exists(),
            "a stale watermark would claim bytes the refill has not written back"
        );
    }

    #[test]
    fn refilling_a_segment_to_completion_leaves_no_watermark() {
        let dir = tempfile::tempdir().unwrap();
        let seg_size = 16u64;
        let mut w = writer(dir.path(), seg_size);
        w.write(0, &[0xCD; 5]).unwrap();
        let name = w.current.as_ref().unwrap().name;
        w.finalize_partial(&AtomicU64::new(0)).unwrap();
        // Refill and fill the segment: the bare name now proves the whole range.
        w.write(0, &[0xCD; 16]).unwrap();
        assert!(dir.path().join(name.format()).exists());
        assert!(!recovery_mark::path(dir.path()).exists());
    }

    #[test]
    fn write_splits_across_segment_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let seg_size = 16u64;
        let mut w = writer(dir.path(), seg_size);
        // 4 bytes in seg0, then a write that crosses into seg1
        w.write(0, &[0xCD; 4]).unwrap();
        w.write(seg_size, &[0xEF; 4]).unwrap();
        let first = w.segment_for_lsn(0).format();
        // The boundary crossing rotated seg0 (partial) to bare, zero-padded.
        let bytes = std::fs::read(dir.path().join(&first)).unwrap();
        assert_eq!(bytes.len() as u64, seg_size);
        assert_eq!(&bytes[..4], &[0xCD; 4]);
        assert!(bytes[4..].iter().all(|&b| b == 0));
    }
}
