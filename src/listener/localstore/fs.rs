//! Async local-file IO for the receiver's partials directory

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use tokio::fs;

use walrus::pg::wal::segment::{SegmentName, is_wal_filename};

use super::recovery_mark;

/// Suffix of the empty marker file the fallback lane drops next to a segment it has
/// made durable in the shared archive (`<seg>.done`).
const ARCHIVED_MARKER_SUFFIX: &str = ".done";

/// Handle to the receiver's local partials directory. All local-filesystem access
/// expected to use the `localstore` module
#[derive(Clone)]
pub(crate) struct DiskFs {
    root: PathBuf,
    seg_size: u64,
}

/// A retained WAL file paired with its parsed name — a completed bare `<seg>` or
/// the in-flight `<seg>.partial`. `path` is the concrete file to read.
#[derive(Clone, Debug)]
pub(crate) struct RetainedSeg {
    pub path: PathBuf,
    pub name: SegmentName,
}

impl DiskFs {
    pub(crate) fn new(root: PathBuf, seg_size: u64) -> Self {
        Self { root, seg_size }
    }

    pub(crate) fn seg_size(&self) -> u64 {
        self.seg_size
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    /// Absolute path of a completed (bare) segment.
    pub(crate) fn segment_path(&self, name: &SegmentName) -> PathBuf {
        self.root.join(name.format())
    }

    /// Absolute path of a segment's self-archived marker (`<seg>.done`).
    fn marker_path(&self, name: &SegmentName) -> PathBuf {
        self.root
            .join(format!("{}{ARCHIVED_MARKER_SUFFIX}", name.format()))
    }

    /// All retained WAL files: completed AND in-flight `<seg>.partial` files
    pub(crate) async fn list_retained(&self) -> Result<Vec<RetainedSeg>> {
        let mut rd = match fs::read_dir(&self.root).await {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(e).with_context(|| format!("read_dir {}", self.root.display()));
            }
        };
        let mut out = Vec::new();
        while let Some(entry) = rd.next_entry().await? {
            if !entry.file_type().await?.is_file() {
                continue;
            }
            let fname = entry.file_name();
            let Some(fname) = fname.to_str() else {
                continue;
            };
            let seg = fname.strip_suffix(".partial").unwrap_or(fname);
            // bare or stripped-of-.partial must be a 24-hex WAL name
            if !is_wal_filename(seg) {
                continue;
            }
            let Ok(name) = SegmentName::parse(seg) else {
                continue;
            };
            out.push(RetainedSeg {
                path: entry.path(),
                name,
            });
        }
        out.sort_by_key(|s| (s.name.timeline, s.name.start_lsn(self.seg_size)));
        Ok(out)
    }

    /// Recover the listener position from disk.
    pub(crate) async fn recover_position(&self) -> Result<Option<u64>> {
        if let Some(lsn) = recovery_mark::read(&self.root, self.seg_size).await {
            return Ok(Some(lsn));
        }
        Ok(self
            .list_complete()
            .await?
            .last()
            .map(|s| s.start_lsn(self.seg_size) + self.seg_size))
    }

    /// Complete retained segment files, sorted ascending.
    pub(crate) async fn list_complete(&self) -> Result<Vec<SegmentName>> {
        let mut rd = match fs::read_dir(&self.root).await {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e).context("scan retained dir"),
        };
        let mut segs = Vec::new();
        while let Some(entry) = rd.next_entry().await? {
            let Some(seg) = entry
                .file_name()
                .to_str()
                .and_then(|n| SegmentName::parse(n).ok())
            else {
                continue; // `.partial`, `.history`, etc. are rejected by parse
            };
            let meta = entry.metadata().await?;
            if meta.is_file() && meta.len() == self.seg_size {
                segs.push(seg);
            }
        }
        segs.sort();
        Ok(segs)
    }

    /// Remove the named (completed) segment files and their `<seg>.done` markers;
    /// returns how many segment files removed.
    pub(crate) async fn remove_segments(&self, segs: &[SegmentName]) -> usize {
        let mut removed = 0;
        for s in segs {
            match fs::remove_file(self.segment_path(s)).await {
                Ok(()) => removed += 1,
                Err(e) => tracing::warn!(target = "sync_replica", "prune {}: {e}", s.format()),
            }
            // A marker only makes sense while its segment is retained: drop it with
            // the segment so markers can't outlive (or accumulate past) their files.
            let _ = fs::remove_file(self.marker_path(s)).await;
        }
        removed
    }

    /// Mark a segment self-archived by creating its empty `<seg>.done` marker.
    pub(crate) async fn mark_archived(&self, name: &SegmentName) -> Result<()> {
        let path = self.marker_path(name);
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(e).with_context(|| format!("write marker {}", path.display())),
        }
    }

    /// The set of segments that carry a self-archived marker (`<seg>.done`).
    pub(crate) async fn list_archived(&self) -> Result<HashSet<SegmentName>> {
        let mut rd = match fs::read_dir(&self.root).await {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(HashSet::new()),
            Err(e) => return Err(e).context("scan archived markers"),
        };
        let mut out = HashSet::new();
        while let Some(entry) = rd.next_entry().await? {
            let fname = entry.file_name();
            let Some(seg) = fname
                .to_str()
                .and_then(|n| n.strip_suffix(ARCHIVED_MARKER_SUFFIX))
                .and_then(|n| SegmentName::parse(n).ok())
            else {
                continue;
            };
            out.insert(seg);
        }
        Ok(out)
    }

    /// Open a retained file for streaming upload.
    pub(crate) async fn open_reader(&self, path: &Path) -> Result<(fs::File, u64)> {
        let meta = fs::metadata(path)
            .await
            .with_context(|| format!("stat {}", path.display()))?;
        let file = fs::File::open(path)
            .await
            .with_context(|| format!("open {}", path.display()))?;
        Ok((file, meta.len()))
    }

    /// Wall-clock age of a completed segment on disk (`now - mtime`).
    pub(crate) async fn segment_age(&self, name: &SegmentName) -> Result<Duration> {
        let meta = fs::metadata(self.segment_path(name))
            .await
            .with_context(|| format!("stat {}", name.format()))?;
        let mtime = meta.modified().context("segment mtime")?;
        Ok(SystemTime::now()
            .duration_since(mtime)
            .unwrap_or(Duration::ZERO))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seg(n: u32) -> SegmentName {
        SegmentName {
            timeline: 1,
            log_id: 0,
            seg_no: n,
        }
    }

    #[tokio::test]
    async fn archived_markers_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let disk = DiskFs::new(dir.path().to_path_buf(), 16);

        // Absent dir / no markers ⇒ empty.
        assert!(disk.list_archived().await.unwrap().is_empty());

        disk.mark_archived(&seg(3)).await.unwrap();
        disk.mark_archived(&seg(5)).await.unwrap();
        disk.mark_archived(&seg(3)).await.unwrap(); // idempotent (create-if-absent)

        let markers = disk.list_archived().await.unwrap();
        assert_eq!(markers.len(), 2);
        assert!(markers.contains(&seg(3)) && markers.contains(&seg(5)));

        // A bare segment file is not a marker; only `<seg>.done` counts.
        std::fs::write(dir.path().join(seg(9).format()), vec![0u8; 16]).unwrap();
        assert_eq!(disk.list_archived().await.unwrap().len(), 2);

        // remove_segments drops the marker alongside the segment; a segment with no
        // marker (7) is a no-op, not an error.
        disk.remove_segments(&[seg(3), seg(7)]).await;
        let markers = disk.list_archived().await.unwrap();
        assert_eq!(markers.len(), 1);
        assert!(markers.contains(&seg(5)));
    }

    const SEG: u64 = 16;

    fn write_complete(dir: &std::path::Path, n: u32) {
        std::fs::write(dir.join(seg(n).format()), vec![0xAB; SEG as usize]).unwrap();
    }

    /// A partial as the writer leaves it: pre-extended to the full segment size and
    /// zero-padded, so its length carries no information about valid content.
    fn write_partial(dir: &std::path::Path, n: u32) {
        std::fs::write(
            dir.join(format!("{}.partial", seg(n).format())),
            vec![0u8; SEG as usize],
        )
        .unwrap();
    }

    /// A partial holding `valid` at its head, zero-padded to the segment size.
    fn write_partial_with(dir: &std::path::Path, n: u32, valid: &[u8]) {
        let mut buf = vec![0u8; SEG as usize];
        buf[..valid.len()].copy_from_slice(valid);
        std::fs::write(dir.join(format!("{}.partial", seg(n).format())), buf).unwrap();
    }

    /// The watermark `finalize_partial` leaves: `<seg> <lsn> <crc32c of the prefix>`.
    fn write_mark(dir: &std::path::Path, n: u32, lsn: u64, prefix: &[u8]) {
        std::fs::write(
            recovery_mark::path(dir),
            format!("{} {lsn} {}\n", seg(n).format(), crc32c::crc32c(prefix)),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn recover_position_is_none_on_a_cold_start() {
        let dir = tempfile::tempdir().unwrap();
        let disk = DiskFs::new(dir.path().to_path_buf(), SEG);
        assert_eq!(disk.recover_position().await.unwrap(), None);

        let absent = DiskFs::new(dir.path().join("nope"), SEG);
        assert_eq!(
            absent.recover_position().await.unwrap(),
            None,
            "a missing directory is a first-ever boot, not an error"
        );
    }

    #[tokio::test]
    async fn recover_position_is_the_end_of_the_highest_complete_segment() {
        let dir = tempfile::tempdir().unwrap();
        let disk = DiskFs::new(dir.path().to_path_buf(), SEG);
        write_complete(dir.path(), 0);
        write_complete(dir.path(), 1);
        write_complete(dir.path(), 2);

        assert_eq!(
            disk.recover_position().await.unwrap(),
            Some(3 * SEG),
            "durable through the end of seg 2, and the stream resumes there"
        );
    }

    #[tokio::test]
    async fn recover_position_never_credits_an_unmarked_partial() {
        let dir = tempfile::tempdir().unwrap();
        let disk = DiskFs::new(dir.path().to_path_buf(), SEG);
        write_complete(dir.path(), 0);
        write_partial(dir.path(), 1);

        assert_eq!(
            disk.recover_position().await.unwrap(),
            Some(SEG),
            "a full-size zero-padded partial proves nothing without a mark"
        );
    }

    #[tokio::test]
    async fn recover_position_credits_a_partial_up_to_its_watermark() {
        let dir = tempfile::tempdir().unwrap();
        let disk = DiskFs::new(dir.path().to_path_buf(), SEG);
        write_complete(dir.path(), 0);
        write_partial_with(dir.path(), 1, &[0xCD; 7]);
        write_mark(dir.path(), 1, SEG + 7, &[0xCD; 7]);

        assert_eq!(
            disk.recover_position().await.unwrap(),
            Some(SEG + 7),
            "the fsync'd prefix survives the restart"
        );
    }

    #[tokio::test]
    async fn recover_position_rejects_a_watermark_the_bytes_no_longer_back() {
        let dir = tempfile::tempdir().unwrap();
        let disk = DiskFs::new(dir.path().to_path_buf(), SEG);
        write_complete(dir.path(), 0);
        write_mark(dir.path(), 1, SEG + 7, &[0xCD; 7]);
        write_partial_with(dir.path(), 1, &[0xCD; 3]);

        assert_eq!(
            disk.recover_position().await.unwrap(),
            Some(SEG),
            "a refill that has not caught up must fall back to the complete segments"
        );
    }

    #[tokio::test]
    async fn recover_position_ignores_a_lone_unmarked_partial() {
        let dir = tempfile::tempdir().unwrap();
        let disk = DiskFs::new(dir.path().to_path_buf(), SEG);
        write_partial(dir.path(), 4);

        assert_eq!(
            disk.recover_position().await.unwrap(),
            None,
            "nothing complete and no mark ⇒ cold start; the partial is left behind"
        );
    }

    #[tokio::test]
    async fn recover_position_ignores_a_truncated_bare_segment() {
        let dir = tempfile::tempdir().unwrap();
        let disk = DiskFs::new(dir.path().to_path_buf(), SEG);
        write_complete(dir.path(), 0);
        std::fs::write(dir.path().join(seg(1).format()), vec![0xAB; 4]).unwrap();

        assert_eq!(
            disk.recover_position().await.unwrap(),
            Some(SEG),
            "a short bare file is a crash between write and rename, not a segment"
        );
    }
}
