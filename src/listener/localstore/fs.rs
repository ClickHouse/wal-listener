//! Local WAL files and their in-memory inventory.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use walrus::pg::wal::segment::SegmentName;

use super::recovery_mark;

const ARCHIVED_MARKER_SUFFIX: &str = ".done";

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TailPlan {
    pub timeline: u32,
    /// LSN recorded in `upload.mark` for this timeline, or 0.
    pub delivered_lsn: u64,
    /// Consecutive local segments, up to and including the segment holding WAL just before the end LSN.
    pub segments: Vec<SegmentName>,
}

#[derive(Clone)]
pub(crate) struct DiskFs {
    root: PathBuf,
    seg_size: u64,
    inventory: Arc<SharedInventory>,
}

struct SharedInventory {
    state: Mutex<Inventory>,
    prune_finished: Condvar,
}

#[derive(Default)]
struct Inventory {
    retained: BTreeMap<SegmentName, SegmentFiles>,
    by_lsn: BTreeSet<(u64, u32)>,
    complete: BTreeSet<SegmentName>,
    archived: HashSet<SegmentName>,
    pruning: HashSet<SegmentName>,
}

#[derive(Default)]
struct SegmentFiles {
    bare: Option<PathBuf>,
    partial: Option<PathBuf>,
}

impl Inventory {
    fn files(&mut self, name: SegmentName, size: u64) -> &mut SegmentFiles {
        self.by_lsn.insert((name.start_lsn(size), name.timeline));
        self.retained.entry(name).or_default()
    }

    fn forget(&mut self, name: SegmentName, size: u64, partial: bool) {
        let Some(files) = self.retained.get_mut(&name) else {
            return;
        };
        if partial {
            files.partial = None;
        } else {
            files.bare = None;
        }
        if files.bare.is_none() && files.partial.is_none() {
            self.retained.remove(&name);
            self.by_lsn.remove(&(name.start_lsn(size), name.timeline));
        }
    }
}

impl DiskFs {
    pub(crate) fn new(root: PathBuf, seg_size: u64) -> Result<Self> {
        let mut inventory = Inventory::default();
        match fs::read_dir(&root) {
            Ok(entries) => {
                for entry in entries {
                    let entry = entry?;
                    let filename = entry.file_name();
                    let Some(filename) = filename.to_str() else {
                        continue;
                    };
                    if let Some(name) = filename.strip_suffix(ARCHIVED_MARKER_SUFFIX) {
                        if let Ok(name) = SegmentName::parse(name) {
                            inventory.archived.insert(name);
                        }
                        continue;
                    }
                    let partial = filename.strip_suffix(".partial");
                    let Ok(name) = SegmentName::parse(partial.unwrap_or(filename)) else {
                        continue;
                    };
                    if u64::from(name.seg_no) >= (1u64 << 32) / seg_size
                        || !entry.file_type()?.is_file()
                    {
                        continue;
                    }
                    let files = inventory.files(name, seg_size);
                    if partial.is_some() {
                        files.partial = Some(entry.path());
                    } else {
                        files.bare = Some(entry.path());
                        if entry.metadata()?.len() == seg_size {
                            inventory.complete.insert(name);
                        }
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("scan {}", root.display())),
        }
        Ok(Self {
            root,
            seg_size,
            inventory: Arc::new(SharedInventory {
                state: Mutex::new(inventory),
                prune_finished: Condvar::new(),
            }),
        })
    }

    fn inventory(&self) -> MutexGuard<'_, Inventory> {
        self.inventory.state.lock().expect("WAL inventory mutex")
    }

    // Reconnects can republish a segment during pruning.
    fn wait_for_prune(&self, name: SegmentName) -> MutexGuard<'_, Inventory> {
        self.inventory
            .prune_finished
            .wait_while(self.inventory(), |inventory| {
                inventory.pruning.contains(&name)
            })
            .expect("WAL inventory mutex")
    }

    pub(crate) fn seg_size(&self) -> u64 {
        self.seg_size
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    fn segment_path(&self, name: SegmentName) -> PathBuf {
        self.root.join(name.format())
    }

    fn partial_path(&self, name: SegmentName) -> PathBuf {
        self.root.join(format!("{}.partial", name.format()))
    }

    fn marker_path(&self, name: SegmentName) -> PathBuf {
        self.root
            .join(format!("{}{ARCHIVED_MARKER_SUFFIX}", name.format()))
    }

    pub(crate) fn create_partial(&self, name: SegmentName) -> Result<File> {
        let mut inventory = self.inventory();
        let path = self.partial_path(name);
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)
            .with_context(|| format!("open {}", path.display()))?;
        inventory.files(name, self.seg_size).partial = Some(path);
        file.set_len(self.seg_size)?;
        Ok(file)
    }

    pub(crate) fn complete_partial(&self, name: SegmentName) -> Result<()> {
        let mut inventory = self.wait_for_prune(name);
        let src = self.partial_path(name);
        let dst = self.segment_path(name);
        fs::rename(&src, &dst)
            .with_context(|| format!("rename {} -> {}", src.display(), dst.display()))?;
        let files = inventory.files(name, self.seg_size);
        files.partial = None;
        files.bare = Some(dst);
        inventory.complete.insert(name);
        Ok(())
    }

    pub(crate) fn remove_partial(&self, name: SegmentName) {
        let mut inventory = self.inventory();
        if remove_file(&self.partial_path(name)).is_ok() {
            inventory.forget(name, self.seg_size, true);
        }
    }

    pub(crate) async fn recover_position(&self) -> Option<u64> {
        if let Some(lsn) = recovery_mark::read(&self.root, self.seg_size).await {
            return Some(lsn);
        }
        self.inventory()
            .complete
            .last()
            .map(|s| s.start_lsn(self.seg_size) + self.seg_size)
    }

    /// Choose local WAL segments to upload to DR-tail through `to`.
    /// If no local segment holds WAL just before `to`, use the timeline from `delivered`
    /// (`upload.mark`). Return `None` if there is no mark either.
    pub(crate) fn plan_dr_tail(
        &self,
        from: u64,
        to: u64,
        delivered: Option<(SegmentName, u64)>,
    ) -> Option<TailPlan> {
        let inventory = self.inventory();
        // `to` is exclusive, so a segment boundary selects the segment ending there
        let last_lsn = to.saturating_sub(1);
        let last_segment_start = last_lsn - last_lsn % self.seg_size;

        // After a timeline switch, an old partial file can cover the same LSNs
        // as a segment on the new timeline. Prefer the newer timeline.
        let timeline = inventory
            .by_lsn
            .range((last_segment_start, 0)..=(last_segment_start, u32::MAX))
            .next_back()
            .map(|&(_, timeline)| timeline)
            .or_else(|| delivered.map(|(segment, _)| segment.timeline))?;

        let delivered_lsn = delivered
            .filter(|(segment, _)| segment.timeline == timeline)
            .map_or(0, |(_, lsn)| lsn);

        // Resend the segment containing `delivered_lsn` if it is in range.
        // It may have grown since the last upload.
        let first_lsn = from.max(delivered_lsn - delivered_lsn % self.seg_size);
        let first = SegmentName::from_lsn(timeline, first_lsn, self.seg_size);
        let last = SegmentName::from_lsn(timeline, last_segment_start, self.seg_size);
        let segments = if first <= last {
            // Restore can fetch earlier pruned segments from the archive.
            // A gap in the uploaded tail would stop replay.
            let retained = inventory
                .retained
                .range(first..=last)
                .map(|(&name, _)| name);
            gap_free_prefix(retained, self.seg_size)
        } else {
            Vec::new()
        };
        Some(TailPlan {
            timeline,
            delivered_lsn,
            segments,
        })
    }

    pub(crate) fn durable_prefix(&self, gate: Option<SegmentName>) -> Vec<SegmentName> {
        let inventory = self.inventory();
        inventory
            .complete
            .iter()
            .copied()
            .take_while(|s| archived_by_primary(gate, *s) || inventory.archived.contains(s))
            .collect()
    }

    pub(crate) fn archive_candidates(
        &self,
        gate: Option<SegmentName>,
        limit: usize,
    ) -> Vec<SegmentName> {
        let inventory = self.inventory();
        inventory
            .complete
            .iter()
            .copied()
            .filter(|s| !archived_by_primary(gate, *s) && !inventory.archived.contains(s))
            .take(limit)
            .collect()
    }

    pub(crate) fn complete_count(&self) -> usize {
        self.inventory().complete.len()
    }

    pub(crate) fn oldest_complete(&self) -> Option<SegmentName> {
        self.inventory().complete.first().copied()
    }

    pub(crate) fn excess_segments(&self, limit: usize) -> Vec<SegmentName> {
        let inventory = self.inventory();
        let excess = inventory.complete.len().saturating_sub(limit);
        inventory.complete.iter().copied().take(excess).collect()
    }

    pub(crate) async fn remove_segments(&self, segments: Vec<SegmentName>) -> Result<usize> {
        let disk = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut removed = 0;
            for segment in segments {
                let path = {
                    let mut inventory = disk.inventory();
                    let Some(path) = inventory
                        .retained
                        .get(&segment)
                        .and_then(|files| files.bare.clone())
                    else {
                        continue;
                    };
                    if !inventory.pruning.insert(segment) {
                        continue;
                    }
                    path
                };
                let removal = remove_file(&path);
                let marker_removed =
                    removal.is_ok() && remove_file(&disk.marker_path(segment)).is_ok();
                let mut inventory = disk.inventory();
                if let Ok(existed) = removal {
                    removed += usize::from(existed);
                    inventory.complete.remove(&segment);
                    inventory.forget(segment, disk.seg_size, false);
                }
                if marker_removed {
                    inventory.archived.remove(&segment);
                }
                inventory.pruning.remove(&segment);
                drop(inventory);
                disk.inventory.prune_finished.notify_all();
                if let Err(e) = removal {
                    tracing::warn!(target = "sync_replica", "prune {}: {e}", path.display());
                }
            }
            removed
        })
        .await
        .context("join segment removal")
    }

    pub(crate) async fn mark_archived(&self, name: &SegmentName) -> Result<()> {
        let disk = self.clone();
        let name = *name;
        tokio::task::spawn_blocking(move || {
            let mut inventory = disk.inventory();
            let path = disk.marker_path(name);
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                Err(e) => {
                    return Err(e).with_context(|| format!("write marker {}", path.display()));
                }
            }
            inventory.archived.insert(name);
            Ok(())
        })
        .await
        .context("join archive marker write")?
    }

    pub(crate) async fn open_reader(
        &self,
        segment: SegmentName,
        complete_only: bool,
    ) -> Result<(tokio::fs::File, u64)> {
        let disk = self.clone();
        tokio::task::spawn_blocking(move || {
            // Keep rotation from renaming, or prune from unlinking, selected path before open
            let inventory = disk.wait_for_prune(segment);
            let complete = inventory.complete.contains(&segment);
            let files = inventory.retained.get(&segment);
            let path = files.and_then(|files| {
                if complete {
                    files.bare.as_ref()
                } else if complete_only {
                    None
                } else {
                    files.partial.as_ref().or(files.bare.as_ref())
                }
            });
            let path = path
                .with_context(|| format!("segment {} is no longer retained", segment.format()))?;
            let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
            drop(inventory);
            let size = file.metadata()?.len();
            anyhow::ensure!(
                !complete_only || size == disk.seg_size,
                "segment {} changed size",
                segment.format()
            );
            Ok((tokio::fs::File::from_std(file), size))
        })
        .await
        .context("join segment open")?
    }

    pub(crate) async fn segment_age(&self, name: &SegmentName) -> Result<Duration> {
        let path = self
            .inventory()
            .retained
            .get(name)
            .and_then(|files| files.bare.clone())
            .with_context(|| format!("segment {} is no longer retained", name.format()))?;
        let meta = tokio::fs::metadata(&path)
            .await
            .with_context(|| format!("stat {}", path.display()))?;
        let mtime = meta.modified().context("segment mtime")?;
        Ok(SystemTime::now()
            .duration_since(mtime)
            .unwrap_or(Duration::ZERO))
    }

    #[cfg(test)]
    pub(crate) fn list_complete(&self) -> Vec<SegmentName> {
        self.inventory().complete.iter().copied().collect()
    }

    #[cfg(test)]
    pub(crate) fn list_archived(&self) -> HashSet<SegmentName> {
        self.inventory().archived.clone()
    }
}

fn gap_free_prefix(segments: impl Iterator<Item = SegmentName>, seg_size: u64) -> Vec<SegmentName> {
    let mut run: Vec<SegmentName> = Vec::new();
    for segment in segments {
        let follows_last = run.last().is_none_or(|prev| {
            prev.start_lsn(seg_size).checked_add(seg_size) == Some(segment.start_lsn(seg_size))
        });
        if !follows_last {
            break;
        }
        run.push(segment);
    }
    run
}

fn archived_by_primary(gate: Option<SegmentName>, segment: SegmentName) -> bool {
    gate.is_some_and(|g| segment.timeline == g.timeline && segment <= g)
}

fn remove_file(path: &Path) -> std::io::Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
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

    #[test]
    fn plan_dr_tail_seeks_past_old_files_and_stops_at_internal_gaps() {
        let dir = tempfile::tempdir().unwrap();
        for n in [3, 10, 11, 13, 14] {
            write_complete(dir.path(), n);
        }
        let disk = DiskFs::new(dir.path().to_path_buf(), SEG).unwrap();
        let cases = [
            (0, 14 * SEG + 1, vec![seg(3)]),
            (9, 14 * SEG + 1, vec![seg(10), seg(11)]),
            (9, 12 * SEG, vec![seg(10), seg(11)]),
            (11, 14 * SEG + 1, vec![seg(11)]),
            (13, 14 * SEG, vec![seg(13)]),
            (13, 14 * SEG + 1, vec![seg(13), seg(14)]),
            (14, 13 * SEG + 1, vec![]),
        ];
        for (from, to, expected) in cases {
            let plan = disk.plan_dr_tail(from * SEG, to, None).unwrap();
            assert_eq!(plan.segments, expected, "from segment {from}, to {to:#x}");
        }
        let delivered = Some((seg(11), 11 * SEG + 4));
        assert_eq!(
            disk.plan_dr_tail(10 * SEG, 20 * SEG, delivered),
            Some(TailPlan {
                timeline: 1,
                delivered_lsn: 11 * SEG + 4,
                segments: vec![seg(11)],
            })
        );
    }

    #[tokio::test]
    async fn tail_plan_prefers_latest_timeline_and_can_open_after_rotation() {
        let dir = tempfile::tempdir().unwrap();
        write_partial(dir.path(), 7);
        fs::write(dir.path().join("00000002.history"), "").unwrap();
        let disk = DiskFs::new(dir.path().to_path_buf(), SEG).unwrap();
        let gate = 7 * SEG + 4;
        assert_eq!(
            disk.plan_dr_tail(0, gate, None),
            Some(TailPlan {
                timeline: 1,
                delivered_lsn: 0,
                segments: vec![seg(7)],
            })
        );

        let name = SegmentName {
            timeline: 2,
            ..seg(7)
        };
        let mut writer = super::super::SyncSegmentWriter::new(2, disk.clone(), 7 * SEG).unwrap();
        writer.write(7 * SEG, &[2; 4]).unwrap();
        let plan = disk.plan_dr_tail(0, gate, Some((seg(7), gate))).unwrap();
        assert_eq!(
            plan,
            TailPlan {
                timeline: 2,
                delivered_lsn: 0,
                segments: vec![name],
            }
        );
        assert!(disk.archive_candidates(None, 1).is_empty());

        writer.write(gate, &[2; 12]).unwrap();
        let (mut file, _) = disk.open_reader(plan.segments[0], false).await.unwrap();
        let mut contents = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut file, &mut contents)
            .await
            .unwrap();
        assert_eq!(contents, vec![2; SEG as usize]);

        disk.remove_segments(plan.segments).await.unwrap();
        assert_eq!(
            disk.plan_dr_tail(0, gate, None),
            Some(TailPlan {
                timeline: 1,
                delivered_lsn: 0,
                segments: vec![seg(7)],
            })
        );
    }

    #[tokio::test]
    async fn open_reader_waits_out_prune_of_its_segment() {
        let dir = tempfile::tempdir().unwrap();
        write_complete(dir.path(), 3);
        let disk = DiskFs::new(dir.path().to_path_buf(), SEG).unwrap();
        disk.inventory().pruning.insert(seg(3));
        let reader = tokio::spawn({
            let disk = disk.clone();
            async move { disk.open_reader(seg(3), true).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!reader.is_finished());

        fs::remove_file(dir.path().join(seg(3).format())).unwrap();
        {
            let mut inventory = disk.inventory();
            inventory.complete.remove(&seg(3));
            inventory.forget(seg(3), SEG, false);
            inventory.pruning.remove(&seg(3));
        }
        disk.inventory.prune_finished.notify_all();
        let err = reader.await.unwrap().unwrap_err();
        assert!(err.to_string().contains("no longer retained"), "{err:#}");
    }

    #[tokio::test]
    async fn archived_markers_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let disk = DiskFs::new(dir.path().to_path_buf(), 16).unwrap();

        // Absent dir / no markers ⇒ empty.
        assert!(disk.list_archived().is_empty());

        disk.mark_archived(&seg(3)).await.unwrap();
        disk.mark_archived(&seg(5)).await.unwrap();
        disk.mark_archived(&seg(3)).await.unwrap(); // idempotent (create-if-absent)

        let markers = disk.list_archived();
        assert_eq!(markers.len(), 2);
        assert!(markers.contains(&seg(3)) && markers.contains(&seg(5)));

        // A bare segment file is not a marker; only `<seg>.done` counts.
        std::fs::write(dir.path().join(seg(9).format()), vec![0u8; 16]).unwrap();
        assert_eq!(disk.list_archived().len(), 2);

        write_complete(dir.path(), 3);
        let disk = DiskFs::new(dir.path().to_path_buf(), 16).unwrap();
        assert_eq!(disk.list_archived(), markers);
        // remove_segments drops the marker alongside the segment; a segment with no
        // marker (7) is a no-op, not an error.
        disk.remove_segments(vec![seg(3), seg(7)]).await.unwrap();
        let markers = disk.list_archived();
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
        let disk = DiskFs::new(dir.path().to_path_buf(), SEG).unwrap();
        assert_eq!(disk.recover_position().await, None);

        let absent = DiskFs::new(dir.path().join("nope"), SEG).unwrap();
        assert_eq!(
            absent.recover_position().await,
            None,
            "a missing directory is a first-ever boot, not an error"
        );
    }

    #[tokio::test]
    async fn recover_position_is_the_end_of_the_highest_complete_segment() {
        let dir = tempfile::tempdir().unwrap();
        write_complete(dir.path(), 0);
        write_complete(dir.path(), 1);
        write_complete(dir.path(), 2);

        let disk = DiskFs::new(dir.path().to_path_buf(), SEG).unwrap();
        assert_eq!(
            disk.recover_position().await,
            Some(3 * SEG),
            "durable through the end of seg 2, and the stream resumes there"
        );
    }

    #[tokio::test]
    async fn recover_position_never_credits_an_unmarked_partial() {
        let dir = tempfile::tempdir().unwrap();
        write_complete(dir.path(), 0);
        write_partial(dir.path(), 1);

        let disk = DiskFs::new(dir.path().to_path_buf(), SEG).unwrap();
        assert_eq!(
            disk.recover_position().await,
            Some(SEG),
            "a full-size zero-padded partial proves nothing without a mark"
        );
    }

    #[tokio::test]
    async fn recover_position_credits_a_partial_up_to_its_watermark() {
        let dir = tempfile::tempdir().unwrap();
        write_complete(dir.path(), 0);
        write_partial_with(dir.path(), 1, &[0xCD; 7]);
        write_mark(dir.path(), 1, SEG + 7, &[0xCD; 7]);

        let disk = DiskFs::new(dir.path().to_path_buf(), SEG).unwrap();
        assert_eq!(
            disk.recover_position().await,
            Some(SEG + 7),
            "the fsync'd prefix survives the restart"
        );
    }

    #[tokio::test]
    async fn recover_position_rejects_a_watermark_the_bytes_no_longer_back() {
        let dir = tempfile::tempdir().unwrap();
        write_complete(dir.path(), 0);
        write_mark(dir.path(), 1, SEG + 7, &[0xCD; 7]);
        write_partial_with(dir.path(), 1, &[0xCD; 3]);

        let disk = DiskFs::new(dir.path().to_path_buf(), SEG).unwrap();
        assert_eq!(
            disk.recover_position().await,
            Some(SEG),
            "a refill that has not caught up must fall back to the complete segments"
        );
    }

    #[tokio::test]
    async fn recover_position_ignores_a_lone_unmarked_partial() {
        let dir = tempfile::tempdir().unwrap();
        write_partial(dir.path(), 4);

        let disk = DiskFs::new(dir.path().to_path_buf(), SEG).unwrap();
        assert_eq!(
            disk.recover_position().await,
            None,
            "nothing complete and no mark ⇒ cold start; the partial is left behind"
        );
    }

    #[tokio::test]
    async fn recover_position_ignores_a_truncated_bare_segment() {
        let dir = tempfile::tempdir().unwrap();
        write_complete(dir.path(), 0);
        std::fs::write(dir.path().join(seg(1).format()), vec![0xAB; 4]).unwrap();

        let disk = DiskFs::new(dir.path().to_path_buf(), SEG).unwrap();
        assert_eq!(
            disk.recover_position().await,
            Some(SEG),
            "a short bare file is a crash between write and rename, not a segment"
        );
    }
}
