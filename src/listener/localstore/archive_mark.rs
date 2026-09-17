//! The archived-gate cache — `archive.mark`: the primary's last archived segment,
//! persisted so a restarting receiver knows what the main archive already holds
//! before its control loop has connected.
//!
//! Seed only: startup loads it into `SharedState::archived_gate`, and the poller
//! overwrites that with the live value on its first successful tick.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use tokio::fs;

use walrus::pg::wal::segment::SegmentName;

const FILE_NAME: &str = "archive.mark";

pub(crate) fn path(root: &Path) -> PathBuf {
    root.join(FILE_NAME)
}

/// End LSN of the last archived segment recorded here, if any.
pub(crate) async fn read(root: &Path, seg_size: u64) -> Option<u64> {
    let raw = fs::read_to_string(path(root)).await.ok()?;
    let segment = SegmentName::parse(raw.split_whitespace().next()?).ok()?;
    Some(segment.start_lsn(seg_size) + seg_size)
}

pub(crate) async fn write(root: &Path, segment: &SegmentName) -> Result<()> {
    let path = path(root);
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, format!("{}\n", segment.format()))
        .await
        .with_context(|| format!("write {}", tmp.display()))?;
    fs::rename(&tmp, &path)
        .await
        .with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEG: u64 = 16;

    #[tokio::test]
    async fn round_trips_the_archived_gate() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            read(dir.path(), SEG).await,
            None,
            "absent mark reads as unknown"
        );

        let seg = SegmentName {
            timeline: 3,
            log_id: 0,
            seg_no: 7,
        };
        write(dir.path(), &seg).await.unwrap();
        assert_eq!(read(dir.path(), SEG).await, Some(8 * SEG));

        std::fs::write(path(dir.path()), "not-a-segment").unwrap();
        assert_eq!(
            read(dir.path(), SEG).await,
            None,
            "garbage reads as unknown"
        );
    }
}
