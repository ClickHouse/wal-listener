//! The archived-gate cache — `archive.mark`: the highest LSN known durable in the
//! main archive, by either archiver, persisted so a restarting receiver knows what S3
//! already holds before its control loop has connected.
//!
//! Seed only: startup loads it into `SharedState::archived_gate`, which the live
//! values then raise. Losing it costs a redundant re-fetch, never an over-claim.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use tokio::fs;

const FILE_NAME: &str = "archive.mark";

pub(crate) fn path(root: &Path) -> PathBuf {
    root.join(FILE_NAME)
}

/// The archived gate recorded here, if any.
pub(crate) async fn read(root: &Path) -> Option<u64> {
    let raw = fs::read_to_string(path(root)).await.ok()?;
    raw.split_whitespace().next()?.parse().ok()
}

pub(crate) async fn write(root: &Path, lsn: u64) -> Result<()> {
    let path = path(root);
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, format!("{lsn}\n"))
        .await
        .with_context(|| format!("write {}", tmp.display()))?;
    fs::rename(&tmp, &path)
        .await
        .with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn round_trips_the_archived_gate() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(read(dir.path()).await, None, "absent mark reads as unknown");

        write(dir.path(), 8 * 16).await.unwrap();
        assert_eq!(read(dir.path()).await, Some(8 * 16));

        std::fs::write(path(dir.path()), "not-a-number").unwrap();
        assert_eq!(read(dir.path()).await, None, "garbage reads as unknown");
    }
}
