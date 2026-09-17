use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use tokio::fs;

use walrus::pg::wal::segment::SegmentName;

const FILE_NAME: &str = "upload.mark";

pub(crate) fn path(root: &Path) -> PathBuf {
    root.join(FILE_NAME)
}

pub(crate) async fn read(root: &Path) -> Option<(SegmentName, u64)> {
    let raw = fs::read_to_string(path(root)).await.ok()?;
    let mut fields = raw.split_whitespace();
    let segment = SegmentName::parse(fields.next()?).ok()?;
    let lsn: u64 = fields.next()?.parse().ok()?;
    Some((segment, lsn))
}

pub(crate) async fn write(root: &Path, segment: &SegmentName, lsn: u64) -> Result<()> {
    let path = path(root);
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, format!("{} {lsn}\n", segment.format()))
        .await
        .with_context(|| format!("write {}", tmp.display()))?;
    fs::rename(&tmp, &path)
        .await
        .with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))
}
