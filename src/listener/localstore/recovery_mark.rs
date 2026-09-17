//! The recovery watermark — `recovery.mark`:
//! format: `<segment> <lsn> <crc32c>`.
//! Written on graceful shutdown or primary loss so a restart without a healthy
//! primary can still upload the WAL on Disk to S3 for standby recovery.

use std::io::Write;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::fs;

use walrus::pg::wal::segment::SegmentName;

const FILE_NAME: &str = "recovery.mark";
const RECORD_ATTEMPTS: u32 = 10;
const RECORD_BACKOFF: Duration = Duration::from_millis(2);

/// Absolute path of the recovery watermark.
pub(crate) fn path(root: &Path) -> PathBuf {
    root.join(FILE_NAME)
}

/// Record the recovery mark, retrying a transient failure on a doubling backoff.
pub(crate) fn record(
    dir: &Path,
    file: &std::fs::File,
    segment: &SegmentName,
    lsn: u64,
    partial_len: u64,
) -> Result<()> {
    let mut backoff = RECORD_BACKOFF;
    for attempt in 1..RECORD_ATTEMPTS {
        match record_once(dir, file, segment, lsn, partial_len) {
            Ok(()) => return Ok(()),
            Err(e) => tracing::debug!(
                target = "wal_receive",
                "recovery mark for {} attempt {attempt}/{RECORD_ATTEMPTS}: {e:#}",
                segment.format()
            ),
        }
        std::thread::sleep(backoff);
        backoff *= 2;
    }
    record_once(dir, file, segment, lsn, partial_len)
}

/// Calculate the partial file CRC and write the mark contents.
fn record_once(
    dir: &Path,
    file: &std::fs::File,
    segment: &SegmentName,
    lsn: u64,
    partial_len: u64,
) -> Result<()> {
    let mut partial_content = vec![0u8; partial_len as usize];
    file.read_exact_at(&mut partial_content, 0)
        .with_context(|| format!("read back {} for the watermark", segment.format()))?;

    let path = path(dir);
    let tmp = path.with_extension("tmp");
    let body = format!(
        "{} {lsn} {}\n",
        segment.format(),
        crc32c::crc32c(&partial_content)
    );
    let mut tmp_file =
        std::fs::File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?;
    tmp_file.write_all(body.as_bytes())?;
    tmp_file.sync_all()?;
    drop(tmp_file);
    std::fs::rename(&tmp, &path)
        .with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))?;
    // The rename is only durable once the directory entry is.
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

pub(crate) fn clear(dir: &Path) {
    match std::fs::remove_file(path(dir)) {
        Ok(()) => {
            if let Err(e) = std::fs::File::open(dir).and_then(|d| d.sync_all()) {
                tracing::warn!(
                    target = "wal_receive",
                    "fsync {} after clearing the recovery watermark: {e}",
                    dir.display(),
                );
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(
            target = "wal_receive",
            "clear the recovery watermark in {}: {e}",
            dir.display(),
        ),
    }
}

/// Read the mark file and return the latest locally written LSN.
pub(crate) async fn read(root: &Path, seg_size: u64) -> Option<u64> {
    let content = fs::read_to_string(path(root)).await.ok()?;
    let mut fields = content.split_whitespace();
    let segment = SegmentName::parse(fields.next()?).ok()?;
    let lsn: u64 = fields.next()?.parse().ok()?;
    let crc: u32 = fields.next()?.parse().ok()?;

    // The LSN must land strictly inside the partial it names.
    let len = lsn.checked_sub(segment.start_lsn(seg_size))?;
    if len == 0 || len >= seg_size {
        return None;
    }
    let bytes = fs::read(root.join(format!("{}.partial", segment.format())))
        .await
        .ok()?;
    (crc32c::crc32c(bytes.get(..len as usize)?) == crc).then_some(lsn)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEG: u64 = 16;

    fn seg(n: u32) -> SegmentName {
        SegmentName {
            timeline: 1,
            log_id: 0,
            seg_no: n,
        }
    }

    #[tokio::test]
    async fn read_trusts_only_a_mark_the_bytes_still_back() {
        let dir = tempfile::tempdir().unwrap();
        let mut partial = vec![0u8; SEG as usize];
        partial[..7].copy_from_slice(&[0xCD; 7]);
        std::fs::write(
            dir.path().join(format!("{}.partial", seg(0).format())),
            &partial,
        )
        .unwrap();
        let crc = crc32c::crc32c(&[0xCD; 7]);
        let good = format!("{} 7 {crc}", seg(0).format());

        for body in [
            String::new(),
            "nonsense".to_string(),
            good.replace(" 7 ", " 0 "),               // nothing to credit
            good.replace(" 7 ", &format!(" {SEG} ")), // a full segment would have rotated
            good.replace(&seg(0).format(), &seg(9).format()), // no such partial
            good.rsplit_once(' ').unwrap().0.to_string(), // truncated: no crc field
            good.replace(&crc.to_string(), "1"),      // the bytes moved on under it
        ] {
            std::fs::write(path(dir.path()), &body).unwrap();
            assert_eq!(
                read(dir.path(), SEG).await,
                None,
                "watermark {body:?} must not be trusted"
            );
        }

        // ...and the same file, intact, is honoured — the rejections above are the
        // contents failing, not the reader ignoring marks wholesale.
        std::fs::write(path(dir.path()), &good).unwrap();
        assert_eq!(read(dir.path(), SEG).await, Some(7));
    }
}
