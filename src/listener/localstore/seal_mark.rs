//! The seal marker — `seal.mark`.
//! Present while the listener is sealed (`POST /v1/seal`), so a restart stays sealed
//! and doesn't reconnect to the old primary before `POST /v1/connect` re-points it.
//! It records the primary it sealed against; a restart pointed at another primary
//! drops it.

use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

const FILE_NAME: &str = "seal.mark";

fn path(dir: &Path) -> PathBuf {
    dir.join(FILE_NAME)
}

fn primary(host: &str, port: u16) -> String {
    format!("{host}:{port}\n")
}

/// Whether a restart streaming from `host:port` must stay sealed. A seal against
/// another primary is stale, so it is cleared.
pub(crate) fn holds(dir: &Path, host: &str, port: u16) -> Result<bool> {
    match std::fs::read_to_string(path(dir)) {
        Ok(sealed) if sealed == primary(host, port) => Ok(true),
        Ok(_) => clear(dir).map(|()| false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("read {}", path(dir).display())),
    }
}

/// Record the seal against `host:port` durably: write, fsync, rename, then fsync
/// the directory.
pub(crate) fn write(dir: &Path, host: &str, port: u16) -> Result<()> {
    let path = path(dir);
    let tmp = path.with_extension("tmp");
    let mut file =
        std::fs::File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?;
    file.write_all(primary(host, port).as_bytes())?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, &path)
        .with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))?;
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

/// Remove the seal durably. A missing marker is already cleared.
pub(crate) fn clear(dir: &Path) -> Result<()> {
    match std::fs::remove_file(path(dir)) {
        Ok(()) => std::fs::File::open(dir)?
            .sync_all()
            .with_context(|| format!("fsync {}", dir.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("remove {}", path(dir).display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_seal_holds_only_against_the_primary_it_was_taken_on() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            !holds(dir.path(), "10.0.0.1", 5432).unwrap(),
            "no marker, no seal"
        );

        write(dir.path(), "10.0.0.1", 5432).unwrap();
        write(dir.path(), "10.0.0.1", 5432).unwrap(); // sealing twice is fine
        assert!(holds(dir.path(), "10.0.0.1", 5432).unwrap());
        assert!(
            holds(dir.path(), "10.0.0.1", 5432).unwrap(),
            "checking doesn't use it up"
        );

        clear(dir.path()).unwrap();
        assert!(!holds(dir.path(), "10.0.0.1", 5432).unwrap());
        clear(dir.path()).unwrap(); // and so is clearing twice
    }

    /// The control plane re-points a listener by rolling it with the new primary in
    /// its config when `/v1/connect` fails, so that restart must not stay sealed.
    #[test]
    fn a_restart_at_a_new_primary_drops_the_stale_seal() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "10.0.0.1", 5432).unwrap();

        assert!(!holds(dir.path(), "10.0.0.2", 5432).unwrap());
        assert!(!path(dir.path()).exists(), "the stale marker is cleared");

        write(dir.path(), "10.0.0.1", 5432).unwrap();
        assert!(
            !holds(dir.path(), "10.0.0.1", 5433).unwrap(),
            "the port counts too"
        );
    }
}
