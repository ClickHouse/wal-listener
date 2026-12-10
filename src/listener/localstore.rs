//! Local WAL store — everything that touches the receiver's on-disk partials
//! directory lives here, so the rest of the system never reaches for `std::fs` /
//! `tokio::fs` directly.
//!
//! - [`segment_writer`] — assemble WAL with positioned writes and `fdatasync`.
//! - [`fs`] — seed the retained inventory from disk at startup. Share it across
//!   the writer, retention sweeps, and uploads.
//! - [`disk_manager`] — retention accounting, cleanup, and back-pressure, driven off
//!   the controller poller; all its fs access goes through [`DiskFs`].
//! - [`recovery_mark`] — watermark file tracking the latest locally fsync'd LSN
//! - [`upload_mark`] — watermark file tracking the latest S3 uploaded LSN

pub(crate) mod archive_mark;
pub(crate) mod disk_manager;
pub(crate) mod fs;
pub(crate) mod recovery_mark;
pub(crate) mod segment_writer;
pub(crate) mod upload_mark;

pub(crate) use disk_manager::DiskManager;
pub(crate) use fs::{DiskFs, TailPlan};
pub(crate) use segment_writer::SyncSegmentWriter;
