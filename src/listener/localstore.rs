//! Local WAL store — everything that touches the receiver's on-disk partials
//! directory lives here, so the rest of the system never reaches for `std::fs` /
//! `tokio::fs` directly.
//!
//! Split by the runtime that drives the IO:
//! - [`segment_writer`] — the ONLY synchronous IO. The tokio-free receive hot path
//!   assembles the WAL stream into segment files (`std::fs` + positioned
//!   `write_all_at` + `fdatasync`); [`SyncSegmentWriter`] is created directly by
//!   the hot path.
//! - [`fs`] — the async side ([`DiskFs`], `tokio::fs`): scan the retained set,
//!   prune durable segments, and open a segment to stream to S3. The service
//!   builds one [`DiskFs`] and shares it with the [`disk_manager`] and the uploader.
//! - [`disk_manager`] — retention accounting, cleanup, and back-pressure, driven off
//!   the controller poller; all its fs access goes through [`DiskFs`].
//! - [`recovery_mark`] — watermark file tracking the latest locally fsync'd LSN
//! - [`upload_mark`] — watermark file tracking the latest S3 uploaded LSN
//! - [`seal_mark`] — marker that keeps a sealed listener sealed across a restart

pub(crate) mod archive_mark;
pub(crate) mod disk_manager;
pub(crate) mod fs;
pub(crate) mod recovery_mark;
pub(crate) mod seal_mark;
pub(crate) mod segment_writer;
pub(crate) mod upload_mark;

pub(crate) use disk_manager::DiskManager;
pub(crate) use fs::{DiskFs, RetainedSeg};
pub(crate) use segment_writer::SyncSegmentWriter;
