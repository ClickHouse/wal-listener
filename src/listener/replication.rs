//! The synchronous (blocking) replication data path: the connection, split by
//! concern, plus the [`WalProcessor`] receive hot path that drives it.
//!
//! [`SyncReplicationConn`] is one struct with three `impl` blocks across the
//! `conn`/`query`/`stream` submodules; the transport primitives and the
//! `last_status` field are `pub(super)` so the query and stream layers build on them
//! without exposing them outside this module.
//!
//! - [`conn`] — connection establishment (TCP connect, startup, mTLS-only auth) and
//!   the socket send/recv primitives.
//! - [`pg_tls_stream`] — the blocking TLS transport ([`pg_tls_stream::SyncStream`] + the SSLRequest
//!   negotiation) the connection wraps its socket in.
//! - [`query`] — the replication-protocol commands (`IDENTIFY_SYSTEM`,
//!   `TIMELINE_HISTORY`, `CREATE_REPLICATION_SLOT`, `START_REPLICATION`, …).
//! - [`stream`] — the CopyBoth WAL stream + the standby-status keepalive protocol.
//! - [`processor`] — the synchronous (tokio-free) receive hot path ([`WalProcessor`]):
//!   recv a WAL frame → write it → `fdatasync` → ack the flushed LSN.
//!
//! The connection is the sync sibling of
//! [`walrus::pg::replication::conn::ReplicationConn`]; the whole path runs on one OS
//! thread (started via `spawn_blocking`) with direct syscalls — no async.

mod conn;
mod pg_tls_stream;
mod processor;
mod query;
mod stream;

pub(crate) use conn::SyncReplicationConn;
pub(crate) use pg_tls_stream::{PG_INSECURE_ENV, check_pg_tls, primary_server_name};
pub(crate) use processor::{ProcessorConfig, WalProcessor};
pub(crate) use stream::{STATUS_UPDATE_INTERVAL, WalEvent, WalRecv};
