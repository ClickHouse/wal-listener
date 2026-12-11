//! The durable synchronous-standby WAL listener root module
pub mod admin;
pub mod api;
pub mod control;
pub mod localstore;
pub mod replication;
pub mod service;
pub mod shared_state;
pub mod uploader;

#[cfg(test)]
pub(crate) mod test_support;

pub(crate) use replication::{PG_INSECURE_ENV, check_pg_tls, primary_server_name};
pub(crate) use service::{Primary, run};
pub(crate) use shared_state::{
    Batching, SharedState, TargetPrimary, WAL_SEGMENT_SIZE, process_ms, process_ms_at,
};
pub(crate) use uploader::Uploader;
