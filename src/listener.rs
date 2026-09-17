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

pub(crate) use service::run;
pub(crate) use shared_state::{Retarget, SharedState, WAL_SEGMENT_SIZE, now_ms};
pub(crate) use uploader::Uploader;
