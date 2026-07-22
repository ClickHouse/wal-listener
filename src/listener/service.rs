//! The SyncReplica service entry

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anyhow::{Context, Result};

use super::control::ControlConn;
use super::localstore::{DiskFs, DiskManager};
use super::replication::WalProcessor;
use super::uploader::Uploader;
use super::{SharedState, WAL_SEGMENT_SIZE, api, control};
use walrus::config::Settings as WalrusSettings;
use walrus::pg::replication::conn::PgConfig;
use walrus::pg::wal::segment;

pub(crate) async fn run(
    settings: &WalrusSettings,
    archive_dir: &Path,
    pg_config: PgConfig,
    slot_name: String,
    max_retained_bytes: u64,
) -> Result<()> {
    // Shared services.
    let shared_state = Arc::new(SharedState::default());

    // 1. Initialize shared services
    let control = ControlConn::connect(&pg_config)
        .await
        .context("open control connection")?;
    // WAL segment size is a fixed 16 MiB.
    let seg_size = WAL_SEGMENT_SIZE;
    segment::set_wal_segment_size(seg_size);

    let uploader_storage = settings
        .build_storage()
        .context("build S3 storage for the WAL receiver (WALG_S3_PREFIX required)")?;
    let disk = DiskFs::new(archive_dir.to_path_buf(), seg_size);
    let uploader = Arc::new(Uploader::new(
        uploader_storage,
        settings.clone(),
        disk.clone(),
    ));
    let disk_manager = Arc::new(DiskManager::new(
        shared_state.clone(),
        disk,
        uploader.clone(),
        max_retained_bytes,
    ));

    // 2. Install the SIGINT/SIGTERM handler. Receiver loop pools shutdown boolean
    let shutdown = Arc::new(AtomicBool::new(false));
    for sig in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        signal_hook::flag::register(sig, shutdown.clone())
            .with_context(|| format!("register signal handler for {sig}"))?;
    }

    // 3. Load replication slot initial state
    let initial_start_lsn = match control.slot_restart_lsn(&slot_name).await? {
        Some(lsn) => lsn,
        None => control.current_wal_lsn().await?,
    };
    tracing::info!(
        target = "wal_receive",
        "sync-standby: wal_segment_size={seg_size} slot={slot_name} start_lsn={}",
        walrus::pg::backup::format_pg_lsn(initial_start_lsn),
    );

    // 4. Start control loop
    let ctrl_loop = tokio::spawn(control::run(
        shared_state.clone(),
        pg_config.clone(),
        control,
        disk_manager,
    ));
    let api = tokio::spawn(api::serve_api(shared_state.clone(), Some(uploader)));

    // 5. Start replication loop
    let archive = archive_dir.to_path_buf();
    let recv = tokio::task::spawn_blocking(move || {
        WalProcessor::new(
            archive,
            pg_config,
            slot_name,
            seg_size,
            shared_state,
            shutdown,
        )
        .run(initial_start_lsn)
    })
    .await
    .context("join sync receiver thread")?;

    // Receiver stopped → tear down the control-plane tasks and propagate its result.
    ctrl_loop.abort();
    api.abort();
    recv
}
