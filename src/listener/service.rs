//! The SyncReplica service entry

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result};

use super::localstore::{DiskFs, DiskManager};
use super::replication::WalProcessor;
use super::uploader::Uploader;
use super::{SharedState, WAL_SEGMENT_SIZE, api, control};
use walrus::config::Settings as WalrusSettings;
use walrus::pg::backup::format_pg_lsn;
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

    // 1. Initialize shared services. Nothing here touches the primary: the receiver
    //    must come up, bind the control API, and serve its frontier even when no
    //    primary is reachable — that is precisely when the control plane asks, and a
    //    receiver that cannot answer is read as "no frontier" and promoted past.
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
        disk.clone(),
        uploader.clone(),
        max_retained_bytes,
    ));

    // 2. Install the SIGINT/SIGTERM handler. Receiver loop pools shutdown boolean
    let shutdown = Arc::new(AtomicBool::new(false));
    for sig in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        signal_hook::flag::register(sig, shutdown.clone())
            .with_context(|| format!("register signal handler for {sig}"))?;
    }

    // 3. Recover our own position from disk. The frontier we advertise is what we
    //    durably hold, never what the primary says it has — seeding it from a resume
    //    point would advertise WAL we have not fsynced. A cold start therefore
    //    advertises 0/0 ("no frontier"), the honest answer when we hold nothing.
    let pos = disk
        .recover_position()
        .await
        .context("recover durable frontier from the retained WAL directory")?;
    shared_state
        .fsyncd_lsn
        .store(pos.frontier, Ordering::Release);
    tracing::info!(
        target = "wal_receive",
        "sync-standby: wal_segment_size={seg_size} slot={slot_name} recovered frontier={} resume={}",
        format_pg_lsn(pos.frontier),
        pos.resume
            .map_or("cold-start".to_string(), |r| format_pg_lsn(r).to_string()),
    );

    // 4. Start the control loop and the control API. Both start unconditionally and
    //    own their retries: the poller connects on its first tick, and the API needs
    //    only the state recovered above.
    let ctrl_loop = tokio::spawn(control::run(
        shared_state.clone(),
        pg_config.clone(),
        disk_manager,
    ));
    let api = tokio::spawn(api::serve_api(shared_state.clone(), Some(uploader)));

    // 5. Start replication loop — the only part that needs the primary, and it
    //    retries with backoff on its own.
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
        .run(pos.resume)
    })
    .await
    .context("join sync receiver thread")?;

    // Receiver stopped → tear down the control-plane tasks and propagate its result.
    ctrl_loop.abort();
    api.abort();
    recv
}
