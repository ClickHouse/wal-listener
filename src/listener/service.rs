//! The SyncReplica service entry

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result};

use super::admin;
use super::localstore::{DiskFs, DiskManager, archive_mark, recovery_mark};
use super::replication::WalProcessor;
use super::state_log::StateLog;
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
    // Seed the `SharedState::target_primary` from config
    *shared_state
        .target_primary
        .lock()
        .expect("Failed to set target_primary") = super::TargetPrimary {
        host: pg_config.host.clone(),
        port: pg_config.port,
    };

    // 1. Initialize shared services.
    let seg_size = WAL_SEGMENT_SIZE;
    segment::set_wal_segment_size(seg_size);

    let uploader_storage = settings.build_storage().context(
        "build object storage for the WAL receiver (WALG_S3_PREFIX or WALG_GS_PREFIX required)",
    )?;
    let disk = DiskFs::new(archive_dir.to_path_buf(), seg_size);
    let state_log = StateLog::new(uploader_storage.clone());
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

    // 3. Recover position, so upload API can unblock failover even in case of listener restart.
    // Only a recovery mark gives the exact position; without it (a SIGKILL) recovery
    // rounds down to a segment boundary, below acks the last run may have sent.
    let exact_recovery = recovery_mark::read(archive_dir, seg_size).await.is_some();
    let recovery_lsn = disk
        .recover_position()
        .await
        .context("recover durable frontier from the retained WAL directory")?;
    shared_state
        .fsyncd_lsn
        .store(recovery_lsn.unwrap_or(0), Ordering::Release);
    let archived_lsn = archive_mark::read(archive_dir).await;
    shared_state
        .archived_gate
        .store(archived_lsn.unwrap_or(0), Ordering::Release);
    tracing::info!(
        target = "wal_receive",
        "sync-standby: wal_segment_size={seg_size} slot={slot_name} recovered frontier={} archived gate={}",
        recovery_lsn.map_or("cold-start".to_string(), |l| format_pg_lsn(l).to_string()),
        archived_lsn.map_or("unknown".to_string(), |l| format_pg_lsn(l).to_string()),
    );

    // No acks until the state log says this process is streaming.
    shared_state.set_stamp_ceiling(0);
    let run_id = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    );
    let mut stamper = control::Stamper::new(
        state_log,
        uploader.clone(),
        shared_state.clone(),
        run_id,
        exact_recovery,
    );
    // Bounded: a slow object store must not keep the API from binding.
    match tokio::time::timeout(std::time::Duration::from_secs(5), stamper.load()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::warn!(
            target = "sync_replica",
            "state log: {e:#}; retrying in the background"
        ),
        Err(_) => tracing::warn!(
            target = "sync_replica",
            "state log: read timed out; retrying in the background"
        ),
    }
    let (stop_stamper, stamper_stopped) = tokio::sync::oneshot::channel();
    let stamper = tokio::spawn(stamper.run(stamper_stopped));

    // 4. Control loop + control API: both start unconditionally and own their
    //    retries; the poller connects on its first tick.
    let ctrl_loop = tokio::spawn(control::run(
        shared_state.clone(),
        pg_config.clone(),
        disk_manager,
    ));
    let api = tokio::spawn(api::serve_api(shared_state.clone(), Some(uploader)));
    let admin_api = tokio::spawn(admin::serve_admin_api(shared_state.clone()));

    // 5. Replication loop — the only part that needs a primary; it retries itself.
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
        .run(recovery_lsn)
    })
    .await
    .context("join sync receiver thread")?;

    // Receiver stopped → tear down the control-plane tasks and propagate its result.
    // The stamper goes first: with no receiver left it can fence at the final frontier.
    let _ = stop_stamper.send(());
    if tokio::time::timeout(std::time::Duration::from_secs(5), stamper)
        .await
        .is_err()
    {
        tracing::warn!(
            target = "sync_replica",
            "state log: fence on shutdown timed out"
        );
    }
    ctrl_loop.abort();
    api.abort();
    admin_api.abort();
    recv
}
