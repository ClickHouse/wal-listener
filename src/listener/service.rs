//! The SyncReplica service entry

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result};

use super::admin;
use super::localstore::{DiskFs, DiskManager, archive_mark};
use super::replication::{ProcessorConfig, WalProcessor};
use super::uploader::Uploader;
use super::{SharedState, WAL_SEGMENT_SIZE, api, control};
use walrus::config::Settings as WalrusSettings;
use walrus::pg::backup::format_pg_lsn;
use walrus::pg::replication::conn::PgConfig;
use walrus::pg::wal::segment;

/// The primary to stream from: its connection parameters (the dial host changes on
/// re-target) and the name its server cert must carry (fixed for the listener's life).
pub(crate) struct Primary {
    pub pg_config: PgConfig,
    pub server_name: Option<String>,
}

pub(crate) async fn run(
    settings: &WalrusSettings,
    archive_dir: &Path,
    primary: Primary,
    slot_name: String,
    max_retained_bytes: u64,
    tcp_user_timeout_secs: u64,
    stamp_delay_secs: u64,
) -> Result<()> {
    let Primary {
        pg_config,
        server_name: primary_server_name,
    } = primary;
    // Control-API TLS first: a misconfiguration (or plain HTTP without the explicit
    // opt-in) must stop the process before it joins the quorum, not leave it acking
    // WAL with an unreachable or unauthenticated control API.
    let control_tls = api::control_tls_from_env().context("control API TLS")?;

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

    // 2. Install the SIGINT/SIGTERM handler. Receiver loop polls the shutdown flag.
    let shutdown = Arc::new(AtomicBool::new(false));
    for sig in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        signal_hook::flag::register(sig, shutdown.clone())
            .with_context(|| format!("register signal handler for {sig}"))?;
    }

    // 3. Recover position, so upload API can unblock failover even in case of listener restart.
    let recovery_lsn = disk
        .recover_position()
        .await
        .context("recover durable frontier from the retained WAL directory")?;
    shared_state
        .fsyncd_lsn
        .store(recovery_lsn.unwrap_or(0), Ordering::Release);
    // An empty-disk restart answers from the stamp its predecessor left. One from an
    // older timeline is harmless: connecting to the new primary removes it.
    let mut prev_instance_stamp_frontier = 0;
    match uploader.read_stamp().await {
        Ok(Some(f)) if f > recovery_lsn.unwrap_or(0) => {
            prev_instance_stamp_frontier = f;
            tracing::info!(
                target = "wal_receive",
                "serving the stamped frontier {}",
                format_pg_lsn(f)
            );
        }
        Ok(_) => {}
        Err(e) => tracing::warn!(target = "wal_receive", "read stamp: {e:#}"),
    }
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

    // 4. Control loop + control API: both start unconditionally and own their
    //    retries; the poller connects on its first tick.
    let ctrl_loop = tokio::spawn(control::run(
        shared_state.clone(),
        pg_config.clone(),
        primary_server_name.clone(),
        disk_manager,
    ));
    let api = tokio::spawn(api::serve_api(
        shared_state.clone(),
        Some(uploader.clone()),
        prev_instance_stamp_frontier,
        control_tls,
    ));
    let admin_api = tokio::spawn(admin::serve_admin_api(shared_state.clone()));
    let stamper = {
        let (uploader, shared_state) = (uploader.clone(), shared_state.clone());
        tokio::spawn(async move { uploader.run_stamper(&shared_state).await })
    };

    // 5. Replication loop — the only part that needs a primary; it retries itself.
    let archive = archive_dir.to_path_buf();
    let recv = tokio::task::spawn_blocking(move || {
        let config = ProcessorConfig {
            archive_dir: archive,
            slot_name,
            seg_size,
            tcp_user_timeout: std::time::Duration::from_secs(tcp_user_timeout_secs),
            stamp_delay: std::time::Duration::from_secs(stamp_delay_secs),
            server_name: primary_server_name,
        };
        WalProcessor::new(config, pg_config, shared_state, shutdown).run(recovery_lsn)
    })
    .await
    .context("join sync receiver thread")?;

    // Receiver stopped → tear down the control-plane tasks and propagate its result.
    ctrl_loop.abort();
    api.abort();
    admin_api.abort();
    stamper.abort();
    recv
}
