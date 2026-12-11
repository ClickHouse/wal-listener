//! wal-listener: a durable synchronous PostgreSQL WAL receiver for managed HA.
//!
//! It streams a synchronous replication stream from a primary, fsyncs and retains
//! completed + partial WAL segments to local disk, and acks its flushed LSN so it
//! counts as an `ANY 1` synchronous-standby quorum member. On primary failover it
//! delivers the retained WAL tail to S3 so a promotion candidate can replay it
//! (RPO=0).
//!
//! It reuses the `wal-rus` crate (`walrus`) for the S3 client + object storage,
//! configuration (`Settings`/`Vars`), the PostgreSQL replication protocol, WAL
//! segment/LSN helpers, and compression. Only the sync-receiver-specific code lives
//! here, under [`listener`]. This file is the whole entry point: argument parsing,
//! config resolution, the tokio runtime, and service wiring.

mod listener;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::Parser;

use walrus::config::{Settings, Vars};
use walrus::pg::replication::conn::PgConfig;

/// Default local-retention budget (back-pressure trigger) when
/// `WAL_LISTENER_MAX_RETAINED_BYTES` is unset — wal-g's 10 GiB default.
const DEFAULT_MAX_RETAINED_BYTES: u64 = 10 * 1024 * 1024 * 1024;

/// Default for `WAL_LISTENER_TCP_USER_TIMEOUT_SECS`.
const DEFAULT_TCP_USER_TIMEOUT_SECS: u64 = 15;

/// Default for `WAL_LISTENER_STAMP_DELAY_SECS`.
const DEFAULT_STAMP_DELAY_SECS: u64 = 30;

/// Default local partials directory when `WAL_LISTENER_PARTIAL_DIR` is unset —
/// matches the container volume mount + WORKDIR.
const DEFAULT_PARTIAL_DIR: &str = "/var/lib/walg/partials";

/// Durable synchronous PostgreSQL WAL receiver. `wal-listener` takes no positional
/// args — all config comes from `--config` / the environment (reusing wal-rus's
/// `Settings`/`Vars`/`PgConfig`), including the partials dir (`WAL_LISTENER_PARTIAL_DIR`).
#[derive(Parser, Debug)]
#[command(
    name = "wal-listener",
    version,
    about = "Durable synchronous PostgreSQL WAL receiver (ANY-1 sync-standby acker + S3 tail delivery)"
)]
struct Cli {
    /// Config file of `KEY=VALUE` (dotenv, also a systemd `EnvironmentFile`) or
    /// JSON settings. Process env overrides it (viper AutomaticEnv). Accepts
    /// wal-g's `wal-g.env`.
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,
}

fn main() -> ExitCode {
    // Reuse wal-rus's tracing setup (WALG_LOG_LEVEL, stderr, reloadable filter).
    walrus::log::init();
    match Cli::parse().run_listener() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!("{err:#}");
            ExitCode::FAILURE
        }
    }
}

impl Cli {
    /// Resolve config, build the single-threaded tokio runtime, and drive the receiver
    /// until it returns (SIGINT/SIGTERM). The WAL segment size is the fixed
    /// `listener::WAL_SEGMENT_SIZE` constant (16 MiB), so there is no pre-run
    /// `segment::configure` step or server round-trip to resolve it.
    ///
    /// The slot name is required (`WAL_LISTENER_SLOT_NAME`). The receiver connects with
    /// application_name = `WAL_LISTENER_APPLICATION_NAME` (defaulting to the slot name),
    /// which the primary must list in synchronous_standby_names to count it in the ANY-1
    /// quorum (wal-rus's PgConfig otherwise defaults to the generic "walrus").
    fn run_listener(self) -> Result<()> {
        // Parse --config into an in-memory source (no setenv); process env overrides it.
        let vars = match self.config.as_deref() {
            Some(path) => Vars::load(path)?,
            None => Vars::default(),
        };
        // One single-threaded tokio runtime for the whole receiver: the primary-poller and
        // the control API run as cooperative tasks on it (both light + I/O-bound), while the
        // receive hot path runs on its own dedicated OS thread via `spawn_blocking`.
        let stack_size = if cfg!(debug_assertions) {
            512 * 1024
        } else {
            256 * 1024
        };
        tokio::runtime::Builder::new_current_thread()
            .thread_stack_size(stack_size)
            .enable_all()
            .build()?
            .block_on(async move {
                // Resolve settings + the primary connection.
                let settings = Settings::resolve(&vars, self.config.clone())?;
                let mut cfg = PgConfig::resolve(&vars)?;
                let slot_name = vars
                    .get("WAL_LISTENER_SLOT_NAME")
                    .filter(|s| !s.is_empty())
                    .context("a replication slot name is required: set WAL_LISTENER_SLOT_NAME")?;
                cfg.application_name = vars
                    .get("WAL_LISTENER_APPLICATION_NAME")
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| slot_name.clone());

                // Local partials dir + retention budget (back-pressure trigger).
                let archive_dir = vars
                    .get("WAL_LISTENER_PARTIAL_DIR")
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from(DEFAULT_PARTIAL_DIR));
                let max_retained_bytes = vars
                    .get("WAL_LISTENER_MAX_RETAINED_BYTES")
                    .and_then(|v| v.parse::<u64>().ok())
                    .filter(|b| *b > 0)
                    .unwrap_or(DEFAULT_MAX_RETAINED_BYTES);
                let user_timeout_secs = vars
                    .get("WAL_LISTENER_TCP_USER_TIMEOUT_SECS")
                    .and_then(|v| v.parse::<u64>().ok())
                    .filter(|s| *s > 0)
                    .unwrap_or(DEFAULT_TCP_USER_TIMEOUT_SECS);
                let stamp_delay_secs = vars
                    .get("WAL_LISTENER_STAMP_DELAY_SECS")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(DEFAULT_STAMP_DELAY_SECS);
                // Plaintext or unverified PG TLS is opt-in only.
                listener::check_pg_tls(&cfg, vars.get(listener::PG_INSECURE_ENV).as_deref())?;
                let primary_server_name = listener::primary_server_name(
                    vars.get("WAL_LISTENER_PRIMARY_SERVER_NAME"),
                    &cfg,
                )?;

                // Start the listener.
                listener::run(
                    &settings,
                    &archive_dir,
                    listener::Primary {
                        pg_config: cfg,
                        server_name: primary_server_name,
                    },
                    slot_name,
                    max_retained_bytes,
                    user_timeout_secs,
                    stamp_delay_secs,
                )
                .await
            })
    }
}
