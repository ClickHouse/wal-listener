//! The async control connection — the primary's side-channel status queries

use anyhow::{Context, Result};
use tokio_postgres::Client;
use tokio_postgres::config::SslMode as TpSslMode;
use tokio_postgres_rustls::MakeRustlsConnect;

use walrus::pg::backup::parse_pg_lsn;
use walrus::pg::replication::conn::PgConfig;
use walrus::pg::replication::tls::{SslMode, build_client_config};
use walrus::pg::wal::segment::SegmentName;

/// Async side-channel connection for the primary's status queries.
pub(crate) struct ControlConn {
    client: Client,
}

impl ControlConn {
    /// Open a normal (non-replication) async connection to the primary.
    pub(crate) async fn connect(cfg: &PgConfig) -> Result<Self> {
        let tls_config =
            build_client_config(cfg.sslmode, &cfg.tls).context("build control-conn TLS config")?;
        let tls = MakeRustlsConnect::new(tls_config);

        // Map walrus's libpq sslmode to tokio-postgres's coarser enum
        let ssl_mode = match cfg.sslmode {
            SslMode::Disable => TpSslMode::Disable,
            SslMode::Allow | SslMode::Prefer => TpSslMode::Prefer,
            SslMode::Require | SslMode::VerifyCa | SslMode::VerifyFull => TpSslMode::Require,
        };
        let mut pg = tokio_postgres::Config::new();
        pg.host(&cfg.host)
            .port(cfg.port)
            .user(&cfg.user)
            .dbname(&cfg.database)
            .application_name(&cfg.application_name)
            .ssl_mode(ssl_mode);
        if let Some(pw) = cfg.password.as_deref() {
            pg.password(pw);
        }

        let (client, connection) = pg
            .connect(tls)
            .await
            .with_context(|| format!("control-conn connect to {}:{}", cfg.host, cfg.port))?;

        // Drive the connection task: it makes no progress unless polled. When
        // `client` drops the future resolves and the task ends; a broken link
        // surfaces as an error on the next query, so the poller reconnects.
        tokio::spawn(async move {
            if let Err(e) = connection.await {
                tracing::debug!(target = "sync_replica", "control-conn closed: {e}");
            }
        });
        Ok(Self { client })
    }

    /// The slot's `restart_lsn`, or `None` when the slot is absent OR its
    /// `restart_lsn` is NULL (both mean: resume from the current WAL position).
    pub(crate) async fn slot_restart_lsn(&self, slot: &str) -> Result<Option<u64>> {
        let row = self
            .client
            .query_opt(
                "SELECT restart_lsn::text FROM pg_replication_slots WHERE slot_name = $1",
                &[&slot],
            )
            .await
            .context("query slot restart_lsn")?;
        match row.and_then(|r| r.get::<_, Option<String>>(0)) {
            Some(lsn) => Ok(Some(parse_pg_lsn(&lsn)?)),
            None => Ok(None),
        }
    }

    /// The primary's current WAL LSN — the initial resume point when the slot has
    /// no `restart_lsn`. Recovery-safe: a server in recovery (a cascading standby)
    /// would make `pg_current_wal_lsn()` error, so branch on `pg_is_in_recovery()`.
    pub(crate) async fn current_wal_lsn(&self) -> Result<u64> {
        let row = self
            .client
            .query_one(
                "SELECT (CASE WHEN pg_is_in_recovery() \
                 THEN pg_last_wal_replay_lsn() ELSE pg_current_wal_lsn() END)::text",
                &[],
            )
            .await
            .context("query current_wal_lsn")?;
        let lsn: String = row.get(0);
        parse_pg_lsn(&lsn).context("parse current_wal_lsn")
    }

    /// Max acked `flush_lsn` across active peer sync standbys (application_name ≠
    /// `self_app`), or `None` when no such peer is streaming. A role lacking
    /// `pg_read_all_stats` reads the detail columns as NULL ⇒ peer unseen ⇒ the
    /// caller stays on the safe sole-acker side.
    pub(crate) async fn peer_flush_lsn(&self, self_app: &str) -> Result<Option<u64>> {
        let row = self
            .client
            .query_one(
                "SELECT max(flush_lsn)::text FROM pg_stat_replication \
                 WHERE application_name <> $1 AND state = 'streaming' \
                 AND sync_state IN ('sync', 'quorum', 'potential')",
                &[&self_app],
            )
            .await
            .context("query peer flush_lsn")?;
        match row.get::<_, Option<String>>(0) {
            None => Ok(None),
            Some(s) if s.is_empty() => Ok(None),
            Some(s) => Ok(Some(parse_pg_lsn(&s)?)),
        }
    }

    /// The primary's `pg_stat_archiver.last_archived_wal` — the segment up to which
    /// the primary has shipped WAL (retained copies at/below it are redundant).
    /// `None` when nothing has been archived yet.
    pub(crate) async fn last_archived_wal(&self) -> Result<Option<SegmentName>> {
        let row = self
            .client
            .query_one("SELECT last_archived_wal FROM pg_stat_archiver", &[])
            .await
            .context("query last_archived_wal")?;
        Ok(row
            .get::<_, Option<String>>(0)
            .filter(|s| !s.is_empty())
            .and_then(|s| SegmentName::parse(&s).ok()))
    }
}
