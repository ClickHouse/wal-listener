//! The async control connection — the primary's side-channel status queries

use anyhow::{Context, Result};
use postgres_protocol::escape::escape_literal;

use walrus::pg::backup::parse_pg_lsn;
use walrus::pg::replication::conn::{PgConfig, ReplicationConn};
use walrus::pg::wal::segment::SegmentName;

/// Async side-channel connection for the primary's status queries.
pub(crate) struct ControlConn {
    conn: ReplicationConn,
}

impl ControlConn {
    /// Open a normal (non-replication) async connection to the primary.
    /// walrus verifies the server cert against `cfg.tls_name()`.
    pub(crate) async fn connect(cfg: &PgConfig) -> Result<Self> {
        let conn = ReplicationConn::connect_with(cfg, false)
            .await
            .with_context(|| format!("control-conn connect to {}:{}", cfg.host, cfg.port))?;
        Ok(Self { conn })
    }

    /// Single text column of first row, `None` for no row, NULL or empty
    async fn query_text(&mut self, sql: &str) -> Result<Option<String>> {
        let rows = self.conn.query_rows(sql).await?;
        Ok(rows
            .into_iter()
            .next()
            .and_then(|r| r.into_iter().next().flatten())
            .filter(|s| !s.is_empty()))
    }

    /// Max acked `flush_lsn` across active peer sync standbys (application_name ≠
    /// `self_app`), or `None` when no such peer is streaming. A role lacking
    /// `pg_read_all_stats` reads the detail columns as NULL ⇒ peer unseen ⇒ the
    /// caller stays on the safe sole-acker side.
    pub(crate) async fn peer_flush_lsn(&mut self, self_app: &str) -> Result<Option<u64>> {
        let sql = format!(
            "SELECT max(flush_lsn)::text FROM pg_stat_replication \
             WHERE application_name <> {} AND state = 'streaming' \
             AND sync_state IN ('sync', 'quorum', 'potential')",
            escape_literal(self_app)
        );
        let lsn = self
            .query_text(&sql)
            .await
            .context("query peer flush_lsn")?;
        lsn.as_deref().map(parse_pg_lsn).transpose()
    }

    /// The primary's `pg_stat_archiver.last_archived_wal` — the segment up to which
    /// the primary has shipped WAL (retained copies at/below it are redundant).
    /// `None` when nothing has been archived yet.
    pub(crate) async fn last_archived_wal(&mut self) -> Result<Option<SegmentName>> {
        let wal = self
            .query_text("SELECT last_archived_wal FROM pg_stat_archiver")
            .await
            .context("query last_archived_wal")?;
        Ok(wal.and_then(|s| SegmentName::parse(&s).ok()))
    }
}
