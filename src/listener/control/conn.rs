//! The async control connection — the primary's side-channel status queries

use std::net::IpAddr;

use anyhow::{Context, Result, bail};
use tokio_postgres::Client;
use tokio_postgres::config::SslMode as TpSslMode;
use tokio_postgres_rustls::MakeRustlsConnect;

use walrus::pg::backup::parse_pg_lsn;
use walrus::pg::replication::conn::PgConfig;
use walrus::pg::replication::tls::{SslMode, build_client_config};
use walrus::pg::wal::segment::SegmentName;

/// The tokio-postgres config for `cfg`. tokio-postgres verifies the server cert
/// against `host` and opens the TCP connection to `hostaddr` when one is paired with
/// it, so with an expected `server_name` each resolved address of the dial host
/// becomes a `host(server_name)` + `hostaddr(ip)` pair: the name is checked while
/// the socket still goes to `cfg.host`. A dial host that is a DNS name, not an IP,
/// is resolved here since `hostaddr` takes only IPs.
async fn tokio_pg_config(
    cfg: &PgConfig,
    server_name: Option<&str>,
) -> Result<tokio_postgres::Config> {
    // Map walrus's libpq sslmode to tokio-postgres's coarser enum
    let ssl_mode = match cfg.sslmode {
        SslMode::Disable => TpSslMode::Disable,
        SslMode::Allow | SslMode::Prefer => TpSslMode::Prefer,
        SslMode::Require | SslMode::VerifyCa | SslMode::VerifyFull => TpSslMode::Require,
    };
    let mut pg = tokio_postgres::Config::new();
    match server_name {
        None => {
            pg.host(&cfg.host);
        }
        Some(name) => {
            let addrs: Vec<IpAddr> = match cfg.host.parse::<IpAddr>() {
                Ok(ip) => vec![ip],
                Err(_) => {
                    let mut ips: Vec<IpAddr> =
                        tokio::net::lookup_host((cfg.host.as_str(), cfg.port))
                            .await
                            .with_context(|| format!("resolve primary host {}", cfg.host))?
                            .map(|a| a.ip())
                            .collect();
                    ips.dedup();
                    ips
                }
            };
            if addrs.is_empty() {
                bail!("primary host {} resolved to no addresses", cfg.host);
            }
            for ip in addrs {
                pg.host(name).hostaddr(ip);
            }
        }
    }
    pg.port(cfg.port)
        .user(&cfg.user)
        .dbname(&cfg.database)
        .application_name(&cfg.application_name)
        .ssl_mode(ssl_mode);
    if let Some(pw) = cfg.password.as_deref() {
        pg.password(pw);
    }
    Ok(pg)
}

/// Async side-channel connection for the primary's status queries.
pub(crate) struct ControlConn {
    client: Client,
}

impl ControlConn {
    /// Open a normal (non-replication) async connection to the primary.
    /// `server_name` is the name the server cert must carry when it is not
    /// `cfg.host` (dialing by IP); see [`tokio_pg_config`].
    pub(crate) async fn connect(cfg: &PgConfig, server_name: Option<&str>) -> Result<Self> {
        let tls_config =
            build_client_config(cfg.sslmode, &cfg.tls).context("build control-conn TLS config")?;
        let tls = MakeRustlsConnect::new(tls_config);
        let pg = tokio_pg_config(cfg, server_name).await?;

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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_postgres::config::Host;
    use walrus::pg::replication::tls::TlsParams;

    fn cfg(host: &str) -> PgConfig {
        PgConfig {
            host: host.into(),
            port: 5432,
            user: "u".into(),
            password: None,
            database: "d".into(),
            application_name: "a".into(),
            sslmode: SslMode::VerifyFull,
            tls: TlsParams::default(),
        }
    }

    fn tcp_hosts(pg: &tokio_postgres::Config) -> Vec<String> {
        pg.get_hosts()
            .iter()
            .map(|h| match h {
                Host::Tcp(h) => h.clone(),
                Host::Unix(p) => p.display().to_string(),
            })
            .collect()
    }

    #[tokio::test]
    async fn without_a_server_name_the_dial_host_is_also_the_tls_name() {
        let pg = tokio_pg_config(&cfg("10.0.0.5"), None).await.unwrap();
        assert_eq!(tcp_hosts(&pg), ["10.0.0.5"]);
        assert!(pg.get_hostaddrs().is_empty());
    }

    #[tokio::test]
    async fn a_server_name_is_verified_while_the_ip_is_dialed() {
        let pg = tokio_pg_config(&cfg("10.0.0.5"), Some("pg.x.example"))
            .await
            .unwrap();
        assert_eq!(tcp_hosts(&pg), ["pg.x.example"], "TLS checks this name");
        assert_eq!(
            pg.get_hostaddrs(),
            ["10.0.0.5".parse::<IpAddr>().unwrap()],
            "TCP still goes to the dial host"
        );
    }

    #[tokio::test]
    async fn a_dial_hostname_is_resolved_for_hostaddr() {
        let pg = tokio_pg_config(&cfg("localhost"), Some("pg.x.example"))
            .await
            .unwrap();
        let addrs = pg.get_hostaddrs();
        assert!(!addrs.is_empty());
        assert!(addrs.iter().all(|ip| ip.is_loopback()), "{addrs:?}");
        assert_eq!(
            tcp_hosts(&pg).len(),
            addrs.len(),
            "one TLS name per address"
        );
        assert!(tcp_hosts(&pg).iter().all(|h| h == "pg.x.example"));
    }
}
