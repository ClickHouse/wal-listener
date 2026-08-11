//! Replication-protocol commands over an established [`SyncReplicationConn`].

use anyhow::{Context, Result, anyhow, bail};
use postgres_protocol::message::backend::Message;

use super::conn::SyncReplicationConn;
use walrus::pg::backup::{format_pg_lsn, parse_pg_lsn};
use walrus::pg::replication::conn::{error_code, error_message};
use walrus::pg::wal::receive::lsn_to_timeline;

/// A single simple-query result row as raw byte columns (NULLs preserved).
type ByteRow = Vec<Option<Vec<u8>>>;
/// A simple-query result set: rows of raw byte columns.
type ByteRows = Vec<ByteRow>;

impl SyncReplicationConn {
    /// Drain a simple-query / copy-command response to `ReadyForQuery`,
    /// collecting each `DataRow` as raw byte columns.
    fn drain_rows(&mut self, ctx: &str, tolerate: Option<&str>) -> Result<Option<ByteRows>> {
        let mut rows = Vec::new();
        let mut tolerated = false;
        loop {
            match self.recv_message_blocking()? {
                Message::DataRow(row) => rows.push(data_row_bytes(&row)?),
                Message::ReadyForQuery(_) => return Ok((!tolerated).then_some(rows)),
                Message::ErrorResponse(e) => {
                    if tolerate.is_some_and(|t| error_code(&e) == t) {
                        tolerated = true;
                    } else {
                        bail!("{ctx}: {}", error_message(&e));
                    }
                }
                _ => {}
            }
        }
    }

    /// Run a simple query, collecting every `DataRow` as text columns.
    fn query_rows(&mut self, sql: &str) -> Result<Vec<Vec<Option<String>>>> {
        self.send_query(sql)?;
        let rows = self
            .drain_rows(&format!("query `{sql}`"), None)?
            .expect("drain_rows returns Some when no tolerated SQLSTATE is requested");
        rows.into_iter().map(bytes_row_to_text).collect()
    }

    /// `IDENTIFY_SYSTEM` -> the server's current timeline.
    fn current_timeline(&mut self) -> Result<u32> {
        let rows = self.query_rows("IDENTIFY_SYSTEM")?;
        let tli = rows
            .first()
            .and_then(|cols| cols.get(1))
            .and_then(|c| c.as_deref())
            .ok_or_else(|| anyhow!("IDENTIFY_SYSTEM returned no timeline"))?
            .parse::<u32>()
            .context("IDENTIFY_SYSTEM timeline parse")?;
        if tli == 0 {
            bail!("IDENTIFY_SYSTEM returned timeline 0");
        }
        Ok(tli)
    }

    /// `IDENTIFY_SYSTEM` -> the server's current WAL position (`xlogpos`).
    ///
    /// Cold start only: a receiver with nothing retained has no position of its own
    /// and starts streaming from wherever the primary is now. Read over the
    /// replication connection the hot path already holds, so the tokio-free receive
    /// thread never needs the async control connection.
    pub(crate) fn current_wal_position(&mut self) -> Result<u64> {
        let rows = self.query_rows("IDENTIFY_SYSTEM")?;
        let pos = rows
            .first()
            .and_then(|cols| cols.get(2))
            .and_then(|c| c.as_deref())
            .ok_or_else(|| anyhow!("IDENTIFY_SYSTEM returned no xlogpos"))?;
        parse_pg_lsn(pos).context("IDENTIFY_SYSTEM xlogpos parse")
    }

    /// `TIMELINE_HISTORY <tli>` -> (filename, contents), `None` when the server
    /// has no history file for the timeline (58P01).
    fn timeline_history(&mut self, timeline: u32) -> Result<Option<(String, Vec<u8>)>> {
        self.send_query(&format!("TIMELINE_HISTORY {timeline}"))?;
        // 58P01 (no history file for this timeline) -> `drain_rows` returns None.
        let Some(rows) = self.drain_rows(&format!("TIMELINE_HISTORY {timeline}"), Some("58P01"))?
        else {
            return Ok(None);
        };
        // One row `(filename, content)`; if the server sent several, the last wins
        // (matching the prior loop, which overwrote on each `DataRow`).
        let Some(cols) = rows.into_iter().next_back() else {
            return Ok(None);
        };
        let name = cols
            .first()
            .and_then(|c| c.as_ref())
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_else(|| format!("{timeline:08X}.history"));
        let content = cols.get(1).and_then(|c| c.clone()).unwrap_or_default();
        Ok(Some((name, content)))
    }

    /// Resolve the timeline to stream on for a resume at `frontier` (the LSN the
    /// receiver will start from).
    pub(crate) fn identify_timeline(&mut self, frontier: u64) -> Result<u32> {
        let sys_timeline = self.current_timeline()?;
        if sys_timeline < 2 {
            return Ok(1);
        }
        match self.timeline_history(sys_timeline)? {
            Some((_fname, content)) => Ok(lsn_to_timeline(&content, frontier, sys_timeline)),
            None => Ok(sys_timeline),
        }
    }

    /// `CREATE_REPLICATION_SLOT <name> PHYSICAL`. A pre-existing slot (42710) is
    /// treated as success (idempotent across a crash between check and create).
    pub(crate) fn create_physical_replication_slot(&mut self, name: &str) -> Result<()> {
        self.send_query(&format!("CREATE_REPLICATION_SLOT {name} PHYSICAL"))?;
        self.drain_rows(&format!("CREATE_REPLICATION_SLOT {name}"), Some("42710"))?;
        Ok(())
    }

    /// `START_REPLICATION ... <lsn> TIMELINE <tli>` then consume the
    /// `CopyBothResponse` so the connection is in CopyBoth mode.
    pub(crate) fn start_replication(
        &mut self,
        slot_name: Option<&str>,
        start_lsn: u64,
        timeline: u32,
    ) -> Result<()> {
        let lsn = format_pg_lsn(start_lsn);
        let cmd = match slot_name {
            Some(slot) => {
                format!("START_REPLICATION SLOT {slot} PHYSICAL {lsn} TIMELINE {timeline}")
            }
            None => format!("START_REPLICATION {lsn} TIMELINE {timeline}"),
        };
        self.send_query(&cmd)?;
        self.expect_copy_both_open()
    }

    /// Send a client `CopyDone` and drain to `ReadyForQuery` (returns to
    /// simple-query mode after a server-initiated CopyDone / timeline switch).
    pub(crate) fn end_copy(&mut self) -> Result<()> {
        self.send_copy_done()?;
        self.drain_rows("end copy", None)?;
        Ok(())
    }
}

/// Decode a `DataRow`'s columns to owned byte vectors, preserving NULLs.
fn data_row_bytes(row: &postgres_protocol::message::backend::DataRowBody) -> Result<ByteRow> {
    use fallible_iterator::FallibleIterator as _;
    let buf = row.buffer_bytes();
    let mut ranges = row.ranges();
    let mut out = Vec::new();
    while let Some(range) = ranges.next()? {
        out.push(range.map(|r| buf[r].to_vec()));
    }
    Ok(out)
}

/// Convert a raw byte row (from [`SyncReplicationConn::drain_rows`]) to UTF-8
/// text columns, preserving NULLs.
fn bytes_row_to_text(row: ByteRow) -> Result<Vec<Option<String>>> {
    row.into_iter()
        .map(|c| {
            c.map(|b| String::from_utf8(b).context("non-utf8 column"))
                .transpose()
        })
        .collect()
}
