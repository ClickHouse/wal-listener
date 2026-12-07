//! CopyBoth WAL stream + the standby-status keepalive protocol.
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use bytes::Bytes;
use postgres_protocol::message::backend::Message;

use super::conn::{SyncReplicationConn, is_timeout};
use crate::listener::process_ms_at;
use walrus::pg::replication::conn::{error_message, message_kind};
use walrus::pg::replication::stream::{Frame, build_status_update, decode_frame};

/// Standby-status cadence for a quiet stream (default 10s)
pub(crate) const STATUS_UPDATE_INTERVAL: Duration = Duration::from_secs(10);

/// A WAL record for the receiver, or the server-initiated end of the CopyBoth
/// stream (a timeline switch)
pub(crate) enum WalEvent {
    Wal { start_lsn: u64, data: Bytes },
    TimelineSwitch,
}

/// Outcome of a blocking `recv_wal`: the next WAL event, or the read timed out
pub(crate) enum WalRecv {
    Event(WalEvent),
    Timeout,
}

impl SyncReplicationConn {
    /// Blocking recv of the next WAL event, owning the standby-status keepalive
    /// protocol: before it returns it fires the periodic status update when
    /// [`STATUS_UPDATE_INTERVAL`] has elapsed, and auto-replies to any
    /// `reply_requested` keepalive — both reporting the supplied `(write, flush)`.
    /// With a `deadline`, returns [`WalRecv::Timeout`] once it passes with nothing to read.
    pub(crate) fn recv_wal(
        &mut self,
        write: u64,
        flush: u64,
        deadline: Option<Instant>,
    ) -> Result<WalRecv> {
        loop {
            if self.last_status.elapsed() >= STATUS_UPDATE_INTERVAL {
                self.send_status(write, flush)?;
            }
            if let Some(ev) = self.next_wal_event(write, flush)? {
                return Ok(WalRecv::Event(ev));
            }
            if let Some(d) = deadline
                && !self.wait_readable(d.saturating_duration_since(Instant::now()))?
            {
                return Ok(WalRecv::Timeout);
            }
            match self.fill() {
                Ok(()) => {}
                Err(e) if is_timeout(&e) => return Ok(WalRecv::Timeout),
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Non-blocking wal event drain: return the next WAL event ALREADY
    /// buffered in `rx` from a prior socket read, auto-replying to any buffered
    /// keepalive; `None` when no complete frame is buffered.
    pub(crate) fn recv_buffered_wal(&mut self, write: u64, flush: u64) -> Result<Option<WalEvent>> {
        self.next_wal_event(write, flush)
    }

    /// Send a standby status update — the flush-ack after `fdatasync`.
    pub(crate) fn report_durable(&mut self, write: u64, flush: u64) -> Result<()> {
        self.send_status(write, flush)
    }

    /// Classify the next buffered CopyData frame into a WAL event, handling
    /// keepalives inline (auto-reply when `reply_requested`, reporting the given
    /// `(write, flush)`).
    fn next_wal_event(&mut self, write: u64, flush: u64) -> Result<Option<WalEvent>> {
        loop {
            let Some(msg) = self.take_parsed()? else {
                return Ok(None);
            };
            match msg {
                Message::CopyData(d) => {
                    let payload = d.into_bytes();
                    match decode_frame(&payload)? {
                        Frame::Wal(w) => {
                            // Own the WAL bytes without a copy: `w.data` is a
                            // sub-slice of `payload`, so `slice_ref` just bumps
                            // the shared refcount.
                            let data = payload.slice_ref(w.data);
                            return Ok(Some(WalEvent::Wal {
                                start_lsn: w.start_lsn,
                                data,
                            }));
                        }
                        Frame::Keepalive(k) => {
                            if k.reply_requested {
                                self.send_status(write, flush)?;
                            }
                        }
                    }
                }
                // CopyDone is a timeline switch: the caller flushes what it has,
                // then leaves the stream loop to handle it.
                Message::CopyDone => return Ok(Some(WalEvent::TimelineSwitch)),
                Message::ErrorResponse(e) => bail!("wal-receive: {}", error_message(&e)),
                m => tracing::debug!(target = "wal_receive", "ignoring {}", message_kind(&m)),
            }
        }
    }

    /// Build + send a `'r'` standby status update (`apply` mirrors `flush`) and
    /// reset the keepalive timer.
    fn send_status(&mut self, write: u64, flush: u64) -> Result<()> {
        let payload = build_status_update(write, flush, flush);
        self.send_copy_data(&payload)?;
        self.last_status = Instant::now();
        // The liveness heartbeat. A successful status send proves the socket is writable
        // and the protocol is live.
        self.shared_state
            .stream_last_heartbeat_ms
            .store(process_ms_at(self.last_status), Ordering::Release);
        Ok(())
    }
}
