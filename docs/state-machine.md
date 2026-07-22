# The `sync_replica` state machines

Two state machines run concurrently and interact only through `SharedState`:
1. the **receive hot path** (`replication/processor.rs`) — connect, stream, switch timelines, reconnect;
2. the **sole-acker detector** (`control/poller.rs` `PeerStateTracker`) — decides per-frame-fsync vs batch.

---

## 1. Receive hot path (`replication/processor.rs` — `WalProcessor::run` / `run_session`)

```mermaid
stateDiagram-v2
    [*] --> ConnectAndDerive: seed fsyncd_lsn from resume LSN
    ConnectAndDerive --> Streaming: connect (mTLS) · ensure slot · identify timeline · re-point writer · START_REPLICATION

    state Streaming {
        [*] --> Recv
        Recv --> WriteBatch: CopyData = WAL frame
        WriteBatch --> Fsync: (2-acker) accumulate ≤BATCH_WINDOW (sole-acker) single frame
        Fsync --> Ack: fdatasync → raise fsyncd_lsn
        Ack --> Recv: report_durable (flush = min(fsyncd, ack_ceiling))
        Recv --> Ack: Keepalive(reply_requested)
    }

    Streaming --> TimelineSwitch: CopyDone
    TimelineSwitch --> Streaming: finalize partial (fsync+retain) ·timeline+1 · fetch TIMELINE_HISTORY ·reset to aligned restart
    Streaming --> SessionEnd: stream error / retarget / shutdown

    state SessionEnd <<choice>>
    SessionEnd --> Reconnect: Err (primary lost)
    SessionEnd --> Reconnect: Retarget (connect)
    SessionEnd --> Shutdown: SIGTERM

    Reconnect --> Streaming: finalize partial ·apply pending retarget · backoff · resume from fsyncd_lsn
    Reconnect --> Shutdown: shutdown during backoff
    Shutdown --> [*]: finalize partial (fsync + retain)
```

**Notes**
- **The reconnect loop never exits the process on a stream break.** A primary loss (or a `connect` re-target) ends the *session*, not the process — so the control-plane's control API stays up and the CP can still drive upload / re-target. 
The receiver finalizes its partial (so the tail is fsync'd + retained for upload) and reconnects, resuming from `fsyncd_lsn` on the (possibly new) primary.
- **Durability invariant:** `fsyncd_lsn` is raised — and the flush ack sent — only *after* `fdatasync` returns for the bytes that LSN covers. `finalize_partial` also raises it (the deferred batch is durable on disk after the break), so failover recovery sees everything held.
- **Signals** (shutdown, retarget) are polled on the recv **timeout** tick, so a continuouslybusy stream is interrupted by the socket read timeout (`STATUS_UPDATE_INTERVAL`).

---

## 2. Sole-acker mode - SharedState.sole_acker

The poller queries the primary (over the `ControlConn`) every `POLL_INTERVAL` (500 ms) for the peer sync standby's `flush_lsn` and feeds it to `PeerStateTracker::check_sole_acker`. 

The verdict gates the hot path's fsync policy: 

- **`sole_acker = true` → per-frame fsync+ack** (this receiver is the only durable acker, every commit blocks on it)
- **`sole_acker = false` → batch window** (the standby is the pacing acker, so we coalesce ≤2 ms — BATCH_WINDOW — of frames per fsync to optimize steady mode).

### Sole-acker state switch

- Switch to sole-acker is *eager* (one absent poll, ≤500 ms) to minimize the apparent slowdown one switch.
- Switch back to 2-acker is *lazy* (3 sustained good polls) to avoid thrashing on a flapping peer.


## 3. Back-pressure (DiskManager sweep → SharedState.ack_ceiling)

Independent of sole/2-acker: the `DiskManager` sweep (fired by the poller's ~30 s tick) caps how far the reported flush LSN may advance so retained WAL can't grow unbounded when neither the primary nor the wal-listener can recycle it. 

Each sweep first prunes what's durable and — if the primary's archiver has
stalled — **fallback-archives** the un-archived backlog to S3 to free disk; back-pressure is the last-resort guard when what remains still outgrows the budget.