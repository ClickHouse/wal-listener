# `wal-listener` — the durable synchronous-standby receiver

## Components diagram

```mermaid
flowchart LR
    subgraph proc["wal-listener (one process, one tokio runtime)"]
        direction TB
        A["service::run<br/>(composition root: config + spawn)"]
        subgraph hot["replication/processor.rs — HOT PATH<br/>(spawn_blocking OS thread, no tokio)"]
            R["WalProcessor: blocking socket I/O · std::fs<br/>write_all_at → fdatasync → ack"]
        end
        subgraph ctl["control plane — tasks on the runtime"]
            P["control/poller<br/>(sole-acker + janitor tick)"]
            J["DiskManager.sweep<br/>(prune · fallback-archive · back-pressure)"]
            CC["ControlConn<br/>(async tokio-postgres side channel)"]
            API["mTLS control API :8444<br/>status · upload · connect"]
        end
        SH[("SharedState<br/>fsyncd_lsn · sole_acker · ack_ceiling · retarget")]
        A --> hot
        A --> ctl
        R <-->|reads sole_acker/ack_ceiling<br/>writes fsyncd_lsn| SH
        P <-->|writes sole_acker<br/>reads fsyncd_lsn| SH
        P -->|"~30s tick"| J
        J -->|writes ack_ceiling| SH
        API <-->|reads fsyncd_lsn<br/>writes retarget| SH
    end
    PG[("primary<br/>Postgres")] -->|"START_REPLICATION (mTLS)"| R
    P -->|"peer flush_lsn · last_archived_wal"| CC
    CC --> PG
    API -.->|"DR-tail upload"| S3[("S3")]
    J -.->|"fallback archive"| S3
```

The hot path (`replication/processor.rs`) runs on a dedicated thread doing blocking socket reads + positioned
`write_all_at` + `fdatasync`, so a sole-acker commit pays no task-scheduler latency.

Everything else — the peer state poller, the retention sweep, the side-channel queries, and the mTLS control API — run as tasks on one shared tokio runtime. 

The two runtimes communicate through `SharedState` (lock-free atomics + a `Mutex` for re-target).  The hot path loop polls the shared flags on its recv-timeout tick, and shutdown is a separate `AtomicBool` set by the signal handler.

## Layout

Bin-only crate. `src/main.rs` is the whole entry point (argument parsing, config,
tokio runtime, wiring).
All logic lives under `src/listener/`:

- `service.rs` — composition root: opens the control connection, builds the shared
  services, spawns every task.
- `replication/` — the single threaded sync hot path: 

   - `conn.rs`, `stream.rs`, `pg_tls_stream.rs` - Connection and data stream utils
   - `query.rs` - replication commands executed against primary on pg wire,
   - `processor.rs` - hot loop: recv → write → `fdatasync` → ack.

- `control/` - async control loop and primary connection. coordinating disk management, fallback archival and batch mode change.
- `localstore/` — Local disk utils and storage manager.
- `api/` — the mTLS control API the control plane calls.
- `uploader.rs` — the S3 upload lanes (DR-tail delivery + fallback archival).
- `admin.rs` — the plain-HTTP admin API (metrics, shutdown gate, health).
- `shared_state.rs` — the lock-free bridge between the async control plane and
  the sync hot path.

## Documents

| Doc | What it explains |
|---|---|
| [state-machine.md](state-machine.md) | The receive-loop states (connect → stream → timeline-switch → reconnect/retarget/shutdown) and the sole-acker mode machine |
| [wal-record-lifecycle.md](wal-record-lifecycle.md) | Life of a WAL record: primary commit → frame → write → fsync → ack → quorum |
| [wal-segment-lifecycle.md](wal-segment-lifecycle.md) | Life of a WAL segment file: `.partial` → rotate/retain → prune or upload |
| [side-channel-queries.md](side-channel-queries.md) | The non-replication SQL the receiver runs, and why replication mode forbids it |

