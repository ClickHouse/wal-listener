# Side-channel queries

Replication loop opens a connection **replication mode**, runs commands: `IDENTIFY_SYSTEM`, `START_REPLICATION`, `TIMELINE_HISTORY`,
`CREATE_REPLICATION_SLOT`

A **non-replication** async connection owned by the control loop runs the following:

- **poll (~500ms)** — peer `flush_lsn` (`max(flush_lsn)` from `pg_stat_replication` over the other streaming quorum members) → **drives the sole-acker verdict.**
- **slow tick (~30s)** — `last_archived_wal` (`pg_stat_archiver`) → the retention prune gate.

There is deliberately **no startup query**: the resume point comes from the receiver's own retained
segments, and the control loop opens its connection lazily on the first poll tick. A cold-started
receiver — the one case with no position of its own — reads `xlogpos` from the `IDENTIFY_SYSTEM`
the replication loop already issues, so even that stays behind the hot path's retry.


```mermaid
flowchart TB
    subgraph hot["Sync replication loop"]
        RC["SyncReplicationConn<br/>(START_REPLICATION stream — no SQL)"]
    end
    subgraph ctl["Async control loop"]
        CC["ControlConn (async tokio-postgres)<br/>opened lazily on the first poll tick, reused"]
    end
    PG[("primary")]

    RC -->|"IDENTIFY_SYSTEM · TIMELINE_HISTORY ·<br/>CREATE_REPLICATION_SLOT · START_REPLICATION"| PG
    CC -->|"poll 500ms: peer flush_lsn → sole_acker<br/>slow ~30s: last_archived_wal → prune gate"| PG
```

