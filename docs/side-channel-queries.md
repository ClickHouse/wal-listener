# Side-channel queries

Replication loop opens a connection **replication mode**, runs commands: `IDENTIFY_SYSTEM`, `START_REPLICATION`, `TIMELINE_HISTORY`,
`CREATE_REPLICATION_SLOT`

A **non-replication** async connection owned by the control loop runs the following:

- **poll (~500ms)** — peer `flush_lsn` (`max(flush_lsn)` from `pg_stat_replication` over the other streaming quorum members) → **drives the sole-acker verdict.**
- **slow tick (~30s)** — `last_archived_wal` (`pg_stat_archiver`) → the retention prune gate.

There is deliberately **no startup query**. The resume point comes from the receiver's own retained
segments, so a receiver whose primary is down still starts and serves its frontier (see the README,
*Starting without a primary*). The control loop opens its connection lazily on its first poll tick
and treats "never connected" and "connection dropped" as the same reconnect case.

A cold-started receiver — nothing retained — is the one case with no resume point of its own. It
reads `xlogpos` from the `IDENTIFY_SYSTEM` the replication loop already issues, so even that stays
on the hot path's connection, behind its retry, and never gates startup.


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

