# Life of a WAL record

How a single committed WAL record travels from a client transaction on the primary,
through this receiver, and back as the flush ack that releases the commit.

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant PG as Primary
    participant WS as walsender→receiver
    participant RX as receiver hot path
    participant D as local disk
    participant SB as streaming standby

    C->>PG: COMMIT
    PG->>PG: write + flush WAL locally (LSN X)
    par to receiver
        PG->>WS: stream WAL up to X
        WS->>RX: CopyData frame ('w': start_lsn, data)
    and to standby
        PG->>SB: stream WAL up to X
    end
    RX->>RX: decode_frame → WalEvent::Wal
    Note over RX: 2-acker → accumulate ≤BATCH_WINDOW (2ms)<br/>sole-acker → this frame only
    RX->>D: write_all_at(data, offset)  (page cache)
    RX->>D: fdatasync  (durable)
    RX->>RX: raise fsyncd_lsn = X
    RX->>PG: standby status: flush_lsn = min(X, ack_ceiling)
    SB-->>PG: standby status: flush_lsn ≥ X
    Note over PG: synchronous_standby_names = ANY 1 (standby, receiver)<br/>quorum satisfied when the FIRST of the two acks ≥ X
    PG-->>C: COMMIT returns
```

## The critical ordering (never violated)

```
recv frame  →  write_all_at  →  fdatasync  →  raise fsyncd_lsn  →  send flush ack
                                   ▲                                     ▲
                        durable on disk FIRST                only report LSNs already fsync'd
```

The flush ack the primary counts toward the quorum is **never** ahead of `fdatasync`. That
is the whole promise: an acked LSN is on this receiver's disk. `report_durable` reports
`flush = min(fsyncd_lsn, ack_ceiling)` — bounded below the durable frontier by back-pressure,
never above it.

## Two acking regimes (same ordering, different cadence)

| | `sole_acker = false` (2-acker) | `sole_acker = true` (sole-acker) |
|---|---|---|
| Who paces the commit | the streaming standby (usually faster) | **this receiver** — every commit blocks on our ack |
| fsync cadence | coalesce frames arriving within `BATCH_WINDOW` (≈2 ms) → one `fdatasync` for the batch | one `fdatasync` per frame, ack immediately |
| Why | our ack doesn't gate commits, so batching cuts IOPS ~4× at no latency cost | latency *is* throughput — no batching, ack the instant it's durable |

Because the receiver only receives frames it then fsyncs (and finalizes any deferred batch on
a stream break), the LSN it reports durable never lags what it physically holds — which is
what keeps **total-loss** recovery (both primary + standby gone) at RPO=0.