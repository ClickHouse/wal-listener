# Life of a WAL segment file

The receiver assembles WAL into PostgreSQL standard segment files under the partial dir, exactly like `pg_receivewal`: a segment is written as `<seg>.partial`, then atomically renamed to remove the .partial suffix.

```mermaid
stateDiagram-v2
    [*] --> Partial: ensure_current(lsn)

    Partial --> RetainedFull: FULL (offset+len == seg_size)\nrotate(): sync_all → rename .partial → <seg>
    Partial --> RetainedPartial: stream break / timeline switch\nfinalize_partial(): sync_all, keep ".partial", raise fsyncd_lsn

    RetainedFull --> Pruned: DiskManager sweep: durable in S3 (last_archived_wal ≥ seg, or <seg>.done)
    RetainedFull --> UploadedTail: DR-tail upload: failover needs this seg in the recovery range
    RetainedFull --> FallbackArchived: DiskManager: primary's archiver stalled\nPUT to wal_005/ (create-if-absent) · drop <seg>.done
    RetainedPartial --> UploadedTail: Upload ships the tail (incl. the partial's bytes)
    RetainedPartial --> RetainedFull: reconnect resumes, segment eventually fills

    FallbackArchived --> Pruned: local copy now redundant\n(next sweep prunes on the <seg>.done marker)
    UploadedTail --> Pruned: Restart cleanup
```

## Stages

1. **`<seg>.partial` (open, being written).** `fdatasync` runs per WAL batch (see the record lifecycle).
2. **Rotate → remove `.partial` suffix.** When the write crosses the segment boundary, `rotate()` does `sync_all` (data + metadata durable) then `rename("<seg>.partial", "<seg>")`.   
3. **Finalize on connection break break → retained `.partial`.** A stream break or timeline switch calls
   `finalize_partial`: `sync_all` the in-progress file, keep it under `.partial`, and **raise
   `fsyncd_lsn`** to its durable end so the reported frontier reflects everything on disk.
   It also stamps **`recovery.mark`** — one file for the whole directory, holding
   `<segment> <lsn> <crc32c>`: the partial, the LSN it is fsync'd through, and a CRC over that
   partial's valid prefix. Written after the data fsync (so it can only under-claim) and
   published by rename (so a reader never sees a torn line), it is what lets a restart with no
   primary reachable recover the exact frontier instead of rounding down to the segment boundary.
   `recover_position` re-hashes the prefix before trusting it, so a mark left over a segment the
   writer has since truncated and refilled is rejected. Cleared when a segment is re-initialized
   for a refill, and when one rotates to complete.
4. **Terminal — one of:**
   - **Pruned** by the `DiskManager` sweep once the segment is durable in S3 — either the
   primary's `pg_stat_archiver.last_archived_wal` shows it archived, or we self-archived it
     (a `<seg>.done` marker) — so our copy is now redundant. Back-pressure (`ack_ceiling`)
     throttles the reported flush LSN if retention outgrows the budget before pruning can catch
     up; a hard cap drops the oldest as the last resort.
   - **Uploaded** to the DR-tail S3 lane (`dr-tail/wal_005/`) by `uploader.rs`
     (`Uploader::upload_tail`) on `POST /v1/upload` during a failover, so a promotion candidate
     can fetch + replay the receiver-only tail (`[standby_lsn, receiver_lsn]`) it doesn't have from the base archive.
   - **Fallback-archived** to the shared `wal_005/` archive when the primary's archiver has
     stalled: the `DiskManager` sweep drives `Uploader::archive_completed_segments` (a
     create-if-absent PUT that never clobbers the primary's), drops a `<seg>.done` marker, and a
     following prune frees the local copy.
