"""Durability under a down object store — budget back-pressure. The receiver's retention
budget here is 128 MiB (8 x 16 MiB segments; see compose). With S3 (RustFS) down, the
primary can't archive and the receiver can neither prune (nothing becomes durable) nor
fallback-upload, so once retained WAL outgrows the budget the disk manager engages
back-pressure — pinning the reported ACK so the primary stops recycling rather than
letting our disk grow unbounded. When S3 returns, the backlog drains and it releases.

The store is stopped (connection refused, fast fail) rather than paused (SIGSTOP), so a
fallback-archive attempt errors out promptly instead of hanging the sweep.
"""

from __future__ import annotations

from helpers import wait


def _churn_segments(primary, table, n):
    """Generate ~`n` WAL segments (16 MiB each): a ~16 MiB insert + a forced switch."""
    primary.execute(f"CREATE TABLE IF NOT EXISTS {table} (i int, pad text)")
    for _ in range(n):
        primary.execute(
            f"INSERT INTO {table} SELECT g, repeat('x', 1024) FROM generate_series(1, 16000) g"
        )
        primary.execute("SELECT pg_switch_wal()")


def _backpressure_state(stack):
    """Latest back-pressure verdict from the receiver's logs: 'engaged', 'released', or
    None. The disk manager logs 'back-pressure ENGAGED' / 'back-pressure released'."""
    logs = stack.logs("receiver")
    engaged = logs.rfind("back-pressure ENGAGED")
    released = logs.rfind("back-pressure released")
    if engaged == -1 and released == -1:
        return None
    return "engaged" if engaged > released else "released"


def test_backpressure_engages_when_object_store_down_and_releases_after(stack, primary):
    """Stop the store, push well past the 8-segment budget → the disk manager can't prune or
    fallback-archive, so it pins the ACK (back-pressure ENGAGED). Bring it back → the
    primary archives the backlog, the receiver prunes below budget, and it releases."""
    try:
        stack.stop("minio")
        _churn_segments(primary, "churn_bp", n=12)  # ~12 segments >> 8-segment budget
        assert wait(lambda: _backpressure_state(stack) == "engaged", timeout=150, interval=3), (
            "receiver did not engage back-pressure while over budget with S3 down"
        )
    finally:
        stack.start("minio")

    # S3 is back: the primary drains its archive backlog, the receiver prunes below
    # budget, and back-pressure releases.
    _churn_segments(primary, "churn_bp", n=2)
    assert wait(lambda: _backpressure_state(stack) == "released", timeout=210, interval=3), (
        "back-pressure did not release after S3 returned and the backlog drained"
    )


def _archive_object_count(s3):
    """Count of archived WAL segments under the archive prefix (walrus wal-push +
    the receiver's fallback lane both land under <prefix>/wal_*/)."""
    return s3.list_objects_v2(Bucket="walg", Prefix="cluster/wal_").get("KeyCount", 0)


def test_fallback_archival_uploads_when_primary_archiver_stalls(stack, primary, s3):
    """Stall the primary's archiver (`archive_command = false`) so `last_archived_wal`
    freezes; the receiver detects the stall + a growing backlog (past ~2/3 of the budget)
    and fallback-archives the segments to S3 itself (create-if-absent). With the primary
    archiver off, any new archive-prefix objects can only be the receiver's."""
    before = _archive_object_count(s3)
    try:
        primary.execute("ALTER SYSTEM SET archive_command = 'false'")
        primary.execute("SELECT pg_reload_conf()")
        # Backlog past the fallback size trigger (fallback_share ~= 2/3 of the 8-seg budget).
        _churn_segments(primary, "churn_fallback", n=7)
        assert wait(lambda: _archive_object_count(s3) > before, timeout=180, interval=5), (
            "receiver did not fallback-archive the backlog while the primary archiver was stalled"
        )
    finally:
        # RESET drops the override, restoring the command-line `walrus wal-push %p`.
        primary.execute("ALTER SYSTEM RESET archive_command")
        primary.execute("SELECT pg_reload_conf()")
