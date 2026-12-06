"""Phase-0 smoke: prove the substrate before any fault scenarios.

Asserts the receiver joins a real PG18 ANY-1 sync quorum, the primary archives WAL to
the object store via `walrus wal-push`, the store honors the `If-None-Match: *` conditional PUT the
fallback lane depends on, and the receiver's control API reports an advancing frontier.
"""

from __future__ import annotations

import pytest
from botocore.exceptions import ClientError

from helpers import frontier, wait


def _archive_count(s3) -> int:
    resp = s3.list_objects_v2(Bucket="walg", Prefix="cluster/wal_005/")
    return resp.get("KeyCount", 0)


def test_stack_reaches_any1_quorum(primary):
    rows = primary.execute(
        "SELECT application_name, sync_state, state FROM pg_stat_replication"
    ).fetchall()
    by_name = {r[0]: (r[1], r[2]) for r in rows}
    assert "standby" in by_name, f"standby not streaming: {by_name}"
    assert "receiver" in by_name, f"receiver not streaming: {by_name}"
    for name in ("standby", "receiver"):
        sync_state, state = by_name[name]
        assert state == "streaming", f"{name} state={state}"
        # ANY N reports 'quorum'; guard against an accidental async config.
        assert sync_state in ("sync", "quorum"), f"{name} sync_state={sync_state}"


def test_primary_archives_to_s3(primary, s3):
    primary.execute("CREATE TABLE IF NOT EXISTS t (i int)")
    primary.execute("INSERT INTO t SELECT generate_series(1, 20000)")
    primary.execute("SELECT pg_switch_wal()")
    assert wait(lambda: _archive_count(s3) >= 1, timeout=90), (
        "no WAL segments archived to s3://walg/cluster/wal_005/ — check the primary's "
        "archive_command (walrus wal-push) and the object store"
    )


def test_minio_supports_conditional_put(s3):
    """HARD GATE for the fallback lane: wal-rus put_if_absent sends `If-None-Match: *`.
    First PUT creates; the second must fail 412. If this fails, the pinned store image
    lacks wildcard conditional-PUT."""
    key = "conditional-put-probe/obj"
    s3.put_object(Bucket="walg", Key=key, Body=b"first", IfNoneMatch="*")
    with pytest.raises(ClientError) as exc:
        s3.put_object(Bucket="walg", Key=key, Body=b"second", IfNoneMatch="*")
    code = exc.value.response["Error"]["Code"]
    assert code in ("PreconditionFailed", "412"), f"unexpected error code {code!r}"
    assert s3.get_object(Bucket="walg", Key=key)["Body"].read() == b"first"


def _sample(body: str, name: str) -> float:
    """The value of one Prometheus sample line."""
    for line in body.splitlines():
        if line.startswith(f"{name} "):
            return float(line.split(" ", 1)[1])
    raise AssertionError(f"{name} has no sample in:\n{body}")


def test_admin_metrics_expose_receiver_state(primary, admin):
    """The scrape target: Prometheus text on the admin port."""
    primary.execute("CREATE TABLE IF NOT EXISTS m (i int)")
    primary.execute("INSERT INTO m SELECT generate_series(1, 20000)")

    r = admin.get("/metrics")
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/plain"), r.headers

    for name in (
        "wal_listener_fsynced_lsn_bytes",
        "wal_listener_archived_lsn_bytes",
        "wal_listener_sole_acker_ms_total",
        "wal_listener_back_pressure_engaged",
        "wal_listener_heartbeat_age_ms",
        "wal_listener_fsyncs_total",
        "wal_listener_fsync_us_total",
    ):
        assert f"# TYPE {name} " in r.text, f"{name} missing from /metrics:\n{r.text}"

    assert _sample(r.text, "wal_listener_fsynced_lsn_bytes") > 0
    assert _sample(r.text, "wal_listener_fsyncs_total") > 0
    assert _sample(r.text, "wal_listener_fsync_us_total") > 0
    # Streaming, so the heartbeat is well inside the 50s liveness window.
    assert _sample(r.text, "wal_listener_heartbeat_age_ms") < 50_000


def test_control_status_frontier_advances(primary, control):
    before = frontier(control)
    primary.execute("CREATE TABLE IF NOT EXISTS churn (i int, pad text)")
    primary.execute("INSERT INTO churn SELECT g, repeat('x', 512) FROM generate_series(1, 50000) g")
    primary.execute("SELECT pg_switch_wal()")
    assert wait(lambda: frontier(control) > before, timeout=30), (
        f"receiver frontier did not advance past {before:#x}"
    )
