"""DR-tail delivery (standby-behind lane): when the standby lags, the control plane
drives the receiver to push its retained tail to S3 (`POST /v1/upload`) so a promotion
candidate can fetch the gap. Exercises the receiver's DR-tail lane end to end
(control API -> S3), including the frontier gate."""

from __future__ import annotations

from helpers import lsn_to_int, wait


def _churn(primary, table, rows=8000):
    """Commit WAL-generating work + rotate a segment so there is a retained tail."""
    primary.execute(f"CREATE TABLE IF NOT EXISTS {table} (i int, pad text)")
    primary.execute(
        f"INSERT INTO {table} SELECT g, repeat('x', 512) FROM generate_series(1, {rows}) g"
    )
    primary.execute("SELECT pg_switch_wal()")


def test_standby_behind_receiver_uploads_dr_tail(stack, primary, control, s3):
    """Pause the standby so it falls behind, keep writing so the receiver holds WAL the
    standby lacks, then have the CP drive a DR-tail upload up to the receiver's frontier:
    segments land under `<prefix>/dr-tail/` and the reported gate never exceeds what we
    asked for."""
    try:
        stack.pause("standby")
        _churn(primary, "churn_drtail")

        # Frontier (pg-lsn text) after the tail is fsync'd — the gate we ask to upload to.
        to_lsn = control.get("/v1/status").json()["lastAcceptedLsn"]

        r = control.post("/v1/upload", {"toLsn": to_lsn})
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["segments"] >= 1, f"expected DR-tail segments uploaded, got {body}"
        # The pushed-through gate must not exceed the frontier we requested.
        assert lsn_to_int(body["pushedThroughLsn"]) <= lsn_to_int(to_lsn)

        # Segments actually landed in the dedicated DR-tail prefix.
        objs = s3.list_objects_v2(Bucket="walg", Prefix="cluster/dr-tail/")
        assert objs.get("KeyCount", 0) >= 1, f"no dr-tail objects in S3: {objs}"
    finally:
        stack.unpause("standby")
        assert stack.wait_streaming({"standby", "receiver"}, timeout=90)
