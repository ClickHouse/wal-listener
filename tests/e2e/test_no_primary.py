"""The receiver must come up, serve its frontier, and deliver DR-tail with NO primary
reachable.
"""

from __future__ import annotations

import time

from helpers import lsn_to_int, wait

PARTIAL_DIR = "/var/lib/walg/partials"


def _churn(primary, table, rows=8000):
    """Commit WAL-generating work + rotate a segment so complete segments are retained
    (only complete segments can raise the recovered frontier)."""
    primary.execute(f"CREATE TABLE IF NOT EXISTS {table} (i int, pad text)")
    primary.execute(
        f"INSERT INTO {table} SELECT g, repeat('x', 512) FROM generate_series(1, {rows}) g"
    )
    primary.execute("SELECT pg_switch_wal()")


def _status(control):
    """`lastAcceptedLsn`, or None while the control API is unreachable."""
    try:
        r = control.get("/v1/status")
        return r.json()["lastAcceptedLsn"] if r.status_code == 200 else None
    except Exception:  # noqa: BLE001 — connection refused while the container restarts
        return None


def _settled_status(control, quiet=6, timeout=90):
    """The frontier once it stops moving. Losing the primary makes the receiver
    finalize its in-flight partial, which raises it one last time."""
    last, stable_since, deadline = _status(control), time.time(), time.time() + timeout
    while time.time() < deadline:
        time.sleep(1)
        now = _status(control)
        if now != last:
            last, stable_since = now, time.time()
        elif time.time() - stable_since >= quiet:
            break
    return last


def _restore(stack):
    stack.start("primary")
    assert stack.wait_streaming({"standby", "receiver"}, timeout=180), (
        "stack did not recover after the primary came back"
    )


def test_receiver_restarts_and_serves_dr_tail_with_the_primary_down(
    stack, primary, control, s3
):
    """The headline case: the receiver holds acked WAL, the primary is gone, and the
    receiver restarts. It must bind :8444, report a frontier recovered from its own
    disk, and still push its retained tail — that push IS the failover path."""
    _churn(primary, "churn_noprimary")
    try:
        stack.stop("primary")
        # Sample only once the frontier has settled: it keeps advancing while WAL is
        # still arriving, and finalize_partial raises it once more on the disconnect.
        before = _settled_status(control)
        assert before is not None and lsn_to_int(before) > 0, (
            f"no frontier held before the restart: {before}"
        )

        restarts = stack.restart_count("receiver")
        stack.crash("receiver")
        assert wait(lambda: stack.restart_count("receiver") > restarts, timeout=60), (
            "receiver never actually went down — the scenario did not run"
        )

        # 1. It answers at all. This is what §40 broke: the process exited before
        #    binding, so the frontier was unreadable by construction.
        assert wait(lambda: _status(control) is not None, timeout=90), (
            "control API never bound with the primary down — the receiver is "
            "unreachable exactly when the control plane needs its frontier"
        )

        # 2. It stays up. The observed failure was a crash-loop (6 starts / 13 BackOff
        #    over 3 min), which a single successful probe would not catch.
        settled = stack.restart_count("receiver")
        time.sleep(20)
        assert stack.restart_count("receiver") == settled, (
            "receiver is crash-looping with the primary down "
            f"(restarts {settled} -> {stack.restart_count('receiver')})"
        )
        assert _status(control) is not None, "control API dropped after settling"

        # 3. The frontier is recovered from our own disk, exactly. Losing the primary
        #    stamped `recovery.mark`, so the in-flight partial's fsync'd LSN survives
        #    the restart instead of rounding down to the segment boundary.
        after = _status(control)
        assert after == before, (
            f"recovered frontier {after} does not match the frontier held at {before}"
        )

        # 4. DR-tail delivery still works with no primary.
        r = control.post("/v1/upload", {"toLsn": after})
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["segments"] >= 1, f"nothing delivered to the DR-tail lane: {body}"
        assert lsn_to_int(body["pushedThroughLsn"]) <= lsn_to_int(after)

        objs = s3.list_objects_v2(Bucket="walg", Prefix="cluster/dr-tail/")
        assert objs.get("KeyCount", 0) >= 1, f"no dr-tail objects in S3: {objs}"
    finally:
        _restore(stack)


def test_cold_start_with_no_primary_binds_and_advertises_no_frontier(stack, control):
    """A receiver holding nothing must still answer, and answer `0/0` rather than
    inventing a frontier from the primary's position (§27) — so a promote cannot be
    gated on WAL we do not have."""
    restarts = stack.restart_count("receiver")
    try:
        # Order matters: stop the primary first so no new WAL can arrive between the
        # wipe and the kill, making this a genuine cold start. Settle first — losing
        # the primary makes the receiver finalize its in-flight partial, and a wipe
        # that lands before that write would be undone by it.
        stack.stop("primary")
        time.sleep(5)
        wiped = stack.exec_in("receiver", "sh", "-c", f"rm -rf {PARTIAL_DIR}/*")
        assert wiped.returncode == 0, f"could not wipe retained WAL: {wiped.stderr}"
        stack.crash("receiver")
        assert wait(lambda: stack.restart_count("receiver") > restarts, timeout=60), (
            "receiver never actually went down — the scenario did not run"
        )

        assert wait(lambda: _status(control) is not None, timeout=90), (
            "control API never bound on a cold start with no primary"
        )
        assert _status(control) == "0/0", (
            f"cold start must advertise no frontier, got {_status(control)}"
        )

        # And it refuses to gate a promote on WAL it does not hold.
        r = control.post("/v1/upload", {"toLsn": "0/1000000"})
        assert r.status_code == 409, r.text
        assert r.json()["lastAcceptedLsn"] == "0/0"
    finally:
        _restore(stack)


def test_losing_the_primary_drops_readiness_but_not_liveness(stack, admin):
    """kubelet's view of a failover: NotReady once the heartbeat leaves the 50s window,
    but still live — a liveness restart here would cut the DR-tail upload."""
    def ready():
        return admin.get("/readyz").status_code

    assert wait(lambda: ready() == 200, timeout=30), "not ready before the fault"
    try:
        stack.stop("primary")
        assert wait(lambda: ready() == 503, timeout=90), (
            "still ready long after the primary went away"
        )
        assert admin.get("/healthz").status_code == 200, (
            "liveness must hold with the primary down"
        )
    finally:
        _restore(stack)
    assert wait(lambda: ready() == 200, timeout=60), "not ready again once streaming resumed"
