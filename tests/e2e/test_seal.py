"""POST /v1/seal: the receiver stops acking, still uploads its tail, stays sealed
across a restart, and /v1/connect ends the seal.

A failover decides on the receiver's frontier. If the old primary is still alive and
still streaming to the receiver, any ack after that decision releases a commit the
promoted server won't have. The seal is the fence: once it answers, nothing more is
acked until the receiver is re-pointed.

The standby is stopped first, so the receiver is the primary's only sync acker and a
commit can only complete if the receiver acks it.
"""

from __future__ import annotations

import threading
import time

import psycopg

from helpers import frontier, wait


def _streaming(conn) -> bool:
    return conn.execute(
        "SELECT 1 FROM pg_stat_replication WHERE application_name = 'receiver' AND state = 'streaming'"
    ).fetchone() is not None


def test_seal_stops_acks_survives_a_restart_and_connect_resumes(stack, primary, control, s3, admin):
    primary.execute("CREATE TABLE seal_probe (n bigint PRIMARY KEY)")

    # A client committing as fast as the quorum allows; every completed commit is an ack.
    acked: list[tuple[int, float]] = []
    stop = threading.Event()

    def writer():
        conn = psycopg.connect(host=stack.primary, user="postgres", password="postgres",
                               dbname="postgres", autocommit=True)
        n = 0
        while not stop.is_set():
            n += 1
            conn.execute("INSERT INTO seal_probe VALUES (%s)", (n,))
            acked.append((n, time.time()))

    stack.stop("standby")
    threading.Thread(target=writer, daemon=True).start()
    assert wait(lambda: len(acked) > 50, timeout=60), "the receiver alone should ack commits"

    # 1. Seal while commits are flowing.
    r = control.post("/v1/seal", {})
    sealed_at = time.time()
    assert r.status_code == 200, r.text
    assert r.json()["sealed"] is True
    sealed_frontier = frontier(control)
    acked_at_seal = len(acked)

    # 2. Nothing is acked after the seal answered.
    time.sleep(5)
    late = [n for n, t in acked if t > sealed_at]
    assert late == [], f"commits acked after the seal: {late[:5]}"
    assert frontier(control) == sealed_frontier, "the frontier moved after the seal"
    assert not _streaming(primary)

    # A failover uploads next: a sealed receiver still ships its whole tail.
    sealed_lsn = r.json()["lastAcceptedLsn"]
    up = control.post("/v1/upload", {"toLsn": sealed_lsn})
    assert up.status_code == 200, up.text
    assert up.json()["pushedThroughLsn"] == sealed_lsn, up.json()
    assert s3.list_objects_v2(Bucket="walg", Prefix="cluster/dr-tail/").get("KeyCount", 0) >= 1

    # Everything is archived and nothing streams, yet it must not be moved: the seal is
    # only on this node.
    v = admin.get("/validate-shutdown").json()
    assert v["allowed"] is False and v["reason"] == "sealed", v

    # 3. A restart stays sealed: no reconnect to the old primary, no acks.
    restarts = stack.restart_count("receiver")
    stack.crash("receiver")
    assert wait(lambda: stack.restart_count("receiver") > restarts, timeout=60)
    assert wait(lambda: control.get("/v1/status").json()["sealed"] is True, timeout=60)
    time.sleep(5)
    assert not _streaming(primary), "a restarted sealed receiver reconnected"
    assert len(acked) == acked_at_seal, "a commit was acked while sealed"

    # 4. Re-pointing ends the seal; the waiting commit completes.
    r = control.post("/v1/connect", {"host": stack.primary})
    assert r.status_code == 200, r.text
    assert control.get("/v1/status").json()["sealed"] is False
    assert wait(lambda: _streaming(primary), timeout=60)
    assert wait(lambda: len(acked) > acked_at_seal + 10, timeout=60), "acks did not resume"
    stop.set()


def test_seal_answers_fast_when_the_primary_went_silent(stack, primary, control):
    """A fenced primary sends nothing, so the stream is open but quiet. The seal
    shouldn't wait out a long read timeout before it answers."""
    assert stack.wait_streaming({"receiver"}, timeout=90)
    stack.pause("primary")
    try:
        started = time.time()
        r = control.post("/v1/seal", {})
        took = time.time() - started
        assert r.status_code == 200, r.text
        assert took < 3, f"seal took {took:.1f}s"
    finally:
        stack.unpause("primary")
    r = control.post("/v1/connect", {"host": stack.primary})
    assert r.status_code == 200, r.text
    assert wait(lambda: _streaming(primary), timeout=60)
