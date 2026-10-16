"""When the primary dies, the receiver uploads its tail and stamps its frontier in S3,
so a receiver restarted on an empty disk can still tell the control plane how far it acked.
"""

from __future__ import annotations

import json
import time

from helpers import lsn_to_int, wait

STATE_PREFIX = "cluster/listener-state/"
# 5s without the primary, up to 10s for a stalled stream to take the ack cap, then upload.
FENCE_TIMEOUT = 60


def _latest_state(s3):
    keys = [o["Key"] for o in s3.list_objects_v2(Bucket="walg", Prefix=STATE_PREFIX).get("Contents", [])]
    if not keys:
        return None
    return json.loads(s3.get_object(Bucket="walg", Key=max(keys))["Body"].read())


def _wait_fenced(s3):
    assert wait(lambda: (_latest_state(s3) or {}).get("state") == "fenced", timeout=FENCE_TIMEOUT), (
        f"no fence; latest state is {_latest_state(s3)}"
    )
    return _latest_state(s3)


def _status(control):
    try:
        r = control.get("/v1/status")
        return r.json()["lastAcceptedLsn"] if r.status_code == 200 else None
    except Exception:  # noqa: BLE001 - refused while the container is replaced
        return None


def _settled_frontier(control, quiet=6, timeout=90):
    last, stable_since, deadline = _status(control), time.time(), time.time() + timeout
    while time.time() < deadline:
        time.sleep(1)
        now = _status(control)
        if now != last:
            last, stable_since = now, time.time()
        elif time.time() - stable_since >= quiet:
            break
    return last


def _replace_receiver_with_empty_disk(stack):
    """A new container has an empty writable layer: the same as a pod moved to another node."""
    stack._dc("rm", "-sf", "receiver")
    stack._dc("up", "-d", "--no-deps", "receiver")


def _restore(stack):
    stack.start("primary")
    assert stack.wait_streaming({"standby", "receiver"}, timeout=180), "stack did not recover"


def test_restart_on_an_empty_disk_serves_the_stamped_frontier(stack, primary, control, s3):
    primary.execute("CREATE TABLE IF NOT EXISTS stamp_t (i int, pad text)")
    primary.execute("INSERT INTO stamp_t SELECT g, repeat('x', 512) FROM generate_series(1, 4000) g")
    try:
        stack.stop("primary")
        acked = _settled_frontier(control)
        assert acked is not None and lsn_to_int(acked) > 0, f"no frontier before the outage: {acked}"
        assert _wait_fenced(s3)["frontier_lsn"] == acked

        _replace_receiver_with_empty_disk(stack)
        assert wait(lambda: _status(control) is not None, timeout=90), "control API never came back"

        assert _status(control) == acked, (
            f"restarted receiver reports {_status(control)}, but it acked {acked} before the restart"
        )
        r = control.post("/v1/upload", {"toLsn": acked})
        assert r.status_code == 200, r.text
        assert r.json()["pushedThroughLsn"] == acked, r.json()
    finally:
        _restore(stack)


def test_a_vanished_primary_is_fenced_and_streaming_resumes_when_it_returns(stack, primary, control, s3):
    """`pause` freezes the primary without closing its sockets, like a VM that disappeared."""
    primary.execute("CREATE TABLE IF NOT EXISTS stamp_p (i int, pad text)")
    primary.execute("INSERT INTO stamp_p SELECT g, repeat('x', 512) FROM generate_series(1, 4000) g")
    stack.pause("primary")
    paused = time.time()
    try:
        fenced = _wait_fenced(s3)
        took = time.time() - paused
        print(f"fenced {took:.1f}s after the primary froze")
        assert took < 25, took
        assert fenced["frontier_lsn"] == _status(control), fenced
    finally:
        stack.unpause("primary")
    assert wait(lambda: (_latest_state(s3) or {}).get("state") == "streaming", timeout=30), (
        f"streaming did not resume; latest state is {_latest_state(s3)}"
    )
    assert stack.wait_streaming({"standby", "receiver"}, timeout=180)


def test_a_short_blip_does_not_fence(stack, primary, control, s3):
    primary.execute("CREATE TABLE IF NOT EXISTS stamp_b (i int)")
    assert wait(lambda: (_latest_state(s3) or {}).get("state") == "streaming", timeout=30)
    before = _latest_state(s3)
    stack.pause("primary")
    time.sleep(1.5)
    stack.unpause("primary")
    time.sleep(8)
    assert _latest_state(s3) == before
    start = lsn_to_int(_status(control))
    primary.execute("INSERT INTO stamp_b SELECT generate_series(1, 1000)")
    assert wait(lambda: lsn_to_int(_status(control)) > start, timeout=30), "receiver stopped acking"
