"""The listener stamps its state in object storage when it loses the primary.

A failover that can't reach the listener reads `listener-state.json` instead: how far the
listener acked (`frontier`) and how far that is uploaded (`delivered`). Pausing the primary
freezes it without closing the connection, like a dead host.
"""

from __future__ import annotations

import json

from helpers import frontier, lsn_to_int, wait

KEY = "cluster/listener-state.json"


def _stamp(s3):
    try:
        return json.loads(s3.get_object(Bucket="walg", Key=KEY)["Body"].read())
    except s3.exceptions.NoSuchKey:
        return None


def test_listener_stamps_when_the_primary_is_gone_and_clears_it_on_return(stack, primary, control, s3):
    primary.execute("CREATE TABLE stamp_probe (n int)")
    primary.execute("INSERT INTO stamp_probe SELECT generate_series(1, 5000)")
    assert wait(lambda: (_stamp(s3) or {}).get("state") == "streaming", timeout=60)
    acked = frontier(control)
    host = control.get("/v1/status").json()["targetPrimary"].rsplit(":", 1)[0]

    stack.pause("primary")
    try:
        assert wait(lambda: (_stamp(s3) or {}).get("state") == "sealed", timeout=30), _stamp(s3)
        s = _stamp(s3)
        assert s["primary"] == host
        assert lsn_to_int(s["frontier"]) >= acked, "the stamp must cover everything acked"
        assert s["delivered"] == s["frontier"], "the whole tail is in object storage"
        listed = s3.list_objects_v2(Bucket="walg", Prefix="cluster/dr-tail/")
        assert listed.get("KeyCount", 0) >= 1
    finally:
        stack.unpause("primary")

    # Back again: the stamp goes before the listener acks anything new.
    assert wait(lambda: (_stamp(s3) or {}).get("state") == "streaming", timeout=60)
    primary.execute("INSERT INTO stamp_probe SELECT generate_series(1, 5000)")
    assert wait(lambda: frontier(control) > lsn_to_int(s["frontier"]), timeout=60)
