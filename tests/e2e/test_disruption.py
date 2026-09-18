"""Disruption gating — the receiver's own answer to "may I be moved?".

The receiver is a synchronous quorum acker: removing it while it is the *sole* live
acker leaves the primary with nobody to satisfy `synchronous_commit`, so writes block.
`GET /validate-shutdown` on the admin port is the pod's independent, fail-closed veto —
the operator ANDs it with the control plane's own verdict before evicting or deleting.

`STABLE_S` mirrors the receiver's compiled-in stability window; there is no knob to
shorten it, so the waits below have to accommodate it.
"""

from __future__ import annotations

import time

from helpers import wait

STABLE_S = 15


def _churn(primary, table):
    """One small write. Credit-back to non-sole-acker needs the peer's flush LSN to
    advance on PEER_CREDIT_POLLS *consecutive* 500ms polls, so a single burst is not
    enough — callers keep writing for as long as they wait on the verdict."""
    primary.execute(
        f"INSERT INTO {table} SELECT g, repeat('x', 512) FROM generate_series(1, 200) g"
    )


def _wait_allowed(admin, primary, timeout):
    """Wait for a movable verdict, writing throughout.

    The writes are not incidental: crediting a standby back to non-sole-acker needs its
    flush LSN to ADVANCE on consecutive polls, so on a silent cluster a receiver that
    ever saw "no peer" stays sole-acker indefinitely. See the PR notes.
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        _churn(primary, "churn_disruption")
        if (_verdict(admin) or {}).get("allowed"):
            return True
        time.sleep(0.3)
    return False


def _verdict(admin):
    """The parsed verdict, or None while the admin API is unreachable."""
    try:
        r = admin.get("/validate-shutdown")
        return r.json() if r.status_code == 200 else None
    except Exception:  # noqa: BLE001 — connection refused while the container restarts
        return None


def test_receiver_permits_a_move_only_when_a_peer_covers_the_quorum(stack, primary, admin):
    """The headline gate: with the standby acking, the receiver is expendable; kill the
    standby and it must veto its own removal within the poller's detection window."""
    primary.execute("CREATE TABLE IF NOT EXISTS churn_disruption (i int, pad text)")
    try:
        assert _wait_allowed(admin, primary, timeout=120), (
            f"healthy stack never became movable: {_verdict(admin)}"
        )

        stack.stop("standby")
        assert wait(lambda: not (_verdict(admin) or {"allowed": True})["allowed"], timeout=60), (
            "receiver still permits a move after losing its only peer acker"
        )
        v = _verdict(admin)
        assert any("sole synchronous acker" in r for r in v["reasons"]), v
        assert v["retryAfterSeconds"] > 0, "a blocked verdict must say when to retry"
    finally:
        stack.start("standby")
        stack.wait_streaming({"standby", "receiver"}, timeout=180)


def test_a_returned_standby_must_hold_before_the_receiver_is_movable(stack, primary, admin):
    """The AZ-move case: ubicloud provisions the standby and immediately wants the pod
    moved. The receiver must not consent the instant the peer reappears — it reports the
    remaining window so the caller can requeue precisely instead of polling blindly."""
    primary.execute("CREATE TABLE IF NOT EXISTS churn_disruption (i int, pad text)")
    try:
        stack.stop("standby")
        assert wait(lambda: not (_verdict(admin) or {"allowed": True})["allowed"], timeout=60)

        stack.start("standby")
        assert stack.wait_streaming({"standby", "receiver"}, timeout=180)

        # Keep writing throughout: the peer must advance on consecutive polls to be
        # credited back. Between that and the window elapsing the verdict is "not yet"
        # WITH a countdown — the value the operator requeues on.
        saw_countdown = False
        deadline = time.time() + 120
        while time.time() < deadline:
            _churn(primary, "churn_disruption")
            v = _verdict(admin) or {}
            if v.get("allowed"):
                break
            if any("stable for" in r for r in v.get("reasons", [])):
                saw_countdown = True
                assert 0 < v["retryAfterSeconds"] <= STABLE_S, v
            time.sleep(0.3)

        assert (_verdict(admin) or {}).get("allowed"), (
            f"receiver never became movable after the standby returned: {_verdict(admin)}"
        )
        assert saw_countdown, "never observed the stability window being served as a countdown"
    finally:
        stack.start("standby")
        stack.wait_streaming({"standby", "receiver"}, timeout=180)
