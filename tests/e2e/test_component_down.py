"""Phase-1 core-fault scenarios — the receiver's headline HA guarantees.

Both share the session stack and restore it (unpause / wait for rejoin) so they
compose with the smoke tests regardless of order.
"""

from __future__ import annotations

import time

from helpers import frontier, sole_acker_state, wait


def _churn(primary, table: str, rows: int = 4000):
    """Commit `rows` of WAL-generating work + rotate a segment on the primary."""
    primary.execute(f"CREATE TABLE IF NOT EXISTS {table} (i int, pad text)")
    primary.execute(
        f"INSERT INTO {table} SELECT g, repeat('x', 256) FROM generate_series(1, {rows}) g"
    )
    primary.execute("SELECT pg_switch_wal()")


def _churn_for(primary, table: str, seconds: float):
    """Commit continuously for `seconds` — the sole-acker poller only changes verdict
    after ~3 consecutive 500ms polls see the peer advance, so the peer's flush LSN must
    keep moving; discrete bursts leave gaps that reset the counter."""
    primary.execute(f"CREATE TABLE IF NOT EXISTS {table} (i int, pad text)")
    deadline = time.time() + seconds
    while time.time() < deadline:
        primary.execute(
            f"INSERT INTO {table} SELECT g, repeat('x', 256) FROM generate_series(1, 2000) g"
        )


def _sole(stack):
    return sole_acker_state(stack.logs("receiver"))


def test_standby_loss_keeps_quorum_and_flips_receiver_to_sole_acker(stack, primary):
    """Full flip-and-back cycle, each phase driven by live WAL so the transitions are
    real (the receiver only changes verdict on an *advancing* peer):
      1. with the standby streaming + writes flowing → batch mode (credited back);
      2. pause the standby → ANY-1 survives on the receiver alone (commits don't stall)
         and the receiver flips to sole-acker;
      3. resume the standby → credited back to batch mode."""
    # A stalled commit raises instead of hanging — a stall would mean quorum did NOT
    # survive standby loss.
    primary.execute("SET statement_timeout = '15s'")

    # 1. Establish the batch-mode pre-state (needs an advancing peer, i.e. sustained
    #    writes), so the flip in step 2 is a genuine transition, not the startup verdict.
    _churn_for(primary, "churn_sole", seconds=6)
    assert wait(lambda: _sole(stack) == "false", timeout=40), (
        "receiver never reached batch mode with the standby streaming + writes flowing"
    )

    try:
        stack.pause("standby")
        # 2. Commits still succeed (receiver satisfies ANY-1) and advance our frontier,
        #    which is what lets the poller declare the frozen peer dead.
        _churn_for(primary, "churn_sole", seconds=5)
        assert wait(lambda: _sole(stack) == "true", timeout=40), (
            "receiver did not flip to sole-acker after the standby was paused"
        )
    finally:
        stack.unpause("standby")

    # 3. Standby rejoins; keep writing so the peer advances and the receiver credits back.
    assert stack.wait_streaming({"standby", "receiver"}, timeout=90)
    _churn_for(primary, "churn_sole", seconds=8)
    assert wait(lambda: _sole(stack) == "false", timeout=40), (
        "receiver was not credited back to batch mode after the standby returned"
    )


def test_receiver_crash_rejoins_from_slot(stack, primary, control):
    """Hard-crash the receiver (SIGKILL its process): the standby covers ANY-1
    meanwhile, Docker's restart policy revives it, and it resumes from its replication
    slot's restart_lsn — rejoining the quorum with an advancing frontier."""
    before = frontier(control)
    restarts_before = stack.restart_count("receiver")

    stack.crash("receiver")
    # Prove the crash actually took it down (not a no-op): the container restarted.
    assert wait(lambda: stack.restart_count("receiver") > restarts_before, timeout=60), (
        "receiver container did not restart — the crash was a no-op"
    )
    assert stack.wait_streaming({"standby", "receiver"}, timeout=120), (
        "receiver did not rejoin pg_stat_replication after crashing"
    )

    _churn(primary, "churn_crash", rows=20000)
    assert wait(lambda: frontier(control) > before, timeout=60), (
        f"receiver frontier did not advance past {before:#x} after rejoin"
    )
