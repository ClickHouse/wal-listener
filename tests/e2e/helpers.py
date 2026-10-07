"""Shared assertion/poll helpers for the E2E tests."""

from __future__ import annotations

import re
import time


def wait(cond, timeout: float = 60, interval: float = 1.0) -> bool:
    """Poll `cond` until truthy or timeout. Exceptions from `cond` count as not-ready
    (e.g. the control API is briefly down while the receiver restarts)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if cond():
                return True
        except Exception:  # noqa: BLE001 — transient during faults
            pass
        time.sleep(interval)
    return False


def lsn_to_int(pg_lsn: str) -> int:
    """`"1A/2B" -> int` (Postgres LSN text form)."""
    hi, lo = pg_lsn.split("/")
    return (int(hi, 16) << 32) | int(lo, 16)


def frontier(control) -> int:
    """The receiver's durable frontier from `GET /v1/status` (lastAcceptedLsn), over the
    mTLS control API (`control` is the conftest `Control` handle)."""
    r = control.get("/v1/status")
    r.raise_for_status()
    return lsn_to_int(r.json()["lastAcceptedLsn"])


def sole_acker_state(receiver_logs: str) -> str:
    """The receiver's latest sole-acker verdict parsed from its logs
    ("sole_acker X -> Y"): 'true' or 'false'. The poller starts in batch mode and logs
    only on a change, so no transition means 'false' — e.g. the standby was already
    streaming at the receiver's first poll."""
    transitions = re.findall(r"sole_acker \w+ -> (\w+)", receiver_logs)
    return transitions[-1] if transitions else "false"
