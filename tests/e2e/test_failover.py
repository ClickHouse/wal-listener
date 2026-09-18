"""Primary failover -> RPO=0 (standalone, no control plane).

This file is destructive — it stops the primary and `pg_promote`s the standby, permanently
swapping the topology. The module-scoped `stack` fixture gives this file its OWN fresh
compose stack and tears it down afterwards, so nothing leaks into the other test files.

The standby is a synchronous quorum member, so it holds every committed row: promoting it
loses nothing (RPO=0). The receiver is then re-targeted at the promoted primary via
`POST /v1/connect` (no restart) and resumes streaming over verify-ca mTLS — which requires
the promoted node to serve SSL (see pg/standby-entrypoint.sh).
"""

from __future__ import annotations

from helpers import frontier, wait


def _streaming_apps(conn) -> set[str]:
    return {
        r[0]
        for r in conn.execute(
            "SELECT application_name FROM pg_stat_replication WHERE state = 'streaming'"
        ).fetchall()
    }


def test_failover_promote_standby_retarget_receiver_rpo_zero(stack, primary, standby, control):
    # 1. Probe: a monotonic committed counter; record the high-water mark on the primary.
    primary.execute("CREATE TABLE IF NOT EXISTS rpo_probe (n int PRIMARY KEY)")
    primary.execute(
        "INSERT INTO rpo_probe SELECT g FROM generate_series(1, 500) g ON CONFLICT DO NOTHING"
    )
    committed = primary.execute("SELECT max(n) FROM rpo_probe").fetchone()[0]
    assert committed == 500

    # 2. Fail the primary, then promote the standby (a sync acker → holds all committed WAL).
    stack.stop("primary")
    standby.execute("SELECT pg_promote(wait => true, wait_seconds => 60)")
    assert wait(
        lambda: standby.execute("SELECT pg_is_in_recovery()").fetchone()[0] is False,
        timeout=60,
    ), "standby did not leave recovery after pg_promote"

    # 3. RPO=0: the promoted primary holds every committed probe row (no data lost).
    recovered = standby.execute("SELECT max(n) FROM rpo_probe").fetchone()[0]
    assert recovered == committed, (
        f"RPO breach: promoted primary has max(n)={recovered}, committed={committed}"
    )

    # 4. Re-target the receiver at the promoted primary (no restart) → it resumes streaming.
    r = control.post("/v1/connect", {"host": stack.standby})
    assert r.status_code == 200, r.text
    assert wait(lambda: "receiver" in _streaming_apps(standby), timeout=120), (
        "receiver did not resume streaming from the promoted primary after /v1/connect"
    )
    # The retarget is observable, not fire-and-forget: /v1/status reports the target
    # both loops are using, so a control loop still dialling the demoted host is
    # visible rather than silently degrading sole-acker and retention.
    assert wait(
        lambda: control.get("/v1/status").json().get("targetPrimary", "").startswith(
            stack.standby
        ),
        timeout=60,
    ), f"status still reports the old target: {control.get('/v1/status').json()}"

    # 5. Its durable frontier advances on the new primary's writes.
    before = frontier(control)
    standby.execute(
        "INSERT INTO rpo_probe SELECT g FROM generate_series(501, 4000) g ON CONFLICT DO NOTHING"
    )
    standby.execute("SELECT pg_switch_wal()")
    assert wait(lambda: frontier(control) > before, timeout=90), (
        f"receiver frontier did not advance past {before:#x} after re-targeting"
    )
