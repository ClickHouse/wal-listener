"""Fence scenarios past the basic outage: only the control link cut while the stream
lives, graceful shutdown, the object store down or hung at boot, a crash on the same
disk, and a failover. Each test leaves the stack streaming again; failover goes last.
"""

from __future__ import annotations

import json
import subprocess
import time

from conftest import _connect, _s3_client
from helpers import lsn_to_int, wait

STATE_PREFIX = "cluster/listener-state/"
HBA = "$PGDATA/pg_hba.conf"


def _latest_state(s3):
    try:
        objs = s3.list_objects_v2(Bucket="walg", Prefix=STATE_PREFIX).get("Contents", [])
        if not objs:
            return None
        key = max(o["Key"] for o in objs)
        return json.loads(s3.get_object(Bucket="walg", Key=key)["Body"].read())
    except Exception:  # noqa: BLE001 - the object store is down in some tests
        return None


def _wait_state(s3, state, after=0, timeout=60):
    """The latest record once it is `state` with a generation above `after`."""
    def ok():
        r = _latest_state(s3)
        return r is not None and r["state"] == state and r["generation"] > after

    assert wait(ok, timeout=timeout), f"no {state} record; latest is {_latest_state(s3)}"
    return _latest_state(s3)


def _status(control):
    try:
        r = control.get("/v1/status")
        return r.json()["lastAcceptedLsn"] if r.status_code == 200 else None
    except Exception:  # noqa: BLE001 - refused while the receiver restarts
        return None


def _settled(control, quiet=6, timeout=90):
    last, since, deadline = _status(control), time.time(), time.time() + timeout
    while time.time() < deadline:
        time.sleep(1)
        now = _status(control)
        if now != last:
            last, since = now, time.time()
        elif time.time() - since >= quiet:
            break
    return last


def _receiver_flush(primary):
    """What the receiver last acked to the primary, as an int (0 = nothing yet)."""
    row = primary.execute(
        "SELECT flush_lsn FROM pg_stat_replication WHERE application_name = 'receiver'"
    ).fetchone()
    return lsn_to_int(str(row[0])) if row and row[0] is not None else 0


def _cut_control_link(stack, primary):
    """Reject only the receiver's control connection; replication is a separate hba line."""
    ip = stack.receiver
    stack.exec_in("primary", "sh", "-c", f"sed -i '1i hostssl all repl {ip}/32 reject' {HBA}")
    primary.execute("SELECT pg_reload_conf()")
    primary.execute(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
        f"WHERE usename = 'repl' AND backend_type = 'client backend' AND client_addr = '{ip}'"
    )


def _restore_control_link(stack, primary):
    stack.exec_in("primary", "sh", "-c", f"sed -i '/reject/d' {HBA}")
    primary.execute("SELECT pg_reload_conf()")


def _streaming(primary):
    rows = primary.execute(
        "SELECT application_name FROM pg_stat_replication WHERE state = 'streaming'"
    ).fetchall()
    return {r[0] for r in rows}


def _current_lsn(primary):
    return lsn_to_int(str(primary.execute("SELECT pg_current_wal_lsn()").fetchone()[0]))


def _churn(primary, table, rows=2000):
    primary.execute(f"CREATE TABLE IF NOT EXISTS {table} (i int, pad text)")
    primary.execute(f"INSERT INTO {table} SELECT g, repeat('x', 256) FROM generate_series(1, {rows}) g")


def _fresh_state(stack, s3):
    """Test-only reset: an empty state log, so each scenario starts from a known bound
    instead of whatever an earlier test left (an unknown bound never clears)."""
    stack._dc("stop", "-t", "30", "receiver")
    for o in s3.list_objects_v2(Bucket="walg", Prefix=STATE_PREFIX).get("Contents", []):
        s3.delete_object(Bucket="walg", Key=o["Key"])
    stack._dc("start", "receiver")
    r = _wait_state(s3, "streaming", timeout=90)
    assert r["inherited"] is not None, r
    assert stack.wait_streaming({"standby", "receiver"}, timeout=120)
    return r


def _empty_disk_restart(stack):
    stack._dc("rm", "-sf", "receiver")
    stack._dc("up", "-d", "--no-deps", "receiver")


def test_cutting_only_the_control_link_fences_and_caps_live_acks(stack, primary, control, s3):
    """The stream keeps delivering WAL, so this is the one case where the cap holds back
    acks the receiver could otherwise send. Commits keep working through the standby."""
    _churn(primary, "cut_t")
    before = _wait_state(s3, "streaming")["generation"]
    try:
        _cut_control_link(stack, primary)
        fenced = _wait_state(s3, "fenced", after=before, timeout=60)
        frontier = lsn_to_int(fenced["frontier_lsn"])

        _churn(primary, "cut_t", rows=4000)  # commits: the standby still acks
        assert _current_lsn(primary) > frontier
        time.sleep(3)
        assert "receiver" in _streaming(primary), "the stream itself should stay up"
        assert _receiver_flush(primary) <= frontier, (
            f"receiver acked {_receiver_flush(primary):#x} past its fence {frontier:#x}"
        )
    finally:
        _restore_control_link(stack, primary)

    _wait_state(s3, "streaming", after=fenced["generation"], timeout=60)
    assert wait(lambda: _receiver_flush(primary) > frontier, timeout=60), "acks did not resume"


def test_a_stream_that_only_gets_keepalives_still_takes_the_cap(stack, primary, control, s3):
    """A primary that sends keepalives faster than the receiver's 10 s read timeout never
    lets the stream go quiet. Seen on dev with a primary shutting down; here a short
    wal_sender_timeout does the same to an idle stream."""
    first = _fresh_state(stack, s3)
    primary.execute("ALTER SYSTEM SET wal_sender_timeout = '4s'")
    primary.execute("SELECT pg_reload_conf()")
    try:
        time.sleep(12)  # idle: nothing but keepalives on the stream
        _cut_control_link(stack, primary)
        cut = time.time()
        fenced = _wait_state(s3, "fenced", after=first["generation"], timeout=40)
        took = time.time() - cut
        print(f"fenced {took:.1f}s after the control link was cut")
        assert took < 12, f"the receiver took {took:.1f}s to take the cap"
        assert "receiver" in _streaming(primary), "the stream itself should stay up"
    finally:
        _restore_control_link(stack, primary)
        primary.execute("ALTER SYSTEM RESET wal_sender_timeout")
        primary.execute("SELECT pg_reload_conf()")
    _wait_state(s3, "streaming", after=fenced["generation"], timeout=60)


def test_graceful_shutdown_fences_and_an_empty_disk_restart_serves_it(stack, primary, control, s3):
    _churn(primary, "stop_t")
    latest = _wait_state(s3, "streaming")
    settled = _settled(control)

    start = time.time()
    stack._dc("stop", "-t", "30", "receiver")  # the receiver can need ~15s; see the report
    took = time.time() - start
    fenced = _wait_state(s3, "fenced", after=latest["generation"], timeout=10)
    print(f"graceful stop took {took:.1f}s")
    assert lsn_to_int(fenced["frontier_lsn"]) >= lsn_to_int(settled), (fenced, settled)

    _empty_disk_restart(stack)
    assert wait(lambda: _status(control) is not None, timeout=60)
    assert lsn_to_int(_status(control)) >= lsn_to_int(fenced["frontier_lsn"])
    _wait_state(s3, "streaming", after=fenced["generation"], timeout=60)
    assert stack.wait_streaming({"standby", "receiver"}, timeout=120)


def test_no_acks_while_the_object_store_is_down_at_boot(stack, primary, control, s3):
    latest = _latest_state(s3)
    stack.stop("minio")
    try:
        restarts = stack.restart_count("receiver")
        stack.crash("receiver")
        assert wait(lambda: stack.restart_count("receiver") > restarts, timeout=60)
        # `stack.wait_streaming` needs a replay position, which a capped receiver never reports.
        assert wait(lambda: "receiver" in _streaming(primary), timeout=120), "receiver did not reconnect"
        _churn(primary, "s3down_t")  # commits: the standby acks
        time.sleep(3)
        assert _receiver_flush(primary) == 0, (
            f"receiver acked {_receiver_flush(primary):#x} with no streaming record"
        )
    finally:
        stack.start("minio")
    s3 = _s3_client(stack)  # the restarted container may have a new address
    _wait_state(s3, "streaming", after=latest["generation"], timeout=90)
    assert wait(lambda: _receiver_flush(primary) > 0, timeout=60), "acks did not start"


def test_a_hung_object_store_does_not_keep_the_api_down(stack, primary, control, s3):
    latest = _latest_state(s3)
    stack.pause("minio")
    try:
        _empty_disk_restart(stack)
        start = time.time()
        assert wait(lambda: _status(control) is not None, timeout=30, interval=0.5), (
            "control API did not bind while the object store hangs"
        )
        print(f"API bound {time.time() - start:.1f}s after restart with S3 hung")
        assert wait(lambda: "receiver" in _streaming(primary), timeout=120)
        time.sleep(3)
        assert _receiver_flush(primary) == 0, "acked with no streaming record"
    finally:
        stack.unpause("minio")
    s3 = _s3_client(stack)
    _wait_state(s3, "streaming", after=latest["generation"], timeout=120)
    assert wait(lambda: _receiver_flush(primary) > 0, timeout=60), "acks did not start"


def _minio_healthy(stack):
    """The primary depends on a healthy MinIO; a pause fails its health checks for a while."""
    cid = subprocess.run([*stack.compose, "ps", "-q", "minio"], capture_output=True, text=True).stdout.strip()
    state = subprocess.run(
        ["docker", "inspect", "-f", "{{.State.Health.Status}}", cid], capture_output=True, text=True
    ).stdout.strip()
    return state == "healthy"


def _crash_receiver(stack):
    restarts = stack.restart_count("receiver")
    stack.crash("receiver")
    assert wait(lambda: stack.restart_count("receiver") > restarts, timeout=60)


def test_after_a_sigkill_the_primary_bounds_the_lost_acks_and_fencing_works(stack, primary, control, s3):
    """Without a recovery mark the restart cannot know how far the killed run acked. It
    stays capped until it reads the primary's flushed position while holding the slot,
    which bounds every earlier ack, then fences normally."""
    first = _fresh_state(stack, s3)
    _churn(primary, "kill_t")
    _crash_receiver(stack)
    second = _wait_state(s3, "streaming", after=first["generation"], timeout=90)
    assert second["inherited"] is not None, second
    assert lsn_to_int(second["inherited"]["frontier_lsn"]) > 0, second
    assert stack.wait_streaming({"standby", "receiver"}, timeout=120)

    _churn(primary, "kill_t")
    stack.stop("primary")
    try:
        acked = _settled(control)
        fenced = _wait_state(s3, "fenced", after=second["generation"], timeout=60)
        assert lsn_to_int(fenced["frontier_lsn"]) >= lsn_to_int(acked), (fenced, acked)
    finally:
        stack.start("primary")
    assert stack.wait_streaming({"standby", "receiver"}, timeout=180)


def test_a_crash_after_a_clean_disconnect_keeps_the_bound(stack, primary, control, s3):
    """Losing the primary writes the recovery mark at once; a crash before the fence lands
    leaves only our `streaming` record, and the exact recovery keeps the bound known."""
    first = _fresh_state(stack, s3)
    _churn(primary, "mark_t")
    acked = _settled(control)
    stack.pause("minio")  # no fence can land, however long the primary takes to stop
    try:
        stack.stop("primary")  # the stream ends and the mark is written
        _crash_receiver(stack)
    finally:
        stack.unpause("minio")
    assert wait(lambda: _minio_healthy(stack), timeout=90), "minio stayed unhealthy"
    try:
        s3 = _s3_client(stack)
        assert _latest_state(s3) == first, f"fenced before the crash: {_latest_state(s3)}"
        assert wait(lambda: _status(control) is not None, timeout=60)
        assert lsn_to_int(_status(control)) >= lsn_to_int(acked)
    finally:
        stack.start("primary")
    second = _wait_state(s3, "streaming", after=first["generation"], timeout=90)
    assert second["inherited"] is not None, f"exact recovery lost the bound: {second}"
    assert stack.wait_streaming({"standby", "receiver"}, timeout=180)

    with _connect(stack.primary) as primary:  # the old connection died with the primary
        _churn(primary, "mark_t")
    stack.stop("primary")
    try:
        acked = _settled(control)
        again = _wait_state(s3, "fenced", after=second["generation"], timeout=60)
        assert again["frontier_lsn"] == acked, again
    finally:
        stack.start("primary")
    assert stack.wait_streaming({"standby", "receiver"}, timeout=180)


def test_failover_fences_then_streams_from_the_new_primary(stack, primary, standby, control, s3):
    latest = _wait_state(s3, "streaming")  # no reset: an earlier unknown bound must have cleared
    assert latest["inherited"] is not None, latest
    _churn(primary, "fo_t")
    stack.stop("primary")
    fenced = _wait_state(s3, "fenced", after=latest["generation"], timeout=60)

    standby.execute("SELECT pg_promote(wait => true, wait_seconds => 60)")
    r = control.post("/v1/connect", {"host": stack.standby})
    assert r.status_code == 200, r.text
    _wait_state(s3, "streaming", after=fenced["generation"], timeout=120)

    before = lsn_to_int(_status(control))
    standby.execute("INSERT INTO fo_t SELECT g, 'y' FROM generate_series(1, 4000) g")
    standby.execute("SELECT pg_switch_wal()")
    assert wait(lambda: lsn_to_int(_status(control)) > before, timeout=90), "no progress"
    assert wait(lambda: _receiver_flush(standby) > before, timeout=60), "no acks to the new primary"
