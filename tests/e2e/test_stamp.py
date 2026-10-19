"""The listener stamps how far it acked in object storage when it loses the primary.
Pausing the primary freezes it without closing the connection, like a dead host."""

from __future__ import annotations

import json
import time

from helpers import lsn_to_int, wait

KEY = "cluster/listener-state.json"
HBA = "$PGDATA/pg_hba.conf"
PARTIAL_DIR = "/var/lib/walg/partials"


def _stamp(s3):
    try:
        return json.loads(s3.get_object(Bucket="walg", Key=KEY)["Body"].read())
    except s3.exceptions.NoSuchKey:
        return None


def _wait_state(s3, state, timeout=60):
    assert wait(lambda: (_stamp(s3) or {}).get("state") == state, timeout=timeout), _stamp(s3)
    return _stamp(s3)


def _dr_tail_count(s3):
    return s3.list_objects_v2(Bucket="walg", Prefix="cluster/dr-tail/").get("KeyCount", 0)


def _receiver_flush(primary):
    row = primary.execute(
        "SELECT flush_lsn FROM pg_stat_replication WHERE application_name = 'receiver'"
    ).fetchone()
    return lsn_to_int(str(row[0])) if row and row[0] is not None else 0


def _churn(primary, rows=5000):
    primary.execute("CREATE TABLE IF NOT EXISTS stamp_probe (n int, pad text)")
    primary.execute(f"INSERT INTO stamp_probe SELECT g, repeat('x', 256) FROM generate_series(1, {rows}) g")


def _acks_resume(primary, past):
    _churn(primary)
    assert wait(lambda: _receiver_flush(primary) > past, timeout=60), "acks did not resume"


def _cut_control_link(stack, primary):
    """Reject only the receiver's control connection; replication is a separate hba line."""
    ip = stack.receiver
    stack.exec_in("primary", "sh", "-c", f"sed -i '1i hostssl all repl {ip}/32 reject' {HBA}")
    primary.execute("SELECT pg_reload_conf()")
    time.sleep(1)  # the reload is asynchronous; a reconnect before it lands gets through
    primary.execute(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
        f"WHERE usename = 'repl' AND backend_type = 'client backend' AND client_addr = '{ip}'"
    )


def _restore_control_link(stack, primary):
    stack.exec_in("primary", "sh", "-c", f"sed -i '/reject/d' {HBA}")
    primary.execute("SELECT pg_reload_conf()")


def test_stamps_when_the_primary_dies_and_clears_it_on_return(stack, primary, s3):
    _churn(primary)
    _wait_state(s3, "streaming")
    assert wait(lambda: _receiver_flush(primary) > 0, timeout=60)
    acked = _receiver_flush(primary)

    stack.pause("primary")
    try:
        s = _wait_state(s3, "sealed", timeout=30)
        assert s["primary"] == "primary"  # WAL_LISTENER_PRIMARY_HOST
        assert lsn_to_int(s["frontier"]) >= acked, "the stamp must cover every ack"
        assert _dr_tail_count(s3) >= 1
    finally:
        stack.unpause("primary")

    _wait_state(s3, "streaming")
    _acks_resume(primary, lsn_to_int(s["frontier"]))


def test_a_live_primary_never_gets_an_ack_past_the_stamp(stack, primary, s3):
    """Only the control link is cut, so WAL keeps streaming in while sealed."""
    _wait_state(s3, "streaming")
    _cut_control_link(stack, primary)
    try:
        frontier = lsn_to_int(_wait_state(s3, "sealed", timeout=30)["frontier"])
        _churn(primary)
        time.sleep(5)  # several status updates
        assert _receiver_flush(primary) <= frontier, "an ack got past the stamp"
    finally:
        _restore_control_link(stack, primary)
    _wait_state(s3, "streaming")
    _acks_resume(primary, frontier)


def test_an_empty_disk_restart_keeps_the_dead_primarys_stamp(stack, primary, s3):
    _wait_state(s3, "streaming")
    _churn(primary)
    restarts = stack.restart_count("receiver")
    stack.pause("primary")
    try:
        sealed = _wait_state(s3, "sealed", timeout=30)
        wiped = stack.exec_in("receiver", "sh", "-c", f"rm -rf {PARTIAL_DIR}/*")
        assert wiped.returncode == 0, wiped.stderr
        stack.crash("receiver")
        assert wait(lambda: stack.restart_count("receiver") > restarts, timeout=60)
        time.sleep(15)  # well past the stamp delay
        assert _stamp(s3) == sealed, "a process holding nothing overwrote the stamp"
    finally:
        stack.unpause("primary")
    _wait_state(s3, "streaming", timeout=90)


def test_with_s3_and_the_standby_down_a_restart_still_acks(stack, primary, s3):
    """With no standby acking, holding the startup cap for S3 would stall every commit."""
    _wait_state(s3, "streaming")
    restarts = stack.restart_count("receiver")
    stack.pause("standby")
    stack.pause("minio")
    try:
        stack.crash("receiver")
        assert wait(lambda: stack.restart_count("receiver") > restarts, timeout=60)
        assert wait(lambda: _receiver_flush(primary) > 0, timeout=60)
        before = _receiver_flush(primary)
        primary.execute("SET synchronous_commit = local")  # don't block on the ack itself
        _churn(primary)
        assert wait(lambda: _receiver_flush(primary) > before, timeout=60), "acks held"
        primary.execute("SET synchronous_commit = on")
    finally:
        stack.unpause("minio")
        stack.unpause("standby")

