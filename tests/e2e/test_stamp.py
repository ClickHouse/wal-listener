"""The listener stamps how far it acked in object storage when it loses the primary.
A dead host is a network cut: no FIN and no ACKs. A paused container still ACKs."""

from __future__ import annotations

import json
import subprocess
import time

from conftest import _connect
from helpers import lsn_to_int, wait

KEY = "cluster/listener-state.json"
PARTIAL_DIR = "/var/lib/walg/partials"
NET, PRIMARY = "walg-e2e_default", "walg-e2e-primary-1"


def _vanish():
    subprocess.run(["docker", "network", "disconnect", NET, PRIMARY], check=True)


def _come_back():
    subprocess.run(["docker", "network", "connect", "--alias", "primary", NET, PRIMARY], check=True)


def _stamp(s3):
    try:
        return json.loads(s3.get_object(Bucket="walg", Key=KEY)["Body"].read())
    except s3.exceptions.NoSuchKey:
        return None


def _wait_stamp(s3, timeout=90):
    assert wait(lambda: _stamp(s3) is not None, timeout=timeout), "no stamp"
    return _stamp(s3)


def _wait_unstamped(s3, timeout=120):
    """Removed once acks resume; on return the old walsender must time out first."""
    assert wait(lambda: _stamp(s3) is None, timeout=timeout), _stamp(s3)


def _receiver_flush(pg):
    row = pg.execute(
        "SELECT flush_lsn FROM pg_stat_replication WHERE application_name = 'receiver'"
    ).fetchone()
    return lsn_to_int(str(row[0])) if row and row[0] is not None else 0


def _churn(pg):
    pg.execute("CREATE TABLE IF NOT EXISTS stamp_probe (n int, pad text)")
    pg.execute("INSERT INTO stamp_probe SELECT g, repeat('x', 256) FROM generate_series(1, 5000) g")


def test_stamps_when_the_primary_vanishes_and_unstamps_on_return(stack, primary, s3):
    _churn(primary)
    assert wait(lambda: _receiver_flush(primary) > 0, timeout=60)
    acked = _receiver_flush(primary)

    _vanish()
    try:
        s = _wait_stamp(s3)
        assert s["primary"] == "primary"  # WAL_LISTENER_PRIMARY_HOST
        assert lsn_to_int(s["frontier"]) >= acked, "the stamp must cover every ack"
        assert s3.list_objects_v2(Bucket="walg", Prefix="cluster/dr-tail/").get("KeyCount", 0) >= 1
    finally:
        _come_back()

    _wait_unstamped(s3)
    with _connect(stack.primary) as pg:
        _churn(pg)
        assert wait(lambda: _receiver_flush(pg) > lsn_to_int(s["frontier"]), timeout=60)


def test_an_empty_disk_restart_keeps_and_serves_the_dead_primarys_stamp(stack, primary, control, s3):
    """The new process holds nothing, so it vouches for the stamp instead of 0/0: that
    is what lets the control plane fail over without reaching the old listener."""
    _churn(primary)
    restarts = stack.restart_count("receiver")
    _vanish()
    try:
        stamped = _wait_stamp(s3)
        wiped = stack.exec_in("receiver", "sh", "-c", f"rm -rf {PARTIAL_DIR}/*")
        assert wiped.returncode == 0, wiped.stderr
        stack.crash("receiver")
        assert wait(lambda: stack.restart_count("receiver") > restarts, timeout=60)
        time.sleep(30)  # past the TCP user timeout
        assert _stamp(s3) == stamped, "a process holding nothing overwrote the stamp"
        assert control.get("/v1/status").json()["lastAcceptedLsn"] == stamped["frontier"]
        r = control.post("/v1/upload", {"toLsn": stamped["frontier"]})
        assert r.status_code == 200, r.text
        assert r.json()["pushedThroughLsn"] == stamped["frontier"]
    finally:
        _come_back()
    _wait_unstamped(s3)


def _drop_bucket(s3):
    """Test-only: every PUT then fails at once with NoSuchBucket."""
    for o in s3.list_objects_v2(Bucket="walg").get("Contents", []):
        s3.delete_object(Bucket="walg", Key=o["Key"])
    s3.delete_bucket(Bucket="walg")


def test_a_retarget_while_unstamped_never_stamps_the_new_primary(stack, primary, control, s3):
    """Every stamp fails while the primary is gone; a re-target to a primary we can't
    reach yet must not stamp the old primary's WAL under the new name. Runs last: it
    drops the bucket."""
    _churn(primary)
    _drop_bucket(s3)
    _vanish()
    try:
        time.sleep(35)  # past the TCP user timeout, stamps failing
        r = control.post("/v1/connect", {"host": "10.255.255.1", "port": "5432"})
        assert r.status_code == 200, r.text
        s3.create_bucket(Bucket="walg")
        time.sleep(15)
        assert _stamp(s3) is None, _stamp(s3)
    finally:
        control.post("/v1/connect", {"host": "primary", "port": "5432"})
        _come_back()
