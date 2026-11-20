"""DR-tail request -> main-archive promotion (the archive-hole lane).

A DR-tail push is the definite signal that the primary will not archive the backlog it
left us: the control plane only asks when the primary is unavailable or is being promoted
away from. `dr-tail/` is a one-shot overlay read only by the promoting candidate, so
unless those segments ALSO reach the main archive (`wal_005/`), every later consumer — a
replacement standby, PITR, a fresh clone — hits a permanent hole. That is how a cluster
ends up pinned at one acker, unable to rebuild HA.

So `POST /v1/upload` arms `archive_backlog_requested`, and the disk manager's next sweep
promotes the backlog into the main archive.

Staging the un-archived backlog, in order:
  1. stop the store   -> the primary's `walrus wal-push` fails, so WAL goes un-archived
  2. churn 2 segments -> a small, fresh backlog only the receiver holds durably
  3. PAUSE the primary (SIGSTOP) -> it can never archive that backlog, not even on retry
  4. start the store  -> S3 is reachable again, but only the receiver can use it

Freezing the primary is what makes the assertion sound: with it stopped dead, any new
main-archive object can only be the receiver's. It also mirrors the real trigger (the CP
pushes a DR-tail precisely when the primary is unavailable) and exercises the gate-less
sweep path, since the poller has no gate to read.

`pause` rather than `stop` deliberately, because it is the harder case and doubles as the
regression test for the poller's bounded awaits: a SIGSTOPped primary keeps its TCP
connection open and simply never answers, where a stopped one refuses the connection and
fails fast. Un-bounded, `peer_flush_lsn` then blocks the loop forever and the request is
never serviced — observed exactly that way before `CONTROL_QUERY_TIMEOUT` existed (the
DR-tail push succeeded, then not one further receiver log line).

Note: `ALTER SYSTEM SET archive_command` is NOT usable for this. compose passes
`archive_command` on the postgres command line, and command-line options take precedence
over `postgresql.auto.conf`, so the override is silently ignored.

This file gets its own stack (module-scoped fixture), so the receiver starts with an empty
backlog — the other archive tests churn enough WAL to trip the stall heuristic on their own.
"""

from __future__ import annotations

from helpers import wait

# One sweep interval is 30s (DISK_MANAGER_INTERVAL); allow margin for a slow sweep.
QUIET_WINDOW_S = 38


def _churn_segments(primary, table, n):
    """Produce exactly `n` complete segments: a SMALL insert plus a forced switch.

    Small on purpose. `pg_switch_wal()` closes the segment however little is in it, so this
    controls the segment count precisely — whereas a 16 MiB insert yields two or more
    segments once full-page writes are counted. The backlog has to stay well under the
    stall trigger (~5 of the 8-segment budget) or the pre-existing archiver-stall heuristic
    would archive it on its own and this test would prove nothing about the DR-tail signal.
    """
    primary.execute(f"CREATE TABLE IF NOT EXISTS {table} (i int, pad text)")
    for _ in range(n):
        primary.execute(
            f"INSERT INTO {table} SELECT g, repeat('x', 512) FROM generate_series(1, 2000) g"
        )
        primary.execute("SELECT pg_switch_wal()")


def _main_archive_keys(s3) -> set[str]:
    """Keys under the MAIN archive prefix. Deliberately not `dr-tail/` — that prefix is
    what already worked and is not what the hole was about."""
    resp = s3.list_objects_v2(Bucket="walg", Prefix="cluster/wal_")
    return {o["Key"] for o in resp.get("Contents", [])}


def test_dr_tail_request_promotes_the_backlog_into_the_main_archive(stack, primary, control, s3):
    """Strand a small backlog the primary can never archive, then push a DR-tail: the
    receiver must promote those segments into the MAIN archive and retire the request."""
    paused = False
    try:
        stack.stop("minio")
        _churn_segments(primary, "churn_archive_request", n=2)

        # The primary genuinely failed to archive — otherwise there is no backlog to test.
        # The archiver picks up a `.ready` file asynchronously, so give it a moment to try.
        # (The connection is autocommit, so each poll reads a fresh stats snapshot.)
        assert wait(
            lambda: primary.execute("SELECT failed_count FROM pg_stat_archiver").fetchone()[0] > 0,
            timeout=60,
            interval=2,
        ), "primary's archiver never failed with S3 down; no backlog staged"

        stack.pause("primary")
        paused = True
        stack.start("minio")

        before = _main_archive_keys(s3)
        quiet_mark = len(stack.logs("receiver"))

        # Precondition: with the primary frozen, nothing else writes the main archive, so any
        # growth after the push is attributable to the receiver. Held for longer than a sweep
        # interval. (Necessity of the signal rests on the backlog being under the stall
        # trigger — see `_churn_segments` — and is checked by disarming the signal and
        # confirming this test then fails, which a precondition here cannot establish.)
        assert not wait(
            lambda: _main_archive_keys(s3) - before, timeout=QUIET_WINDOW_S, interval=3
        ), (
            "the main archive grew before any DR-tail request:\n"
            f"{sorted(_main_archive_keys(s3) - before)}\n{stack.logs('receiver')[quiet_mark:][-2000:]}"
        )

        to_lsn = control.get("/v1/status").json()["lastAcceptedLsn"]
        r = control.post("/v1/upload", {"toLsn": to_lsn})
        assert r.status_code == 200, r.text
        assert r.json()["archiveRequested"] is True, r.text

        # The armed sweep fires off-cadence (the poller consumes the flag on its next 500ms
        # tick), so this should not need a full sweep interval. With the primary frozen,
        # these keys can only be the receiver's.
        assert wait(lambda: _main_archive_keys(s3) - before, timeout=90, interval=2), (
            "DR-tail request did not promote the backlog into the main archive:\n"
            f"{stack.logs('receiver')[quiet_mark:][-3000:]}"
        )

        # It was the REQUEST that drove it, not the stall heuristic: the disk manager tags
        # the sweep with its reason. Only log output produced after the push is considered.
        new_logs = stack.logs("receiver")[quiet_mark:]
        assert "fallback archival (DR-tail request)" in new_logs, (
            f"archival was not attributed to the DR-tail request:\n{new_logs[-3000:]}"
        )

        # …and the request is retired rather than re-armed forever, now that it drained.
        assert wait(
            lambda: "DR-tail archive request satisfied" in stack.logs("receiver")[quiet_mark:],
            timeout=60,
            interval=2,
        ), (
            "DR-tail archive request was never retired:\n"
            f"{stack.logs('receiver')[quiet_mark:][-3000:]}"
        )
    finally:
        if paused:
            stack.unpause("primary")
        stack.start("minio")
