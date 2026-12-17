"""E2E test fixtures: build the images, bring the compose stack up, and expose typed
clients (primary SQL, S3, control API).
"""

from __future__ import annotations

import os
import pathlib
import shutil
import ssl
import subprocess
import time

import boto3
import psycopg
import pytest
import requests
from botocore.client import Config as BotoConfig
from requests.adapters import HTTPAdapter
from urllib3.poolmanager import PoolManager

E2E_DIR = pathlib.Path(__file__).parent
WAL_LISTENER = E2E_DIR.parent.parent          # repo root
CERT_DIR = WAL_LISTENER / "tests" / "cert"    # test PKI (gen-certs.sh -> out/)

RECEIVER_IMAGE = "walg-e2e/receiver:test"
RECEIVER_BASE_IMAGE = "walg-e2e/receiver-base:test"  # the production docker/Dockerfile
CERT_SEED_IMAGE = "walg-e2e/cert-seed:test"
PG_IMAGE = "walg-e2e/pg:test"

S3_BUCKET = "walg"
# Compose still calls the object store `minio`: the fault-injection tests stop and
# start it by that name.
S3_SERVICE = "minio"
S3_PREFIX = "cluster"  # WALG_S3_PREFIX = s3://walg/cluster


def _run(cmd, **kw):
    print("+", " ".join(map(str, cmd)), flush=True)
    return subprocess.run(cmd, check=True, **kw)


def _s3_client(stack):
    return boto3.client(
        "s3",
        endpoint_url=f"http://{stack.s3}:9000",
        aws_access_key_id="walg",
        aws_secret_access_key="walg-secret",
        region_name="us-east-1",
        config=BotoConfig(s3={"addressing_style": "path"}),
    )


def _ensure_bucket(stack, timeout=90):
    """Create the archive bucket, retrying while the object store comes up."""
    deadline = time.time() + timeout
    while True:
        try:
            _s3_client(stack).create_bucket(Bucket=S3_BUCKET)
            return
        except Exception as e:  # noqa: BLE001 — not listening yet, or already created
            if "BucketAlreadyOwnedByYou" in str(e) or "BucketAlreadyExists" in str(e):
                return
            if time.time() > deadline:
                raise
            time.sleep(1)


@pytest.fixture(scope="session")
def images(tmp_path_factory):
    """Build the E2E images once. The receiver is the PRODUCTION docker/Dockerfile image
    (tagged `receiver-base`) plus a procps overlay for the crash test — so it runs the
    real entrypoint.sh; walrus 0.3.7 is a crates.io lib dep, no wal-rus checkout needed.
    The pg image installs the matching walrus CLI from crates.io. `cert-seed` carries the
    test PKI for the compose cert-init service to seed the receiver's cert volume."""
    # Generate the test PKI (idempotent). cert-seed bakes it (this daemon can't
    # bind-mount host paths); cert-init copies it into the receiver's volume at runtime.
    _run([str(CERT_DIR / "gen-certs.sh")])

    ctx = tmp_path_factory.mktemp("e2e-build-ctx")
    # pg init/standby scripts + the PKI, staged for the pg + cert-seed image COPYs.
    shutil.copytree(E2E_DIR / "pg", ctx / "pg-assets")
    shutil.copytree(CERT_DIR / "out", ctx / "certs")
    images_dir = E2E_DIR / "images"
    env = {**os.environ, "DOCKER_BUILDKIT": "1"}

    # Production receiver image — built from the repo root (.dockerignore keeps target/
    # + .git out); it's the base the overlay layers procps onto.
    _run(["docker", "build", "-f", str(WAL_LISTENER / "docker" / "Dockerfile"),
          "-t", RECEIVER_BASE_IMAGE, str(WAL_LISTENER)], env=env)
    # pg (postgres + walrus CLI), then cert-seed + the receiver overlay (FROM the base).
    _run(["docker", "build", "-f", str(images_dir / "pg.Dockerfile"),
          "-t", PG_IMAGE, str(ctx)], env=env)
    _run(["docker", "build", "-f", str(images_dir / "receiver.Dockerfile"),
          "--target", "cert-seed", "-t", CERT_SEED_IMAGE, str(ctx)], env=env)
    _run(["docker", "build", "-f", str(images_dir / "receiver.Dockerfile"),
          "--target", "receiver", "-t", RECEIVER_IMAGE, str(ctx)], env=env)
    return {"receiver": RECEIVER_IMAGE, "pg": PG_IMAGE, "cert_seed": CERT_SEED_IMAGE}


class Stack:
    """Handle to the running compose stack: container addresses plus the fault-injection
    primitives the scenario tests drive it with."""

    def __init__(self, compose):
        self.compose = compose

    # --- addresses -------------------------------------------------------------
    # Resolved per access, never cached. Docker hands out addresses from a shared pool,
    # so a container revived by the restart policy can take an IP another service just
    # released — stopping the primary and crashing the receiver was observed to SWAP
    # the two, and a cached address then silently points at the wrong container.
    # Raises while a container is stopped; every caller polls inside a try/except.

    @property
    def primary(self) -> str:
        return _container_ip(self.compose, "primary")

    @property
    def standby(self) -> str:
        return _container_ip(self.compose, "standby")

    @property
    def s3(self) -> str:
        return _container_ip(self.compose, S3_SERVICE)

    @property
    def receiver(self) -> str:
        return _container_ip(self.compose, "receiver")

    # --- fault-injection primitives (for the scenario tests) --------------------
    def _dc(self, *args):
        subprocess.run([*self.compose, *args], check=True)

    def pause(self, service: str):
        """Freeze a container (SIGSTOP) — models a hung/partitioned peer."""
        self._dc("pause", service)

    def unpause(self, service: str):
        self._dc("unpause", service)

    def stop(self, service: str):
        """Stop a container (docker stop) — models a dependency going down hard, so
        connections are refused fast rather than hanging as with `pause` (SIGSTOP)."""
        self._dc("stop", service)

    def start(self, service: str):
        """Start a previously-stopped container back up (same container, so any baked
        state — e.g. the object store's bucket — survives). Returns once its healthcheck
        passes: `docker compose start` does not wait, and callers use the service next."""
        self._dc("start", service)
        cid = subprocess.run(
            [*self.compose, "ps", "-q", service], capture_output=True, text=True, check=True,
        ).stdout.strip()
        fmt = "{{if .State.Health}}{{.State.Health.Status}}{{else}}healthy{{end}}"
        deadline = time.monotonic() + 60
        while subprocess.run(["docker", "inspect", "-f", fmt, cid],
                             capture_output=True, text=True).stdout.strip() != "healthy":
            assert time.monotonic() < deadline, f"{service} not healthy 60s after start"
            time.sleep(0.5)

    def crash(self, service: str, proc: str = "wal-listener"):
        """Hard-crash the service's main process by SIGKILL (the service runs under
        Docker's init, so `proc` is a child, not PID 1 — the kernel would drop a SIGKILL
        aimed at PID 1 from inside the namespace). The child's death makes the container
        exit non-zero, so `restart: on-failure` revives it. `docker kill`/`stop` are
        treated as intentional and would NOT restart. Verify with `restart_count`.

        The revived container does NOT necessarily keep its IP — never hold one across
        this call; see the addresses note above."""
        subprocess.run(
            [*self.compose, "exec", "-T", service, "pkill", "-KILL", "-x", proc],
            check=False,
        )

    def exec_in(self, service: str, *cmd: str) -> subprocess.CompletedProcess:
        """Run a command inside a running service container (non-fatal on failure)."""
        return subprocess.run(
            [*self.compose, "exec", "-T", service, *cmd],
            capture_output=True, text=True, check=False,
        )

    def restart_count(self, service: str) -> int:
        """The container's Docker RestartCount — increments each time the restart policy
        revives it, so a crash that actually took it down is observable (not a no-op)."""
        cid = subprocess.run(
            [*self.compose, "ps", "-q", service], capture_output=True, text=True, check=True
        ).stdout.strip()
        out = subprocess.run(
            ["docker", "inspect", "-f", "{{.RestartCount}}", cid],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        return int(out or "0")

    def logs(self, service: str) -> str:
        return subprocess.run(
            [*self.compose, "logs", "--no-color", service],
            capture_output=True, text=True,
        ).stdout

    def wait_streaming(self, names, timeout: int = 90) -> bool:
        """Wait until every application_name in `names` is `streaming` on the primary."""
        want = set(names)
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                with _connect(self.primary) as c:
                    if want <= _streaming_replicas(c):
                        return True
            except Exception:  # noqa: BLE001 — primary transiently unreachable
                pass
            time.sleep(2)
        return False


def _container_ip(compose, service: str) -> str:
    """Compose-network IP of `service`'s container. We connect by container IP + the
    CONTAINER port (not a published host port): published ports bind on the Docker
    daemon host — unreachable from this docker-outside-of-docker devcontainer — whereas
    the bridge IPs are routable both here and from a native Linux CI runner."""
    cid = subprocess.run(
        [*compose, "ps", "-q", service], capture_output=True, text=True, check=True,
    ).stdout.strip()
    if not cid:
        raise RuntimeError(f"no container for compose service {service!r}")
    ip = subprocess.run(
        ["docker", "inspect", "-f",
         "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", cid],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    if not ip:
        raise RuntimeError(f"no compose-network IP for {service!r} container {cid}")
    return ip


@pytest.fixture(scope="module")
def stack(images):
    """Bring the compose stack up once per test module (file) and tear it down (with
    volumes) when that file's tests finish. Module scope means a destructive scenario
    (e.g. failover promotes the standby) can't leak into another file — each file that
    needs the stack gets a fresh one. Readiness = the standby is up as a replica and
    both ackers are `streaming` (see `_wait_for_ready`)."""
    compose = ["docker", "compose", "-f", str(E2E_DIR / "compose.yaml")]
    try:
        _run([*compose, "up", "-d"])
        s = Stack(compose)
        _ensure_bucket(s)
        _wait_for_ready(s)
        yield s
    finally:
        # Dump every service's logs on the way out — invaluable when startup/a scenario
        # fails (e.g. primary initdb, standby basebackup, receiver connect).
        for svc in ("primary", "standby", "receiver", "minio"):
            print(f"\n----- {svc} logs -----", flush=True)
            subprocess.run([*compose, "logs", "--no-color", svc], check=False)
        _run([*compose, "down", "-v", "--remove-orphans"])


def _connect(host: str, port: int = 5432) -> psycopg.Connection:
    return psycopg.connect(
        host=host, port=port, user="postgres", password="postgres",
        dbname="postgres", autocommit=True, connect_timeout=5,
    )


def _streaming_replicas(conn) -> set[str]:
    """The application_names of the replicas genuinely streaming from `conn`.

    `replay_lsn IS NOT NULL` is what makes this "genuinely": a first-boot standby
    base-backs up with `PGAPPNAME=standby pg_basebackup -X stream` (see
    pg/standby-entrypoint.sh), and that WAL-streaming side connection shows up here as
    application_name='standby', state='streaming', sync_state='quorum' — a perfect
    impostor for the standby it is still restoring. It never replays, though, so it
    reports no apply LSN; a real replica does (the receiver mirrors apply to flush)."""
    return {
        r[0]
        for r in conn.execute(
            "SELECT application_name FROM pg_stat_replication "
            "WHERE state = 'streaming' AND replay_lsn IS NOT NULL"
        ).fetchall()
    }


def _wait_for_ready(stack: Stack, timeout: int = 240) -> None:
    """Gate the tests on a stack that is actually usable, standby first.

    Order matters: until the standby's own server is up, the primary's
    pg_stat_replication cannot be trusted to describe it (see `_streaming_replicas`),
    and tests that connect to the standby — test_failover — get ECONNREFUSED."""
    deadline = time.time() + timeout
    _wait_for_standby(stack.standby, deadline)
    _wait_for_quorum(stack.primary, deadline)


def _wait_for_standby(standby_host: str, deadline: float) -> None:
    """Wait for the standby's own server: base backup done, up, and in recovery."""
    last = None
    while time.time() < deadline:
        try:
            with _connect(standby_host) as c:
                if c.execute("SELECT pg_is_in_recovery()").fetchone()[0]:
                    return
                last = "up but not in recovery"
        except Exception as e:  # noqa: BLE001 — still base-backing up from the primary
            last = repr(e)
        time.sleep(2)
    raise TimeoutError(f"standby did not come up as a replica (last: {last})")


def _wait_for_quorum(primary_host: str, deadline: float) -> None:
    last = None
    while time.time() < deadline:
        try:
            with _connect(primary_host) as c:
                streaming = _streaming_replicas(c)
            if {"standby", "receiver"} <= streaming:
                return
            last = f"streaming={streaming or '{}'}"
        except Exception as e:  # noqa: BLE001 — primary/receiver still coming up
            last = repr(e)
        time.sleep(2)
    raise TimeoutError(f"stack did not reach ANY-1 quorum (last: {last})")


@pytest.fixture
def primary(stack):
    with _connect(stack.primary) as conn:
        yield conn


@pytest.fixture
def standby(stack):
    with _connect(stack.standby) as conn:
        yield conn


@pytest.fixture
def s3(stack):
    return _s3_client(stack)


class _MtlsAdapter(HTTPAdapter):
    """HTTPS adapter that (optionally) presents a client cert and verifies the server
    against our CA but skips hostname matching — the control API is reached by container
    IP (not in the cert SAN); the property under test is mutual cert auth + the server's
    CN pin. `cert`/`key` may be None to present no client cert (the mTLS-negative case)."""

    def __init__(self, ca, cert=None, key=None):
        self._ca, self._cert, self._key = ca, cert, key
        super().__init__()

    def init_poolmanager(self, connections, maxsize, block=False, **kw):
        ctx = ssl.create_default_context(cafile=self._ca)
        ctx.check_hostname = False  # connecting by container IP, not a SAN name
        if self._cert and self._key:
            ctx.load_cert_chain(self._cert, self._key)
        # urllib3 also matches the hostname on top of the SSLContext — disable that too
        # (CA verification / CERT_REQUIRED still applies).
        self.poolmanager = PoolManager(
            num_pools=connections, maxsize=maxsize, block=block,
            ssl_context=ctx, assert_hostname=False, **kw
        )


class Control:
    """The receiver's mTLS control API, reached with the control-plane client cert."""

    def __init__(self, base_url, session):
        """`base_url` is a callable, not a string: the receiver's address is resolved
        per request because container IPs move across restarts (see `Stack.primary`)."""
        self._base_url, self.session = base_url, session

    @property
    def url(self):
        return self._base_url()

    def get(self, path):
        return self.session.get(f"{self.url}{path}", timeout=5)

    def post(self, path, json):
        return self.session.post(f"{self.url}{path}", json=json, timeout=5)


@pytest.fixture
def control(stack):
    """The receiver's control API over mTLS — every test that touches it uses the
    `cp` client cert (carrying the pinned DNS SAN)."""
    out = CERT_DIR / "out"
    session = requests.Session()
    session.mount(
        "https://",
        _MtlsAdapter(str(out / "ca.crt"), str(out / "cp.crt"), str(out / "cp.key")),
    )
    return Control(lambda: f"https://{stack.receiver}:8444", session)


@pytest.fixture
def admin(stack):
    """The receiver's admin API over mTLS, with the `cp` client cert (the e2e pins the
    same SAN for both APIs)."""
    out = CERT_DIR / "out"
    session = requests.Session()
    session.mount(
        "https://",
        _MtlsAdapter(str(out / "ca.crt"), str(out / "cp.crt"), str(out / "cp.key")),
    )
    return Control(lambda: f"https://{stack.receiver}:8446", session)


@pytest.fixture
def admin_plain(stack):
    """The admin API's plain-HTTP port, which serves only the probes."""
    return Control(lambda: f"http://{stack.receiver}:8445", requests.Session())


@pytest.fixture
def mtls_control(stack):
    """Factory for control-API clients presenting a chosen identity, for the mTLS
    negatives. `mtls_control("cp")` carries the pinned SAN (accepted); `mtls_control("repl")`
    is a same-CA clientAuth cert without it; `mtls_control(None)` presents no client cert."""
    out = CERT_DIR / "out"

    def make(cert_stem, port=8444):
        session = requests.Session()
        cert = str(out / f"{cert_stem}.crt") if cert_stem else None
        key = str(out / f"{cert_stem}.key") if cert_stem else None
        session.mount("https://", _MtlsAdapter(str(out / "ca.crt"), cert, key))
        return Control(lambda: f"https://{stack.receiver}:{port}", session)

    return make
