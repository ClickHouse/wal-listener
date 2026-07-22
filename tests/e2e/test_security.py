"""Control-API mTLS negatives — the receiver must refuse any client that isn't the
pinned `wal-listener-cp` identity. CN pinning + clientAuth are enforced in the TLS
verifier, so a rejected client surfaces to requests as a connection/SSL error, not an
HTTP response. The positive case guards against a false pass (API simply unreachable)."""

from __future__ import annotations

import pytest
import requests


def test_control_rejects_wrong_client_cn(mtls_control):
    """A cert signed by the trusted CA but with the wrong CN (repl, `CN=repl`) is
    refused — CA trust alone is not enough; the CN pin (`wal-listener-cp`) gates it."""
    wrong = mtls_control("repl")
    with pytest.raises(requests.exceptions.RequestException):
        wrong.get("/v1/status")


def test_control_rejects_missing_client_cert(mtls_control):
    """No client cert at all → the mTLS handshake fails (clientAuth is mandatory)."""
    anon = mtls_control(None)
    with pytest.raises(requests.exceptions.RequestException):
        anon.get("/v1/status")


def test_control_accepts_pinned_cn(mtls_control):
    """Positive control: the pinned `wal-listener-cp` identity is accepted."""
    ok = mtls_control("cp")
    r = ok.get("/v1/status")
    assert r.status_code == 200
    assert "lastAcceptedLsn" in r.json()
