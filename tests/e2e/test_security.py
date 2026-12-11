"""Control-API mTLS negatives — the receiver must refuse any client whose cert does not
chain to its dedicated control CA (which signs only the control plane's `cp` cert). The
chain + clientAuth checks run in the TLS verifier, so a rejected client surfaces to
requests as a connection/SSL error, not an HTTP response. The positive case guards
against a false pass (API simply unreachable)."""

from __future__ import annotations

import pytest
import requests


def test_control_rejects_a_client_cert_from_another_ca(mtls_control):
    """A valid clientAuth cert from another CA (repl, signed by the replication root
    CA) is refused: only the dedicated control CA identifies the control plane."""
    wrong = mtls_control("repl")
    with pytest.raises(requests.exceptions.RequestException):
        wrong.get("/v1/status")


def test_control_rejects_missing_client_cert(mtls_control):
    """No client cert at all → the mTLS handshake fails (clientAuth is mandatory)."""
    anon = mtls_control(None)
    with pytest.raises(requests.exceptions.RequestException):
        anon.get("/v1/status")


def test_control_accepts_the_control_ca_cert(mtls_control):
    """Positive control: the control plane's cert from the control CA is accepted."""
    ok = mtls_control("cp")
    r = ok.get("/v1/status")
    assert r.status_code == 200
    assert "lastAcceptedLsn" in r.json()
