"""Control-API mTLS negatives — the receiver must refuse any client whose cert lacks the
pinned DNS SAN (`WAL_LISTENER_CONTROL_CLIENT_SUBJECT_NAME`), even one from the trusted CA. The
chain + clientAuth checks run in the TLS handshake and the SAN pin right after it, before
any HTTP, so a rejected client surfaces to requests as a connection/SSL error, not an
HTTP response. The positive case guards against a false pass (API simply unreachable)."""

from __future__ import annotations

import pytest
import requests


def test_control_rejects_a_trusted_cert_without_the_pinned_san(mtls_control):
    """A valid clientAuth cert from the same CA (repl, no matching DNS SAN) is refused:
    CA trust alone is not enough; the pinned SAN identifies the control plane."""
    wrong = mtls_control("repl")
    with pytest.raises(requests.exceptions.RequestException):
        wrong.get("/v1/status")


def test_control_rejects_missing_client_cert(mtls_control):
    """No client cert at all → the mTLS handshake fails (clientAuth is mandatory)."""
    anon = mtls_control(None)
    with pytest.raises(requests.exceptions.RequestException):
        anon.get("/v1/status")


def test_control_accepts_the_pinned_san(mtls_control):
    """Positive control: the control plane's cert, carrying the pinned SAN, is accepted."""
    ok = mtls_control("cp")
    r = ok.get("/v1/status")
    assert r.status_code == 200
    assert "lastAcceptedLsn" in r.json()


def test_admin_rejects_missing_client_cert(mtls_control):
    """The admin API's mTLS port refuses a client with no cert, like the control API."""
    anon = mtls_control(None, port=8446)
    with pytest.raises(requests.exceptions.RequestException):
        anon.get("/validate-shutdown")


def test_admin_plain_port_serves_only_the_probes(admin_plain):
    """Plain HTTP answers kubelet's probe but not the admin routes."""
    assert admin_plain.get("/healthz").status_code == 200
    assert admin_plain.get("/validate-shutdown").status_code == 404
