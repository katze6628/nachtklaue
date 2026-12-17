"""Public Hacking Mode — the risky option that LIFTS the scope gate.

This is the single switch that lets every tool target PUBLIC IPs / hostnames
on the open internet instead of only the lab network. Enabling is gated by a
SERVER-SIDE consent flow (not a cosmetic UI toggle):

  1. read the exact disclaimer + attestation phrase (GET /disclaimer)
  2. POST /arm with the phrase + disclaimer version -> one-shot token;
     the mandatory 1-minute wait starts HERE, in the backend
  3. POST /activate with the token -> requires the wait to have elapsed;
     flips settings.public_mode = True, persists it, consumes the token,
     broadcasts a live event
  4. POST /deactivate -> off immediately (no attestation, no wait)

A plain settings PUT of `public_mode` is rejected (400): the risky option is
only ever flipped through the consent gate.

A forged or replayed request that skips the attestation or the wait is still
rejected. These tests cover the gate via HTTP and the resulting scope-gate
behaviour (public IPs accepted when active, rejected when off). To keep the
suite fast, ``_arm_and_ff()`` arms legitimately then rewinds the recorded arm
timestamp past the 1-minute gate; the gate logic itself is tested unmodified in
``test_activate_before_wait_403``.

The ``settings.public_mode`` flag and the module-level arm state are shared
process-wide, so an autouse fixture snapshots and restores them so activating
here can never leak into the scope-rejection tests in test_security.py.
"""
from __future__ import annotations

import time as _time

import pytest

PHRASE = "I UNDERSTAND I MAY AFFECT PUBLIC SYSTEMS"

from app.config import settings  # noqa: E402
from app.services import public_mode as pm  # noqa: E402


@pytest.fixture(autouse=True)
def _isolate_public_mode():
    """Snapshot settings.public_mode + arm state; restore after every test."""
    saved_active = bool(getattr(settings, "public_mode", False))
    saved_arm = dict(pm._PUBLIC_MODE_ARM)
    yield
    settings.public_mode = saved_active
    pm._PUBLIC_MODE_ARM.update(saved_arm)


@pytest.fixture()
def client():
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as c:
        yield c


# ---------------------------------------------------------------------------
# consent gate (server-side) — HTTP
# ---------------------------------------------------------------------------
def test_pm_status_default_off(client):
    r = client.get("/api/system/public-mode/status")
    assert r.status_code == 200
    body = r.json()
    assert body["active"] is False
    assert body["wait_seconds"] == 60
    assert "default_mode" in body["safety"]


def test_pm_disclaimer_endpoint(client):
    r = client.get("/api/system/public-mode/disclaimer")
    assert r.status_code == 200
    d = r.json()
    assert d["disclaimer_version"] >= 1
    assert d["phrase"] == PHRASE
    assert d["wait_seconds"] == 60
    assert d["countdown_seconds"] == 60
    # the disclaimer must honestly state what changes and what doesn't
    assert "PUBLIC" in d["text"].upper()
    assert "127.0.0.1" in d["text"]  # dashboard stays localhost-bound
    assert "OWN RISK" in d["text"].upper()


def test_pm_arm_wrong_phrase_rejected(client):
    r = client.post("/api/system/public-mode/arm",
                    json={"phrase": "nope", "disclaimer_version": 1})
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is False
    assert "phrase" in body["error"].lower()
    # no token must be issued
    assert "token" not in body or body.get("token") is None


def test_pm_arm_stale_version_rejected(client):
    r = client.post("/api/system/public-mode/arm",
                    json={"phrase": PHRASE, "disclaimer_version": 99})
    body = r.json()
    assert body["ok"] is False
    assert "version" in body["error"].lower()
    assert body.get("token") is None


def test_pm_activate_without_token_403(client):
    r = client.post("/api/system/public-mode/activate",
                    json={"token": "never-armed-token-0000"})
    assert r.status_code == 403


def test_pm_activate_before_wait_403(client):
    """The real gate: arming does NOT let you activate immediately.

    This test does NOT rewind the clock — it proves the mandatory 1-minute
    server-side wait actually blocks an immediate activation, and that a
    rejected attempt does not consume the one-shot token.
    """
    r = client.post("/api/system/public-mode/arm",
                    json={"phrase": PHRASE, "disclaimer_version": 1})
    body = r.json()
    assert body["ok"] is True
    token = body["token"]
    # immediate activation must be refused — the 1-minute wait is enforced
    r2 = client.post("/api/system/public-mode/activate", json={"token": token})
    assert r2.status_code == 403
    # the mode must still be OFF, and the token not consumed
    assert client.get("/api/system/public-mode/status").json()["active"] is False
    assert pm._PUBLIC_MODE_ARM["token"] == token


def _arm_and_ff(client) -> str:
    """Arm for real, then fast-forward the clock past the 60 s gate."""
    r = client.post(
        "/api/system/public-mode/arm",
        json={"phrase": PHRASE, "disclaimer_version": 1})
    assert r.json().get("ok") is True
    token = r.json()["token"]
    pm._PUBLIC_MODE_ARM["armed_at"] = _time.monotonic() - (pm.PUBLIC_MODE_WAIT_S + 1)
    return token


def test_pm_activate_after_wait(client):
    token = _arm_and_ff(client)
    r = client.post("/api/system/public-mode/activate", json={"token": token})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["active"] is True
    # the one-shot token must be consumed
    assert pm._PUBLIC_MODE_ARM["token"] is None


def test_pm_scope_gate_lifted_when_active(client):
    """When active, check_scope accepts public IPs / resolvable hostnames."""
    token = _arm_and_ff(client)
    assert client.post("/api/system/public-mode/activate",
                       json={"token": token}).status_code == 200
    try:
        from app.services.scope import check_scope
        # public targets are now accepted (the gate is lifted)
        assert check_scope("8.8.8.8") == "8.8.8.8"
        assert check_scope("1.1.1.1") == "1.1.1.1"
        assert check_scope("203.0.113.50")
        assert check_scope("malware-host.example")
        assert check_scope("http://8.8.8.8:8080/secret")
        # describe_scope must reflect the lifted gate
        from app.services.scope import describe_scope
        sc = describe_scope()
        assert sc["public_mode"] is True
        assert "PUBLIC" in sc["effective_scope"].upper()
        # and the /system/scope endpoint reports it too
        assert client.get("/api/system/scope").json()["public_mode"] is True
    finally:
        client.post("/api/system/public-mode/deactivate")


def test_pm_scope_gate_restored_when_off(client):
    """When off (default), public targets are rejected — the boundary holds."""
    from app.services.scope import check_scope, ScopeViolation
    assert client.get("/api/system/public-mode/status").json()["active"] is False
    for t in ("8.8.8.8", "1.1.1.1", "malware-host.example", "example.com"):
        with pytest.raises(ScopeViolation):
            check_scope(t)
    # lab targets still pass
    assert check_scope("127.0.0.1")
    assert check_scope("192.168.1.10")


def test_pm_deactivate(client):
    token = _arm_and_ff(client)
    assert client.post("/api/system/public-mode/activate",
                       json={"token": token}).status_code == 200
    assert client.get("/api/system/public-mode/status").json()["active"] is True
    r = client.post("/api/system/public-mode/deactivate")
    assert r.status_code == 200
    assert r.json()["active"] is False
    # after deactivation the gate is closed again
    from app.services.scope import check_scope, ScopeViolation
    with pytest.raises(ScopeViolation):
        check_scope("8.8.8.8")


def test_pm_deactivate_when_off_is_noop(client):
    r = client.post("/api/system/public-mode/deactivate")
    assert r.status_code == 200
    assert r.json()["active"] is False


def test_pm_plain_settings_put_rejected(client):
    """The risky option is only ever flipped through the consent gate."""
    r = client.put("/api/system/settings", json={"public_mode": True})
    assert r.status_code == 400
    # and it must still be off
    assert client.get("/api/system/public-mode/status").json()["active"] is False


def test_pm_state_not_leaked(client):
    """Sanity: the autouse fixture isolates the shared flag between tests."""
    before = bool(settings.public_mode)
    token = _arm_and_ff(client)
    assert client.post("/api/system/public-mode/activate",
                       json={"token": token}).status_code == 200
    assert settings.public_mode is True
    # (fixture teardown restores `before` after this test returns)
