"""GOOGLE DORKS — search-engine abuse / passive exposure: gate + offline tests.

The module exposes 4 capabilities:

  * 3 offline / synthetic (``gd_dork_library``, ``gd_generate``,
    ``gd_exposure_model``) — pure local knowledge + deterministic simulation on
    operator-supplied data. No network, no consent, no target contacted.
  * 1 PUBLIC-MODE (``gd_public_exposure``) — performs REAL bounded read-only
    search-engine queries against a public target domain.

The safety invariant this file proves (the same contract the malicious-code and
windowjumper modules follow): while PUBLIC HACKING MODE is OFF, the public
capability is rejected with a 403 ScopeViolation *before* a single byte of
network I/O is performed. The public test therefore NEVER contacts a public
host — the rejection happens locally, in process. We also prove the OTHER
direction: enabling public mode (through the real pm flow, with a clock
fast-forward) lifts the scope gate AND opens the module public-family gate — we
assert only the gate STATE, we do NOT execute the network runner, so no public
host is ever queried.

The offline capabilities are exercised directly to prove they are GENUINE: the
library is a real curated set, ``gd_generate`` performs real ``{domain}``
substitution into every pattern, and ``gd_exposure_model`` performs real
marker-based matching of declared paths against the library dorks.
"""
from __future__ import annotations

import time as _time

import pytest

from app.config import settings  # noqa: E402
from app.services import public_mode as pm  # noqa: E402
from app.modules import google_dorks as gd  # noqa: E402
from app.services.scope import check_scope, ScopeViolation  # noqa: E402

EXPECTED_KEYS = {"gd_dork_library", "gd_generate",
                 "gd_exposure_model", "gd_public_exposure"}
PUBLIC_KEYS = {"gd_public_exposure"}


@pytest.fixture(autouse=True)
def _isolate_state():
    """Snapshot + restore the public flag so nothing leaks across tests."""
    saved_pub = bool(getattr(settings, "public_mode", False))
    saved_pm_arm = dict(pm._PUBLIC_MODE_ARM)
    yield
    settings.public_mode = saved_pub
    pm._PUBLIC_MODE_ARM.update(saved_pm_arm)


@pytest.fixture()
def client():
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as c:
        yield c


def _enable_public_mode() -> None:
    """Enable public mode through the real pm flow (clock fast-forward)."""
    res = pm.public_mode_arm(pm.DISCLAIMER_PHRASE, pm.DISCLAIMER_VERSION)
    pm._PUBLIC_MODE_ARM["armed_at"] = _time.monotonic() - (pm.PUBLIC_MODE_WAIT_S + 1)
    assert pm.public_mode_activate(res["token"])["active"] is True


# ---------------------------------------------------------------------------
# capability registry + readiness
# ---------------------------------------------------------------------------
def test_capabilities_endpoint_lists_all(client):
    r = client.get("/api/google-dorks/capabilities")
    assert r.status_code == 200
    keys = {c["key"] for c in r.json()["capabilities"]}
    assert keys == EXPECTED_KEYS
    for c in r.json()["capabilities"]:
        if c["key"] in PUBLIC_KEYS:
            assert c["scope"] == "PUBLIC-mode"


def test_readiness_reflects_gate_state(client):
    r = client.get("/api/google-dorks/readiness")
    assert r.status_code == 200
    rd = r.json()
    assert rd["public_mode_required_for_public_targets"] is True
    assert rd["public_mode_active"] is False  # fixture reset it to off
    assert rd["dork_library_size"] == len(gd.DORK_LIBRARY)
    assert rd["capabilities"] == len(EXPECTED_KEYS)


# ---------------------------------------------------------------------------
# GENUINE OFFLINE CAPABILITIES — the local family must be real, not faked
# ---------------------------------------------------------------------------
def test_dork_library_is_real_curated_set():
    assert len(gd.DORK_LIBRARY) >= 10
    # every entry has the required fields and a real placeholder
    for d in gd.DORK_LIBRARY:
        assert d["pattern"]
        assert d["category"] in gd.CATEGORIES
        assert d["pattern"].startswith("site:") or "{" in d["pattern"] or " " in d["pattern"]
        assert d.get("risk") in ("low", "medium", "high", "critical")


async def test_generate_does_real_domain_substitution():
    """gd_generate must substitute the {domain} placeholder in EVERY pattern of
    the chosen category (and the whole library when none is chosen)."""
    r = await gd.gd_generate(target="example.com", category="admin")
    assert r["capability"] == "gd_generate"
    assert r["target"] == "example.com"
    assert r["count"] >= 1
    for d in r["dorks"]:
        # no placeholder may survive substitution
        assert "{domain}" not in d["query"]
        assert "example.com" in d["query"]
    # a whole-library generation must yield one dork per library entry
    r2 = await gd.gd_generate(target="corp.io")
    assert r2["count"] == len(gd.DORK_LIBRARY)
    assert all("{domain}" not in d["query"] for d in r2["dorks"])


async def test_generate_rejects_unknown_category():
    with pytest.raises(ValueError):
        await gd.gd_generate(target="x.com", category="nonsense")


async def test_exposure_model_does_real_marker_matching():
    """gd_exposure_model must deterministically match a declared path to the
    library dork(s) whose markers (inurl token / extension) would leak it."""
    # an admin path should be caught by an admin-category dork
    r = await gd.gd_exposure_model(
        target="example.com",
        paths=["/admin", "/wp-admin", "/backup/db.sql", "/uploads/x.php"])
    assert r["capability"] == "gd_exposure_model"
    # the admin path must produce a finding caught by an admin-category dork
    admin_findings = [f for f in r["findings"] if f["path"] == "/admin"]
    assert admin_findings, "declared /admin path produced no exposure finding"
    assert any(l["category"] == "admin" for l in admin_findings[0]["leaks"])
    # the module must honestly report WHICH dork pattern would surface it
    for f in r["findings"]:
        assert f["leaks"]
        for leak in f["leaks"]:
            assert "example.com" in leak["query"]  # domain substituted in
            assert leak["risk"] in ("low", "medium", "high", "critical")


async def test_exposure_model_requires_paths():
    with pytest.raises(ValueError):
        await gd.gd_exposure_model(target="example.com", paths=[])


# ---------------------------------------------------------------------------
# PUBLIC-MODE GATE — the 403 must happen before any byte is sent
# ---------------------------------------------------------------------------
def test_public_cap_403_with_mode_off(client):
    """With PUBLIC mode OFF the public capability is rejected 403 before any
    network I/O. The rejection message names the public-mode requirement."""
    r = client.post("/api/google-dorks/run",
                    json={"capability": "gd_public_exposure",
                          "target": "example.com"})
    assert r.status_code == 403
    assert "public mode" in r.json()["detail"].lower()


def test_public_cap_scope_gate_rejects_public_target_before_io():
    """Directly: with public mode OFF the scope gate raises ScopeViolation on a
    public domain before the runner is even dispatched. No packet leaves the
    machine."""
    settings.public_mode = False
    with pytest.raises(ScopeViolation):
        check_scope("example.com")
    with pytest.raises(ScopeViolation):
        gd._cap_public_or_raise("gd_public_exposure")


def test_local_caps_run_with_public_mode_off(client):
    """The offline family must remain usable even with public mode OFF — the
    gate only protects the public capability."""
    r = client.post("/api/google-dorks/run",
                    json={"capability": "gd_generate",
                          "target": "example.com", "category": "secrets"})
    assert r.status_code == 200


def test_unknown_capability_400(client):
    r = client.post("/api/google-dorks/run", json={"capability": "nope"})
    assert r.status_code == 400


def test_public_mode_on_lifts_both_gates(client):
    """When PUBLIC mode is ON, BOTH the platform scope gate AND the module
    public-family gate open. We assert only the gate STATE — we do NOT execute
    the public network runner, so no public host is contacted."""
    _enable_public_mode()
    try:
        assert settings.public_mode is True
        # platform scope gate now accepts a public domain
        assert check_scope("example.com") == "example.com"
        # module public-family gate no longer raises
        gd._cap_public_or_raise("gd_public_exposure")  # no exception
        # readiness reflects the lifted gate
        r = client.get("/api/google-dorks/readiness")
        assert r.json()["public_mode_active"] is True
    finally:
        pm.public_mode_deactivate()
        assert settings.public_mode is False
