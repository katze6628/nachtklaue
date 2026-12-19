"""WEBCAM FINDER — public-webcam OSINT discovery: gate + offline tests.

The module exposes 4 capabilities:

  * 3 offline / synthetic (``wc_library``, ``wc_generate``,
    ``wc_exposure_model``) — pure local knowledge + deterministic simulation on
    operator-supplied data. No network, no consent, no page contacted.
  * 1 PUBLIC-MODE (``wc_public_discovery``) — performs REAL bounded read-only
    search-engine queries to discover public webcam pages for a location.

The safety invariant this file proves (the same contract the malicious-code,
windowjumper and google-dorks modules follow): while PUBLIC HACKING MODE is OFF,
the public capability is rejected with a 403 ScopeViolation *before* a single
byte of network I/O is performed. The public test therefore NEVER contacts a
public host — the rejection happens locally, in process. We also prove the
OTHER direction: enabling public mode (through the real pm flow, with a clock
fast-forward) lifts the scope gate AND opens the module public-family gate — we
assert only the gate STATE, we do NOT execute the network runner, so no public
host is ever queried.

The offline capabilities are exercised directly to prove they are GENUINE: the
library is a real curated set (each pattern carries a location/privacy
``exposure`` rating), ``wc_generate`` performs real ``{topic}`` substitution,
and ``wc_exposure_model`` performs real marker-based matching of declared pages
against the library patterns.
"""
from __future__ import annotations

import time as _time

import pytest

from app.config import settings  # noqa: E402
from app.services import public_mode as pm  # noqa: E402
from app.modules import webcam as wc  # noqa: E402
from app.services.scope import check_scope, ScopeViolation  # noqa: E402

EXPECTED_KEYS = {"wc_library", "wc_generate",
                 "wc_exposure_model", "wc_public_discovery"}
PUBLIC_KEYS = {"wc_public_discovery"}


@pytest.fixture(autouse=True)
def _isolate_state():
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
    res = pm.public_mode_arm(pm.DISCLAIMER_PHRASE, pm.DISCLAIMER_VERSION)
    pm._PUBLIC_MODE_ARM["armed_at"] = _time.monotonic() - (pm.PUBLIC_MODE_WAIT_S + 1)
    assert pm.public_mode_activate(res["token"])["active"] is True


# ---------------------------------------------------------------------------
# capability registry + readiness
# ---------------------------------------------------------------------------
def test_capabilities_endpoint_lists_all(client):
    r = client.get("/api/webcam/capabilities")
    assert r.status_code == 200
    keys = {c["key"] for c in r.json()["capabilities"]}
    assert keys == EXPECTED_KEYS
    for c in r.json()["capabilities"]:
        if c["key"] in PUBLIC_KEYS:
            assert c["scope"] == "PUBLIC-mode"


def test_readiness_reflects_gate_state(client):
    r = client.get("/api/webcam/readiness")
    assert r.status_code == 200
    rd = r.json()
    assert rd["public_mode_required_for_public_targets"] is True
    assert rd["public_mode_active"] is False
    assert rd["pattern_library_size"] == len(wc.WC_LIBRARY)
    assert rd["capabilities"] == len(EXPECTED_KEYS)


# ---------------------------------------------------------------------------
# GENUINE OFFLINE CAPABILITIES — the local family must be real, not faked
# ---------------------------------------------------------------------------
def test_webcam_library_is_real_curated_set():
    assert len(wc.WC_LIBRARY) >= 10
    for d in wc.WC_LIBRARY:
        assert d["pattern"]
        assert d["category"] in wc.CATEGORIES
        # every pattern must honestly rate the location/privacy exposure a hit
        # implies — that is the OSINT value of the module
        assert d.get("exposure")


async def test_generate_does_real_topic_substitution():
    """wc_generate must substitute the {topic} placeholder in EVERY pattern of
    the chosen category (and the whole library when none is chosen)."""
    r = await wc.wc_generate(target="Berlin", category="infrastructure")
    assert r["capability"] == "wc_generate"
    assert r["topic"] == "Berlin"
    assert r["count"] >= 1
    for q in r["queries"]:
        assert "{topic}" not in q["query"]
        assert "Berlin" in q["query"]
    r2 = await wc.wc_generate(target="Mall of Berlin")
    assert r2["count"] == len(wc.WC_LIBRARY)
    assert all("{topic}" not in q["query"] for q in r2["queries"])


async def test_generate_rejects_unknown_category():
    with pytest.raises(ValueError):
        await wc.wc_generate(target="Berlin", category="nonsense")


async def test_generate_requires_target():
    with pytest.raises(ValueError):
        await wc.wc_generate(target="   ")


async def test_exposure_model_does_real_marker_matching():
    """wc_exposure_model must deterministically match a declared page to the
    library pattern(s) whose markers (harbor/hotel/city/traffic/...) would
    surface it, with an exposure rating attached to each hit."""
    r = await wc.wc_exposure_model(
        target="Berlin",
        pages=["harbor cam feed", "hotel webcam page", "city beach cam"])
    assert r["capability"] == "wc_exposure_model"
    # each declared page is surfaced by at least one real library pattern
    assert r["pages_with_discovery"] == 3
    for f in r["findings"]:
        assert f["surfaced_by"]
        for hit in f["surfaced_by"]:
            assert "Berlin" in hit["query"]        # topic substituted in
            assert hit["exposure"]                # exposure rating present
    # a page with no known marker must NOT be reported as discovered
    r2 = await wc.wc_exposure_model(target="Berlin", pages=["zzzqqq unknown page"])
    assert r2["pages_with_discovery"] == 0


async def test_exposure_model_requires_pages():
    with pytest.raises(ValueError):
        await wc.wc_exposure_model(target="Berlin", pages=[])


# ---------------------------------------------------------------------------
# PUBLIC-MODE GATE — the 403 must happen before any byte is sent
# ---------------------------------------------------------------------------
def test_public_cap_403_with_mode_off(client):
    r = client.post("/api/webcam/run",
                    json={"capability": "wc_public_discovery",
                          "target": "Berlin"})
    assert r.status_code == 403
    assert "public mode" in r.json()["detail"].lower()


def test_public_cap_scope_gate_rejects_public_target_before_io():
    """With public mode OFF the module public-family gate raises ScopeViolation
    before the runner is dispatched. No packet leaves the machine."""
    settings.public_mode = False
    with pytest.raises(ScopeViolation):
        wc._cap_public_or_raise("wc_public_discovery")
    with pytest.raises(ScopeViolation):
        check_scope("example.com")


def test_local_caps_run_with_public_mode_off(client):
    """The offline family must remain usable even with public mode OFF — the
    gate only protects the public capability."""
    r = client.post("/api/webcam/run",
                    json={"capability": "wc_generate",
                          "target": "Berlin", "category": "tourism"})
    assert r.status_code == 200


def test_unknown_capability_400(client):
    r = client.post("/api/webcam/run", json={"capability": "nope"})
    assert r.status_code == 400


def test_public_mode_on_lifts_both_gates(client):
    """When PUBLIC mode is ON, BOTH the platform scope gate AND the module
    public-family gate open. We assert only the gate STATE — we do NOT execute
    the public network runner, so no public host is contacted."""
    _enable_public_mode()
    try:
        assert settings.public_mode is True
        assert check_scope("example.com") == "example.com"
        wc._cap_public_or_raise("wc_public_discovery")  # no exception
        r = client.get("/api/webcam/readiness")
        assert r.json()["public_mode_active"] is True
    finally:
        pm.public_mode_deactivate()
        assert settings.public_mode is False
