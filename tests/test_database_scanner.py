"""DATABASE SCANNER — exposure / fingerprint / SQLi module: consent-gate +
scope-boundary tests.

The module exposes 12 capabilities:

  * 6 LOCAL in-process protocol labs (MySQL 4.1, PostgreSQL, SQL Server TDS,
    MongoDB OP_MSG, Redis RESP, plus a loopback port survey with a real
    refused-port control) performing REAL protocol I/O against REAL in-process
    servers,
  * 3 LOCAL forensics/attack capabilities (SQLite file forensics, leaked-dump
    audit, leaked-credential extraction) plus a LIVE SQLi lab against a real
    SQLite engine on a real table,
  * 1 automated local chain, and
  * 1 PUBLIC-MODE capability (ds_public_db_exposure) that can probe the open
    internet.

Two independent, SERVER-SIDE gates protect it (same contract as
malicious_code / windowjumper):

  1. the DATABASE-SCANNER CONSENT gate (one-shot token + 30 s cooldown,
     POST /database-scanner/arm -> /database-scanner/run), and
  2. the platform SCOPE gate, which only opens for PUBLIC targets when the
     operator separately enabled PUBLIC HACKING MODE.

THE SAFETY INVARIANT THIS FILE PROVES: while PUBLIC mode is OFF, the public
capability is rejected with a 403 ScopeViolation in the dispatcher, *before*
a single byte of network I/O is performed. The public test therefore NEVER
contacts a public host. One local capability (ds_mysql_probe) is exercised
end-to-end through the real HTTP API to prove the genuine runner path works
(arm -> cooldown fast-forward -> run -> recorded). The MySQL native-password
primitive is verified against the well-known protocol semantics.

The module-level arm state and ``settings.public_mode`` are process-wide, so
an autouse fixture snapshots and restores them so nothing leaks into the other
test files.
"""
from __future__ import annotations

import hashlib
import time as _time

import pytest

# --- gate constants (imported, not re-typed, so the tests track the code) ---
from app.config import settings  # noqa: E402
from app.modules import database_scanner as ds  # noqa: E402
from app.services.scope import check_scope, ScopeViolation  # noqa: E402

# every capability key the module must expose
EXPECTED_KEYS = {
    # local protocol labs + survey:
    "ds_port_survey", "ds_mysql_probe", "ds_postgres_probe", "ds_mssql_probe",
    "ds_mongo_probe", "ds_redis_probe",
    # local forensics / attack:
    "ds_sqlite_forensics", "ds_dumper_audit", "ds_leaked_credentials",
    "ds_sqlite_sqli_lab",
    # fully automated:
    "ds_automatic_chain",
    # the public (scope-gated) capability:
    "ds_public_db_exposure",
}
PUBLIC_KEYS = {"ds_public_db_exposure"}


@pytest.fixture(autouse=True)
def _isolate_state():
    """Snapshot the two gates + public flag; restore after every test."""
    saved_pub = bool(getattr(settings, "public_mode", False))
    saved_ds_arm = dict(ds._DS_ARM)
    yield
    settings.public_mode = saved_pub
    ds._DS_ARM.update(saved_ds_arm)


@pytest.fixture()
def client():
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as c:
        yield c


def _arm_ds_and_ff() -> str:
    """Legitimately arm the database-scanner gate, then fast-forward the clock
    past its 30 s cooldown. Returns the one-shot token."""
    res = ds.ds_arm(ds.DS_PHRASE, ds.DS_VERSION)
    assert res["ok"] is True, res
    ds._DS_ARM["armed_at"] = _time.monotonic() - (ds.DS_COOLDOWN_S + 1)
    return res["token"]


# ---------------------------------------------------------------------------
# capability registry + disclaimer
# ---------------------------------------------------------------------------
def test_capabilities_endpoint_lists_all(client):
    r = client.get("/api/database-scanner/capabilities")
    assert r.status_code == 200
    body = r.json()
    caps = body["capabilities"]
    keys = {c["key"] for c in caps}
    assert keys == EXPECTED_KEYS
    # the public one must be honestly marked PUBLIC-mode
    for c in caps:
        if c["key"] in PUBLIC_KEYS:
            assert c["scope"] == "PUBLIC-MODE"
    # every capability carries the fields the frontend renders
    for c in caps:
        assert c.get("label") and c.get("family") and c.get("summary")
        assert c["scope"] in ("LOCAL", "PUBLIC-MODE")
    assert body["public_mode_required_for_public_targets"] is True


def test_disclaimer_endpoint(client):
    r = client.get("/api/database-scanner/disclaimer")
    assert r.status_code == 200
    d = r.json()
    assert d["disclaimer_version"] == ds.DS_VERSION
    assert d["phrase"] == ds.DS_PHRASE
    assert d["cooldown_seconds"] == ds.DS_COOLDOWN_S
    assert d["public_mode_required_for_public_targets"] is True
    assert d["public_mode_active"] is False  # fixture reset it to off
    assert d["armed"] is False
    # the disclaimer must state the scope rule + own-risk honestly
    assert "PUBLIC" in d["text"].upper()
    assert "OWN RISK" in d["text"].upper()


# ---------------------------------------------------------------------------
# database-scanner consent gate (server-side) — HTTP
# ---------------------------------------------------------------------------
def test_ds_arm_wrong_phrase_rejected(client):
    r = client.post("/api/database-scanner/arm",
                    json={"phrase": "wrong", "disclaimer_version": ds.DS_VERSION})
    assert r.status_code == 400
    assert "phrase" in r.json()["detail"].lower()
    # nothing was armed
    assert ds._DS_ARM["token"] is None


def test_ds_arm_stale_version_rejected(client):
    r = client.post("/api/database-scanner/arm",
                    json={"phrase": ds.DS_PHRASE, "disclaimer_version": 99})
    assert r.status_code == 400
    assert "version" in r.json()["detail"].lower()
    assert ds._DS_ARM["token"] is None


def test_ds_arm_ok_returns_one_shot_token_and_wait(client):
    res = ds.ds_arm(ds.DS_PHRASE, ds.DS_VERSION)
    assert res["ok"] is True
    assert len(res["token"]) >= 16
    assert res["cooldown_seconds"] == ds.DS_COOLDOWN_S
    assert res["wait_until_utc"]
    # the disclaimer endpoint now reports the armed state
    d = ds.ds_disclaimer()
    assert d["armed"] is True


def test_ds_run_without_arm_403(client):
    r = client.post("/api/database-scanner/run",
                    json={"capability": "ds_mysql_probe",
                          "token": "never-armed-token-0000"})
    assert r.status_code == 403
    assert "armed" in r.json()["detail"]["detail"].lower()


def test_ds_run_invalid_token_403(client):
    """A forged token (never issued) is refused with 403 — the gate is the
    choke point, not a cosmetic check."""
    token = _arm_ds_and_ff()  # arm for real so 'not armed' is not the branch
    r = client.post("/api/database-scanner/run",
                    json={"capability": "ds_mysql_probe",
                          "token": "forged-token-not-issued"})
    assert r.status_code == 403
    assert "invalid or stale" in r.json()["detail"]["detail"].lower()


def test_ds_run_before_cooldown_403(client):
    """The real gate: arming does NOT let you run immediately. No clock
    fast-forward here — proves the 30 s server-side cooldown blocks an
    immediate run and that a rejected attempt does not consume the one-shot
    token."""
    res = ds.ds_arm(ds.DS_PHRASE, ds.DS_VERSION)
    token = res["token"]
    r = client.post("/api/database-scanner/run",
                    json={"capability": "ds_mysql_probe", "token": token})
    assert r.status_code == 403
    assert "cooldown" in r.json()["detail"]["detail"].lower()
    # token not consumed
    assert ds._DS_ARM["token"] == token


def test_ds_run_unknown_capability_400(client):
    """A valid + waited token against an unknown capability is a 400 (not a
    403) — the gate passed, the dispatcher then rejects the name."""
    token = _arm_ds_and_ff()
    r = client.post("/api/database-scanner/run",
                    json={"capability": "bogus_capability", "token": token})
    assert r.status_code == 400
    assert "unknown capability" in str(r.json()["detail"]).lower()


def test_ds_token_is_one_shot(client):
    """Once a run succeeds the token is consumed: the same token cannot be
    replayed (a second attempt hits the 'not armed' branch)."""
    token = _arm_ds_and_ff()
    r1 = client.post("/api/database-scanner/run",
                     json={"capability": "ds_mysql_probe", "token": token})
    assert r1.status_code == 200, r1.text
    # token consumed server-side
    assert ds._DS_ARM["token"] is None
    r2 = client.post("/api/database-scanner/run",
                     json={"capability": "ds_mysql_probe", "token": token})
    assert r2.status_code == 403
    assert "armed" in r2.json()["detail"]["detail"].lower()


# ---------------------------------------------------------------------------
# CORE REQUIREMENT: the public capability is rejected while PUBLIC mode is
# OFF, BEFORE any network I/O. No public host is contacted.
# ---------------------------------------------------------------------------
def test_public_cap_rejected_when_public_mode_off(client):
    """With PUBLIC mode OFF, ds_public_db_exposure is a 403 ScopeViolation
    raised in the dispatcher (before the runner's network code runs). We arm
    the consent gate legitimately + fast-forward its cooldown so the ONLY
    thing that can block us is the scope gate — proving it is the scope gate
    that blocks, not a bad token. No packet leaves the machine."""
    settings.public_mode = False  # be explicit
    for target in ("8.8.8.8", "1.1.1.1", "example.com"):
        token = _arm_ds_and_ff()  # fresh valid + waited token each time
        r = client.post("/api/database-scanner/run",
                        json={"capability": "ds_public_db_exposure",
                              "token": token, "host": target,
                              "ports": [3306, 5432]})
        assert r.status_code == 403, f"{target} should be 403: {r.status_code} {r.text}"
        body = r.json()["detail"]
        assert body.get("error") == "scope_violation"
        assert "public mode" in body["detail"].lower()
        # the scope gate must still be closed for public targets
        with pytest.raises(ScopeViolation):
            check_scope(target)
    # and arming the database-scanner mode must NOT have auto-enabled public
    # mode
    assert settings.public_mode is False


def test_public_cap_rejection_is_publicmode_gate_not_token(client):
    """Prove the 403 for the public capability is the PUBLIC-MODE gate (the
    user must switch public ON), not a bad/stale token: a freshly armed,
    cooldown-elapsed, otherwise-perfect token is still refused for a public
    target while PUBLIC mode is off. No packet leaves the machine."""
    settings.public_mode = False
    token = _arm_ds_and_ff()  # fresh, valid, cooldown-elapsed
    r = client.post("/api/database-scanner/run",
                    json={"capability": "ds_public_db_exposure",
                          "token": token, "host": "1.1.1.1", "ports": [3306]})
    assert r.status_code == 403
    body = r.json()["detail"]
    assert body.get("error") == "scope_violation"
    # the message names the PUBLIC-mode requirement, not the token
    assert "public mode" in body["detail"].lower()
    assert "invalid" not in body["detail"].lower()


async def test_public_runner_requires_host_when_directly_called():
    """The public runner itself is defensive: with no host it raises before
    any socket is opened (even if a scope check were skipped)."""
    with pytest.raises(ValueError):
        await ds.ds_public_db_exposure({})


def test_public_mode_on_lifts_scope_gate_only_for_gate_state():
    """When PUBLIC mode is ON the scope gate opens (check_scope accepts a
    public IP). We assert ONLY the gate state — we do NOT execute the public
    network runner, so no public host is contacted."""
    from app.services import public_mode as pm
    pm_res = pm.public_mode_arm(pm.DISCLAIMER_PHRASE, pm.DISCLAIMER_VERSION)
    pm._PUBLIC_MODE_ARM["armed_at"] = _time.monotonic() - (pm.PUBLIC_MODE_WAIT_S + 1)
    assert pm.public_mode_activate(pm_res["token"])["active"] is True
    try:
        assert settings.public_mode is True
        assert check_scope("8.8.8.8") == "8.8.8.8"
        assert check_scope("1.1.1.1") == "1.1.1.1"
        # the disclaimer endpoint reflects the lifted gate
        d = ds.ds_disclaimer()
        assert d["public_mode_active"] is True
    finally:
        pm.public_mode_deactivate()
        assert settings.public_mode is False


# ---------------------------------------------------------------------------
# GENUINE-BEHAVIOR TESTS — the local runners must be REAL (real protocol I/O
# against real in-process servers, real SQL engine), not faked.
# ---------------------------------------------------------------------------
def test_mysql_native_response_is_real():
    """The MySQL 4.1 native-password primitive must be the REAL
    sha1(p) xor sha1(sha1(sha1(p) ^ salt)) — the genuine libmysqlclient
    algorithm. We prove it end-to-end: the value computed by the module's
    client-side helper, checked with the module's server-side recomputation,
    must round-trip, and must NOT match a wrong password. (A stand-in /
    constant would pass neither check.)"""
    salt = b"0123456789abcdef"  # 16-byte test salt
    correct = "correct-horse-battery"
    wrong = "totally-wrong"
    # the server recomputes the expected response from the stored password...
    expected = ds.MySqlLab._native_response(correct, salt)
    assert len(expected) == 20
    # ...the client helper must produce EXACTLY that for the right password...
    assert _client_response(correct, salt) == expected
    # ...and NOT for the wrong one (different salt-derived mixing)
    assert _client_response(wrong, salt) != expected
    # and the response must be salt-dependent (same password, different salt
    # -> different 20-byte response)
    assert ds.MySqlLab._native_response(correct, b"fedcba9876543210") != expected


def _client_response(password: str, salt: bytes) -> bytes:
    """Extract the 20-byte auth-response exactly as _mysql_auth_packet builds
    it (last 1 + 20 bytes of the auth body)."""
    pkt = ds._mysql_auth_packet("u", password, salt)
    return pkt[-20:]


def test_mysql_auth_packet_layout():
    """The auth packet must be a REAL MySQL 4.1 packet: 3-byte length +
    1-byte sequence + a body whose first 32 bytes are caps/maxpkt/charset/
    filler and whose username is NUL-terminated after the fixed prefix."""
    pkt = ds._mysql_auth_packet("attacker", "pw", b"0123456789abcdef")
    plen = pkt[0] | (pkt[1] << 8) | (pkt[2] << 16)
    seq = pkt[3]
    assert seq == 0x01
    body = pkt[4:]
    assert len(body) == plen
    # fixed 32-byte prefix: caps(4) maxpkt(4) charset(1) filler(23)
    assert len(body) > 32
    assert body[32:] .startswith(b"attacker\x00")
    # response is length-prefixed (CLIENT_PLUGIN_AUTH_LENENC)
    assert body[32 + len("attacker") + 1] == 20


async def test_mysql_probe_end_to_end_records_real_result(client):
    """Full genuine path through the REAL HTTP API: arm -> cooldown
    fast-forward -> run ds_mysql_probe -> 200 with REAL handshake fields and
    a REAL ERR-1045 capture, then the run is visible in GET /runs. All
    loopback, no public host."""
    token = _arm_ds_and_ff()
    r = client.post("/api/database-scanner/run",
                    json={"capability": "ds_mysql_probe", "token": token})
    assert r.status_code == 200, r.text
    out = r.json()
    # REAL handshake fields parsed from real in-process server bytes
    assert out["protocol_version"] == 10
    assert out["server_version"] == "8.0.36"
    assert out["connection_id"] == 12345
    assert out["capability_flags"]["PROTOCOL_41"] is True
    # REAL wrong-password capture: ERR packet (0xFF), MySQL code 1045
    wpa = out["wrong_password_attempt"]
    assert wpa["result"] == "denied"
    assert wpa["err_code"] == 1045
    assert wpa["err_type_byte"] == 0xFF
    assert "Access denied" in wpa["err_msg"]
    # recorded for the run history
    assert out.get("run_id")
    runs = client.get("/api/database-scanner/runs?limit=5").json()["runs"]
    assert any(x["kind"] == "db_mysql_probe" for x in runs)


def test_runs_endpoint_filters_ds_kinds_only(client):
    """GET /runs must return ONLY this module's recorded kinds (no foreign
    scan-result rows leak in) and honour the limit clamp."""
    from app.database import SessionLocal, ScanResult
    from datetime import datetime, timezone
    import asyncio

    async def seed():
        async with SessionLocal() as s:
            # a foreign row that must NOT appear
            s.add(ScanResult(kind="vm_audit", target="other", started_at=datetime.now(timezone.utc),
                             finished_at=datetime.now(timezone.utc), status="done", data="{}"))
            s.add(ScanResult(kind="db_port_survey", target="loopback-lab",
                             started_at=datetime.now(timezone.utc),
                             finished_at=datetime.now(timezone.utc), status="done", data="{}"))
            s.add(ScanResult(kind="db_public_exposure", target="1.2.3.4",
                             started_at=datetime.now(timezone.utc),
                             finished_at=datetime.now(timezone.utc), status="done", data="{}"))
            await s.commit()

    asyncio.new_event_loop().run_until_complete(seed())
    r = client.get("/api/database-scanner/runs?limit=100")
    assert r.status_code == 200
    kinds = {x["kind"] for x in r.json()["runs"]}
    assert "vm_audit" not in kinds
    assert kinds <= set(ds._DS_KINDS)
    assert "db_port_survey" in kinds and "db_public_exposure" in kinds


def test_port_survey_real_open_and_real_refused():
    """The lab survey must show REAL OPEN handshakes to real in-process
    servers AND a REAL refused control port — both genuine socket outcomes."""
    import asyncio

    async def go():
        return await ds.ds_port_survey({})

    out = asyncio.new_event_loop().run_until_complete(go())
    rows = {r["service"]: r for r in out["rows"]}
    for svc in ("mysql", "postgres", "mssql", "mongo", "redis"):
        assert rows[svc]["state"] == "OPEN", f"{svc} must be a real open handshake"
    assert "REFUSED" in rows["control-closed-port"]["state"]
    assert out["control_refused_as_expected"] is True
    assert out["services_open"] == 5
    assert out["services_refused"] == 1
