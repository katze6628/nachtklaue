"""Malicious-code offensive module — consent gate + scope boundary tests.

This module is the OFFENSIVE half of the "Public Hacking Mode" story. It exposes
31 genuinely functional capabilities (ransomware, worm, virus, wiper, rootkit,
bootkit, persistence, cryptojacker, auto-exploit, exploit chains, botnet C2,
DDoS, EDR/AV-kill, process injection, log-wipe, detection evasion, phishing,
BAC, MFA-bypass) plus a full post-exploitation / offensive family that can
target the open internet (live exploitation, public DDoS, public phishing,
password spray, SSH brute-force) alongside genuine local/loopback offensive
techniques (reverse shell, DNS tunnel, memory dump, PTY keylogger,
privilege-escalation enumeration).

Two independent, SERVER-SIDE gates protect it:

  1. the malicious-code CONSENT gate (one-shot token + 15 s cooldown,
     POST /malicious-code/arm -> /malicious-code/run), and
  2. the platform SCOPE gate (app/services/scope.py), which only opens for
     PUBLIC targets when the operator has separately enabled PUBLIC HACKING
     MODE (Settings -> Risky options, its own 1-minute attestation).

THE SAFETY INVARIANT THIS FILE PROVES: while PUBLIC mode is OFF, every
public-facing capability is rejected with a 403 ScopeViolation in the
dispatcher, *before* a single byte of network I/O is performed. The tests
therefore NEVER contact a public host — the rejection happens locally, in
process, exactly as the operator requested ("test only locally, never on
public institutions"). The only capability actually executed here is the fully
local, reversible, in-project `evasion` transform, which proves the
consent -> gate -> execute pipeline really works.

The module-level arm state and `settings.public_mode` are process-wide, so an
autouse fixture snapshots and restores them so nothing leaks into the other
test files.
"""
from __future__ import annotations

import shutil
import time as _time
from pathlib import Path

import pytest

# --- gate constants (imported, not re-typed, so the tests track the code) ---
from app.config import settings  # noqa: E402
from app.services import public_mode as pm  # noqa: E402
from app.modules import malicious_code as mc  # noqa: E402
from app.services.scope import check_scope, ScopeViolation  # noqa: E402

# every capability key the module must expose
EXPECTED_KEYS = {
    "ransomware", "worm", "virus", "wiper", "rootkit", "bootkit", "persistence",
    "cryptojacker", "exploit", "exploit_chain", "botnet", "ddos", "edr_kill",
    "defender_disable", "process_injection", "log_wipe", "evasion", "phishing",
    "bac", "mfa_bypass",
    # local / loopback offensive + post-exploitation techniques:
    "reverse_shell", "dns_tunnel", "memory_dump", "keylogger_capture",
    "privilege_escalation",
    # the public (scope-gated) capabilities:
    "public_target", "exploit_public", "ddos_public", "phishing_public",
    "password_spray", "ssh_bruteforce",
}
PUBLIC_KEYS = {"public_target", "exploit_public", "ddos_public", "phishing_public",
               "password_spray", "ssh_bruteforce"}


@pytest.fixture(autouse=True)
def _isolate_state():
    """Snapshot the two gates + public flag; restore after every test."""
    saved_pub = bool(getattr(settings, "public_mode", False))
    saved_pm_arm = dict(pm._PUBLIC_MODE_ARM)
    saved_mc_arm = dict(mc._MALICIOUS_ARM)
    yield
    settings.public_mode = saved_pub
    pm._PUBLIC_MODE_ARM.update(saved_pm_arm)
    mc._MALICIOUS_ARM.update(saved_mc_arm)


@pytest.fixture()
def client():
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as c:
        yield c


def _arm_mc_and_ff() -> str:
    """Legitimately arm the malicious-code gate, then fast-forward the clock
    past its 15 s cooldown. Returns the one-shot token."""
    res = mc.malicious_arm(mc.MALICIOUS_PHRASE, mc.MALICIOUS_VERSION)
    assert res["ok"] is True, res
    mc._MALICIOUS_ARM["armed_at"] = _time.monotonic() - (mc.MALICIOUS_COOLDOWN_S + 1)
    return res["token"]


# ---------------------------------------------------------------------------
# capability registry + disclaimer
# ---------------------------------------------------------------------------
def test_capabilities_endpoint_lists_all(client):
    r = client.get("/api/malicious-code/capabilities")
    assert r.status_code == 200
    caps = r.json()["capabilities"]
    keys = {c["key"] for c in caps}
    assert keys == EXPECTED_KEYS
    # the four public ones must be honestly marked PUBLIC-MODE
    for c in caps:
        if c["key"] in PUBLIC_KEYS:
            assert c["scope"] == "PUBLIC-MODE"
    # readiness reflects the gate + public requirement
    rd = r.json()["readiness"]
    assert rd["public_mode_required_for_public_targets"] is True
    assert rd["public_mode_active"] is False  # fixture reset it to off


def test_disclaimer_endpoint(client):
    r = client.get("/api/malicious-code/disclaimer")
    assert r.status_code == 200
    d = r.json()
    assert d["disclaimer_version"] == mc.MALICIOUS_VERSION
    assert d["phrase"] == mc.MALICIOUS_PHRASE
    assert d["cooldown_seconds"] == mc.MALICIOUS_COOLDOWN_S
    assert d["public_mode_required_for_public_targets"] is True
    # the disclaimer must state the scope rule honestly
    assert "PUBLIC" in d["text"].upper()
    assert "SCOPE" in d["text"].upper()


# ---------------------------------------------------------------------------
# malicious-code consent gate (server-side) — HTTP
# ---------------------------------------------------------------------------
def test_mc_arm_wrong_phrase_rejected(client):
    r = client.post("/api/malicious-code/arm",
                    json={"phrase": "wrong", "disclaimer_version": mc.MALICIOUS_VERSION})
    assert r.status_code == 400
    assert "phrase" in r.json()["detail"].lower()


def test_mc_arm_stale_version_rejected(client):
    r = client.post("/api/malicious-code/arm",
                    json={"phrase": mc.MALICIOUS_PHRASE, "disclaimer_version": 99})
    assert r.status_code == 400
    assert "version" in r.json()["detail"].lower()


def test_mc_run_without_arm_403(client):
    r = client.post("/api/malicious-code/run",
                    json={"capability": "evasion", "token": "never-armed-token-0"})
    assert r.status_code == 403
    assert "armed" in r.json()["detail"].lower()


def test_mc_run_before_cooldown_403(client):
    """The real gate: arming does NOT let you run immediately. No clock fast-
    forward here — proves the 15 s server-side cooldown blocks an immediate run
    and that a rejected attempt does not consume the one-shot token."""
    res = mc.malicious_arm(mc.MALICIOUS_PHRASE, mc.MALICIOUS_VERSION)
    token = res["token"]
    r = client.post("/api/malicious-code/run",
                    json={"capability": "evasion", "token": token})
    assert r.status_code == 403
    assert "cooldown" in r.json()["detail"].lower()
    # token not consumed
    assert mc._MALICIOUS_ARM["token"] == token


# ---------------------------------------------------------------------------
# CORE REQUIREMENT: public capabilities are rejected while PUBLIC mode is OFF,
# BEFORE any network I/O. No public host is contacted.
# ---------------------------------------------------------------------------
def test_public_caps_rejected_when_public_mode_off(client):
    """With PUBLIC mode OFF, every public capability is a 403 ScopeViolation
    raised in the dispatcher (before the runner's network code runs). We arm
    the consent gate legitimately + fast-forward its cooldown so the ONLY thing
    that can block us is the scope gate — proving it is the scope gate that
    blocks, not a bad token. No packet leaves the machine."""
    settings.public_mode = False  # be explicit
    for cap, kw in [
        ("public_target", {"target": "8.8.8.8"}),
        ("exploit_public", {"target": "93.184.216.34"}),
        ("ddos_public", {"target": "1.1.1.1", "port": 80}),
        ("phishing_public", {}),
        ("password_spray", {"target": "8.8.8.8/login",
                            "usernames": ["a"], "passwords": ["b"]}),
        ("ssh_bruteforce", {"target": "1.1.1.1"}),
    ]:
        # a FRESH valid + waited token each time (the gate consumes it), so
        # the only thing that can block us is the public-mode/scope gate
        token = _arm_mc_and_ff()
        r = client.post("/api/malicious-code/run",
                        json={"capability": cap, "token": token, **kw})
        assert r.status_code == 403, f"{cap} should be 403: {r.status_code} {r.text}"
        assert "public mode" in r.json()["detail"].lower()
        # the scope gate must still be closed for public targets
        with pytest.raises(ScopeViolation):
            check_scope("8.8.8.8")
    # and arming malicious mode must NOT have auto-enabled public mode
    assert settings.public_mode is False


def test_public_cap_rejection_is_publicmode_gate_not_token(client):
    """Prove the 403 for a public capability is the PUBLIC-MODE gate (the user
    must switch public ON), not a bad/stale token: a freshly armed,
    cooldown-elapsed, otherwise-perfect token is still refused for a public
    target while PUBLIC mode is off. No packet leaves the machine."""
    settings.public_mode = False
    token = _arm_mc_and_ff()  # fresh, valid, cooldown-elapsed
    r = client.post("/api/malicious-code/run",
                    json={"capability": "public_target", "token": token,
                          "target": "8.8.8.8"})
    assert r.status_code == 403
    # the message names the PUBLIC-mode requirement, not the token
    assert "public mode" in r.json()["detail"].lower()
    assert "invalid" not in r.json()["detail"].lower()


def test_public_mode_on_lifts_scope_gate_only_for_gate_state(client):
    """When PUBLIC mode is ON the scope gate opens (check_scope accepts a
    public IP). We assert ONLY the gate state — we do NOT execute the public
    network runners, so no public host is contacted."""
    token = _arm_mc_and_ff()
    # enable public mode through the real pm flow (with clock fast-forward)
    pm_res = pm.public_mode_arm(pm.DISCLAIMER_PHRASE, pm.DISCLAIMER_VERSION)
    pm._PUBLIC_MODE_ARM["armed_at"] = _time.monotonic() - (pm.PUBLIC_MODE_WAIT_S + 1)
    assert pm.public_mode_activate(pm_res["token"])["active"] is True
    try:
        assert settings.public_mode is True
        # scope gate is now lifted for public targets
        assert check_scope("8.8.8.8") == "8.8.8.8"
        assert check_scope("1.1.1.1") == "1.1.1.1"
        # the capabilities/readiness endpoint reflects the lifted gate
        r = client.get("/api/malicious-code/capabilities")
        assert r.json()["readiness"]["public_mode_active"] is True
    finally:
        pm.public_mode_deactivate()
        assert settings.public_mode is False


# ---------------------------------------------------------------------------
# REGRESSION: cryptojacker must burn REAL scrypt proof-of-work CPU.
#
# Guards a real bug that shipped in module L: the runner imported scrypt with
# ``from Crypto.Protocol import scrypt`` (wrong path -> ModuleNotFoundError on
# every iteration). Because the loop's ``except`` branch ALSO increments
# ``rounds``, the broken code still reported ``poow_rounds > 0`` — but it ran
# NO real work: ``best`` stayed empty (so ``last_hash == sha256(b"")``) and
# ``cpu_seconds_consumed`` was ~0. The assertions below are the ones that
# actually separate real PoW from the empty-hash/fake-rounds failure mode, so
# this test FAILS under the bug and PASSES with the correct import
# (``from Crypto.Protocol.KDF import scrypt``).
# ---------------------------------------------------------------------------
async def test_cryptojacker_performs_real_scrypt_pow():
    """Directly exercise the runner's proof-of-work: it must consume measurable
    CPU and produce a non-empty real hash — NOT the empty-string hash that the
    broken import silently left behind."""
    import hashlib
    empty_sha256 = hashlib.sha256(b"").hexdigest()
    r = await mc.cryptojacker(duration_s=0.4)
    # the envelope is present (capability tagged, offensive mode, safety block)
    assert r.get("capability") == "cryptojacker"
    assert r.get("mode") == "offensive"
    # it really iterated
    assert r.get("poow_rounds", 0) > 0
    # THE discriminator: a real scrypt output was captured. Under the bug,
    # ``best`` never changed from b"" so last_hash == sha256(b"").
    assert r.get("last_hash") != empty_sha256, (
        "last_hash equals sha256('') -> no real scrypt output was produced "
        "(broken scrypt import swallowed the PoW into the except branch)")
    # last_hash must be a real 64-char hex digest
    assert isinstance(r.get("last_hash"), str)
    assert len(r.get("last_hash")) == 64
    assert all(c in "0123456789abcdef" for c in r.get("last_hash"))
    # it consumed measurable CPU (the bug burned ~0; real scrypt is ~1x wall)
    assert r.get("cpu_seconds_consumed", 0) > 0.1, (
        f"cpu_seconds_consumed={r.get('cpu_seconds_consumed')} is too low — "
        "the proof-of-work is not really executing")
    # the record was persisted (proves the full runner, incl. _record, ran)
    assert r.get("scan_id") is not None


# ---------------------------------------------------------------------------
# end-to-end: consent -> gate -> real LOCAL execution (fully offline, safe)
# ---------------------------------------------------------------------------
def test_local_capability_runs_end_to_end(client, tmp_path):
    """Prove the consent gate actually unblocks a real, LOCAL, reversible
    capability once armed + cooldown-elapsed. We use `evasion` (real XOR+base64
    on a synthetic payload, in-project) — genuinely functional, never touches
    the network or a public host. Artifacts are cleaned up afterwards."""
    settings.public_mode = False
    token = _arm_mc_and_ff()
    payload = "NK-TEST-PAYLOAD-1234567890"
    import base64
    r = client.post("/api/malicious-code/run",
                    json={"capability": "evasion", "token": token,
                          "payload_b64": base64.b64encode(payload.encode()).decode()})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["capability"] == "evasion"
    d = body
    # it must be a REAL transform: packed differs from original, reversible
    assert d.get("changed") is True
    assert d.get("reversible") is True
    assert d.get("original_sha256") != d.get("packed_sha256")
    # the token is single-use: replaying it must now be rejected (403)
    r2 = client.post("/api/malicious-code/run",
                     json={"capability": "evasion", "token": token})
    assert r2.status_code == 403
    # cleanup the in-project artifacts this run created (keeps the repo tidy)
    for key in ("packed_file", "key_file"):
        p = Path(d.get(key, ""))
        if p.exists():
            shutil.rmtree(p.parent, ignore_errors=True)


# ---------------------------------------------------------------------------
# GENUINE-BEHAVIOR TESTS — the new local/loopback offensive + post-exploit
# techniques must be REAL (actually work), not faked. These call the runners
# directly (the consent gate is the API's job; the runners are what must be
# genuine). They are fully offline/local — no public host is contacted.
# ---------------------------------------------------------------------------
async def test_reverse_shell_executes_a_real_command():
    """The reverse shell must run a REAL command through a REAL loopback
    listener+client and stream the REAL output back (executed + rc 0)."""
    r = await mc.reverse_shell(command="echo hi; id -u", timeout_s=6.0)
    assert r.get("capability") == "reverse_shell"
    assert r.get("executed") is True, "reverse shell did not execute the command"
    assert r.get("returncode") == 0
    assert "hi" in r.get("output", ""), "command output not streamed back"
    assert r.get("scan_id") is not None


async def test_reverse_shell_rejects_empty_command():
    with pytest.raises(ValueError):
        await mc.reverse_shell(command="   ", timeout_s=3.0)


async def test_dns_tunnel_round_trips_the_exact_payload():
    """DNS-tunnel must encode+chunk, transmit over loopback, reassemble, and
    base64-decode back to the EXACT original — and the transport integrity must
    hold (receiver reassembled the same encoded stream)."""
    payload = "NK-EXFIL-PAYLOAD-0123456789-abcdefghijklmnopqrstuvwxyz"
    r = await mc.dns_tunnel(message=payload)
    assert r.get("capability") == "dns_tunnel"
    assert r.get("payload") == payload
    assert r.get("decoded_matches_original") is True, (
        "decoded output != original payload — tunnel corrupt")
    assert r.get("transport_integrity_ok") is True, (
        "loopback transport integrity check failed")
    assert r.get("encoded_chunks", 0) >= 1
    assert r.get("server_reassembled_bytes") == r.get("encoded_bytes")
    assert r.get("scan_id") is not None


async def test_memory_dump_finds_secret_in_real_process_memory():
    """Memory dump must read a REAL live process via /proc/<pid>/mem and
    locate the known marker in the dumped bytes (secret_found_in_memory)."""
    r = await mc.memory_dump()
    assert r.get("capability") == "memory_dump"
    assert r.get("secret_found_in_memory") is True, (
        "marker not found in the dumped process memory — real read failed")
    assert r.get("regions_read", 0) > 0
    assert r.get("bytes_read", 0) > 0
    assert r.get("pid") is not None
    assert r.get("scan_id") is not None


async def test_keylogger_captures_real_keystroke_bytes():
    """The PTY keylogger must capture the REAL bytes a credential typed onto a
    pseudo-terminal — the secret string must appear in the captured raw data."""
    secret = "hunter2-xylophone-9931"
    r = await mc.keylogger_capture(secret=secret)
    assert r.get("capability") == "keylogger_capture"
    assert r.get("secret_recovered") is True, (
        "typed secret not recovered from the PTY — keylogger did not capture")
    assert r.get("captured_length", 0) > 0
    assert r.get("scan_id") is not None


async def test_privilege_escalation_enumerates_real_attack_surface():
    """Priv-esc enumeration must scan the REAL filesystem for SUID-root
    binaries and honestly report the real pkexec/PwnKit + sudo surface."""
    r = await mc.privilege_escalation()
    assert r.get("capability") == "privilege_escalation"
    # a real Linux box always has SUID-root binaries (passwd, su, mount, ...)
    assert r.get("suid_count", 0) >= 1, "no SUID binaries found on a real box"
    assert isinstance(r.get("suid_binaries"), list)
    # pkexec presence must be honestly reflected (True only if the file exists)
    assert r.get("pkexec_present") in (True, False)
    if r.get("pkexec_present"):
        assert r.get("pwnkit_candidate") is True
    assert r.get("scan_id") is not None


# ---------------------------------------------------------------------------
# PUBLIC CAPS (password_spray / ssh_bruteforce) are scope-gated BEFORE any
# network I/O. With PUBLIC mode OFF they are rejected in the dispatcher —
# no packet leaves the machine.
# ---------------------------------------------------------------------------
def test_password_spray_and_ssh_rejected_when_public_off(client):
    settings.public_mode = False
    for cap, kw in [
        ("password_spray", {"target": "8.8.8.8/login",
                            "usernames": ["a"], "passwords": ["b"]}),
        ("ssh_bruteforce", {"target": "1.1.1.1"}),
    ]:
        token = _arm_mc_and_ff()
        r = client.post("/api/malicious-code/run",
                        json={"capability": cap, "token": token, **kw})
        assert r.status_code == 403, f"{cap} should be 403: {r.text}"
        assert "public mode" in r.json()["detail"].lower()
    assert settings.public_mode is False


# ---------------------------------------------------------------------------
# end-to-end: the consent gate unblocks a REAL new local capability over HTTP
# (proves the arm -> cooldown -> dispatch -> genuine runner pipeline works for
# the new family, not just the original `evasion`).
# ---------------------------------------------------------------------------
def test_dns_tunnel_runs_end_to_end_over_http(client):
    settings.public_mode = False
    token = _arm_mc_and_ff()
    r = client.post("/api/malicious-code/run",
                    json={"capability": "dns_tunnel", "token": token,
                          "message": "NK-E2E-TUNNEL-123456"})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d.get("capability") == "dns_tunnel"
    assert d.get("decoded_matches_original") is True
    assert d.get("transport_integrity_ok") is True
    # token is single-use: replay must now 403
    r2 = client.post("/api/malicious-code/run",
                     json={"capability": "dns_tunnel", "token": token})
    assert r2.status_code == 403
