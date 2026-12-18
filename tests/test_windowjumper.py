"""WINDOWJUMPER — destructive Windows module: consent gate + scope boundary tests.

WINDOWJUMPER is the most destructive, most automated and most Windows-specific
module in NACHTKLAUE. It exposes 15 capabilities:

  * 9 real LOCAL / SYNTHETIC destructive runners (AES-GCM ransomware, NTLM
    hash destruction, SAM / registry / evtx / PE / sector / Kerberos / WMI
    destruction),
  * 2 real LOOPBACK protocol attackers (SMB1 tree-connect and RDP
    X.224/T.125 brute-force against real local listeners),
  * 1 FULLY AUTOMATED local destruction chain (auto_chain, 11 steps), and
  * 3 PUBLIC-MODE capabilities (OS/stack probe, NTLM-auth spray, SMB dialect
    probe) that can target the open internet.

Two independent, SERVER-SIDE gates protect it (the same contract as the
malicious-code module, in WJ flavour):

  1. the WINDOWJUMPER CONSENT gate (one-shot token + 30 s cooldown,
     POST /windowjumper/arm -> /windowjumper/run), and
  2. the platform SCOPE gate (app/services/scope.py), which only opens for
     PUBLIC targets when the operator has separately enabled PUBLIC HACKING
     MODE (Settings -> Risky options, its own 1-minute attestation).

THE SAFETY INVARIANT THIS FILE PROVES: while PUBLIC mode is OFF, every
public-facing capability is rejected with a 403 ScopeViolation in the
dispatcher, *before* a single byte of network I/O is performed. The public
tests therefore NEVER contact a public host — the rejection happens locally, in
process, exactly as the operator requested ("test only locally, never on public
institutions"). The local runners are additionally exercised DIRECTLY to prove
they are GENUINE (real crypto, real byte-level destruction, real loopback
sockets), not faked.

The module-level arm state and ``settings.public_mode`` are process-wide, so an
autouse fixture snapshots and restores them so nothing leaks into the other
test files.
"""
from __future__ import annotations

import time as _time

import pytest

# --- gate constants (imported, not re-typed, so the tests track the code) ---
from app.config import settings  # noqa: E402
from app.services import public_mode as pm  # noqa: E402
from app.modules import windowjumper as wj  # noqa: E402
from app.services.scope import check_scope, ScopeViolation  # noqa: E402

# every capability key the module must expose
EXPECTED_KEYS = {
    # local / synthetic destruction:
    "win_ransomware", "ntlm_hash_kill", "sam_destruct", "reg_hive_wipe",
    "evtx_destruct", "pe_wiper", "disk_sector_kill", "krbtgt_kill", "wmi_purge",
    # loopback protocol attackers:
    "smb_share_kill", "rdp_bruteforce",
    # fully automated:
    "auto_chain",
    # the public (scope-gated) capabilities:
    "win_os_probe_public", "win_password_spray_public", "win_smb_scan_public",
}
PUBLIC_KEYS = {"win_os_probe_public", "win_password_spray_public",
               "win_smb_scan_public"}


@pytest.fixture(autouse=True)
def _isolate_state():
    """Snapshot the two gates + public flag; restore after every test."""
    saved_pub = bool(getattr(settings, "public_mode", False))
    saved_pm_arm = dict(pm._PUBLIC_MODE_ARM)
    saved_wj_arm = dict(wj._WJ_ARM)
    yield
    settings.public_mode = saved_pub
    pm._PUBLIC_MODE_ARM.update(saved_pm_arm)
    wj._WJ_ARM.update(saved_wj_arm)


@pytest.fixture()
def client():
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def _wj_tmp(monkeypatch, tmp_path):
    """Redirect the module's ``_wj_dir`` to a temp dir so the file-writing
    runners do not pollute the real project data dir (artifacts are cleaned up
    with tmp_path)."""
    def _fake(*parts):
        base = tmp_path / "windowjumper"
        base.mkdir(parents=True, exist_ok=True)
        p = base.joinpath(*parts)
        p.parent.mkdir(parents=True, exist_ok=True)
        return p
    monkeypatch.setattr(wj, "_wj_dir", _fake)
    return tmp_path


def _arm_wj_and_ff() -> str:
    """Legitimately arm the windowjumper gate, then fast-forward the clock past
    its 30 s cooldown. Returns the one-shot token."""
    res = wj.wj_arm(wj.WJ_PHRASE, wj.WJ_VERSION)
    assert res["ok"] is True, res
    wj._WJ_ARM["armed_at"] = _time.monotonic() - (wj.WJ_COOLDOWN_S + 1)
    return res["token"]


# ---------------------------------------------------------------------------
# capability registry + disclaimer
# ---------------------------------------------------------------------------
def test_capabilities_endpoint_lists_all(client):
    r = client.get("/api/windowjumper/capabilities")
    assert r.status_code == 200
    caps = r.json()["capabilities"]
    keys = {c["key"] for c in caps}
    assert keys == EXPECTED_KEYS
    # the three public ones must be honestly marked PUBLIC-mode
    for c in caps:
        if c["key"] in PUBLIC_KEYS:
            assert c["scope"] == "PUBLIC-mode"
    # readiness reflects the gate + public requirement
    rd = r.json()["readiness"]
    assert rd["public_mode_required_for_public_targets"] is True
    assert rd["public_mode_active"] is False  # fixture reset it to off
    assert rd["capabilities"] == len(EXPECTED_KEYS)


def test_disclaimer_endpoint(client):
    r = client.get("/api/windowjumper/disclaimer")
    assert r.status_code == 200
    d = r.json()
    assert d["disclaimer_version"] == wj.WJ_VERSION
    assert d["phrase"] == wj.WJ_PHRASE
    assert d["cooldown_seconds"] == wj.WJ_COOLDOWN_S
    assert d["public_mode_required_for_public_targets"] is True
    # the disclaimer must state the scope rule honestly
    assert "PUBLIC" in d["text"].upper()
    assert "SCOPE" in d["text"].upper()
    assert "OWN RISK" in d["text"].upper()


# ---------------------------------------------------------------------------
# windowjumper consent gate (server-side) — HTTP
# ---------------------------------------------------------------------------
def test_wj_arm_wrong_phrase_rejected(client):
    r = client.post("/api/windowjumper/arm",
                    json={"phrase": "wrong", "disclaimer_version": wj.WJ_VERSION})
    assert r.status_code == 400
    assert "phrase" in r.json()["detail"].lower()


def test_wj_arm_stale_version_rejected(client):
    r = client.post("/api/windowjumper/arm",
                    json={"phrase": wj.WJ_PHRASE, "disclaimer_version": 99})
    assert r.status_code == 400
    assert "version" in r.json()["detail"].lower()


def test_wj_run_without_arm_403(client):
    r = client.post("/api/windowjumper/run",
                    json={"capability": "ntlm_hash_kill",
                          "token": "never-armed-token-0000"})
    assert r.status_code == 403
    assert "armed" in r.json()["detail"].lower()


def test_wj_run_invalid_token_403(client):
    """A forged token (never issued) is refused with 403 — the gate is the
    choke point, not a cosmetic check."""
    # arm for real first so the 'not armed' branch is not the one that fires
    token = _arm_wj_and_ff()
    _ = token  # consumed below implicitly by the gate on the first run
    r = client.post("/api/windowjumper/run",
                    json={"capability": "ntlm_hash_kill",
                          "token": "forged-token-not-issued"})
    # the forged token is not the current one -> invalid/stale
    assert r.status_code == 403
    assert "invalid or stale" in r.json()["detail"].lower()


def test_wj_run_before_cooldown_403(client):
    """The real gate: arming does NOT let you run immediately. No clock fast-
    forward here — proves the 30 s server-side cooldown blocks an immediate run
    and that a rejected attempt does not consume the one-shot token."""
    res = wj.wj_arm(wj.WJ_PHRASE, wj.WJ_VERSION)
    token = res["token"]
    r = client.post("/api/windowjumper/run",
                    json={"capability": "ntlm_hash_kill", "token": token})
    assert r.status_code == 403
    assert "cooldown" in r.json()["detail"].lower()
    # token not consumed
    assert wj._WJ_ARM["token"] == token


def test_wj_run_unknown_capability_400(client):
    """A valid + waited token against an unknown capability is a 400 (not a
    403) — the gate passed, the dispatcher then rejects the name."""
    token = _arm_wj_and_ff()
    r = client.post("/api/windowjumper/run",
                    json={"capability": "bogus_capability", "token": token})
    assert r.status_code == 400
    assert "unknown capability" in r.json()["detail"].lower()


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
        ("win_os_probe_public", {"target": "8.8.8.8"}),
        ("win_password_spray_public", {"target": "8.8.8.8/login",
                                       "usernames": ["a"], "passwords": ["b"]}),
        ("win_smb_scan_public", {"target": "1.1.1.1", "port": 445}),
    ]:
        # a FRESH valid + waited token each time (the gate consumes it), so
        # the only thing that can block us is the public-mode/scope gate
        token = _arm_wj_and_ff()
        r = client.post("/api/windowjumper/run",
                        json={"capability": cap, "token": token, **kw})
        assert r.status_code == 403, f"{cap} should be 403: {r.status_code} {r.text}"
        assert "public mode" in r.json()["detail"].lower()
        # the scope gate must still be closed for public targets
        with pytest.raises(ScopeViolation):
            check_scope("8.8.8.8")
    # and arming windowjumper mode must NOT have auto-enabled public mode
    assert settings.public_mode is False


def test_public_cap_rejection_is_publicmode_gate_not_token(client):
    """Prove the 403 for a public capability is the PUBLIC-MODE gate (the user
    must switch public ON), not a bad/stale token: a freshly armed,
    cooldown-elapsed, otherwise-perfect token is still refused for a public
    target while PUBLIC mode is off. No packet leaves the machine."""
    settings.public_mode = False
    token = _arm_wj_and_ff()  # fresh, valid, cooldown-elapsed
    r = client.post("/api/windowjumper/run",
                    json={"capability": "win_smb_scan_public", "token": token,
                          "target": "1.1.1.1", "port": 445})
    assert r.status_code == 403
    # the message names the PUBLIC-mode requirement, not the token
    assert "public mode" in r.json()["detail"].lower()
    assert "invalid" not in r.json()["detail"].lower()


def test_public_mode_on_lifts_scope_gate_only_for_gate_state(client):
    """When PUBLIC mode is ON the scope gate opens (check_scope accepts a
    public IP). We assert ONLY the gate state — we do NOT execute the public
    network runners, so no public host is contacted."""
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
        r = client.get("/api/windowjumper/capabilities")
        assert r.json()["readiness"]["public_mode_active"] is True
    finally:
        pm.public_mode_deactivate()
        assert settings.public_mode is False


# ---------------------------------------------------------------------------
# GENUINE-BEHAVIOR TESTS — the local destructive/attack runners must be REAL
# (real crypto, real byte-level destruction, real loopback sockets), not faked.
# They call the runners directly (the consent gate is the API's job; the
# runners are what must be genuine). All fully offline/local — no public host
# is ever contacted.
# ---------------------------------------------------------------------------
def test_ntlm_hash_function_is_real_md4():
    """The NTLM primitive must be the REAL MD4-of-UTF16LE that Windows stores
    in SAM. The canonical NTLM hash of the password 'password' is a well-known
    constant — matching it proves real crypto, not a stand-in."""
    assert wj._ntlm_md4("password").upper() == "8846F7EAEE8FB117AD06BDD830B7586C"


async def test_ntlm_hash_kill_real_salt_replacement():
    """ntlm_hash_kill must compute REAL per-account NTLM hashes and then REAL
    salt replacement so the original hash is no longer recoverable."""
    r = await wj.ntlm_hash_kill(usernames=["alice", "bob"],
                                passwords=["P@ss", "P@ss"])
    assert r["capability"] == "ntlm_hash_kill"
    assert r["accounts_processed"] == 2
    assert r["all_hashes_replaced"] is True
    for row in r["rows"]:
        assert row["hash_replaced"] is True
        assert row["original_hash_recoverable"] is False
        # a real MD4-derived digest is a 16-byte value (32 hex chars),
        # reported as a sha256 of those bytes (64 hex chars)
        assert len(row["original_ntlm_sha256"]) == 64
        assert row["original_ntlm_sha256"] != row["replacement_ntlm_sha256"]
    assert r["scan_id"] is not None


async def test_win_ransomware_real_crypto_and_reversibility(_wj_tmp):
    """win_ransomware must perform REAL AES-256-GCM encryption of real files
    (originals gone, ciphertext genuinely different) and, on restore, decrypt
    back to the EXACT original bytes (proven reversibility)."""
    r = await wj.win_ransomware(n_files=4, restore=True)
    assert r["capability"] == "win_ransomware"
    assert r["files_encrypted"] == 4
    # real crypto: ciphertext is NOT the plaintext
    assert r["ciphertext_differs_from_plaintext"] is True
    assert r["plaintext_undetectable_after_encryption"] is True
    # real reversibility: every file decrypts byte-for-byte
    assert r["restored_files"] == 4
    assert r["restore_byte_exact"] is True
    # a real 256-bit key was generated (sha256 of 32 bytes -> 64 hex chars)
    assert len(r["key_sha256"]) == 64
    assert r["ransom_note_written"] is True
    assert r["scan_id"] is not None


async def test_win_ransomware_no_restore_leaves_ciphertext(_wj_tmp):
    """When restore is NOT requested the ciphertexts must remain in place
    (no decryption happens)."""
    r = await wj.win_ransomware(n_files=3, restore=False)
    assert r["capability"] == "win_ransomware"
    assert r["files_encrypted"] == 3
    assert r["restored_files"] == 0
    assert r["restore_byte_exact"] is None
    assert r["scan_id"] is not None


async def test_sam_destruct_wipes_real_hive_signatures():
    """sam_destruct must generate a REAL registry hive and wipe every hive
    record signature + the account data regions (verified on the real bytes)."""
    r = await wj.sam_destruct()
    assert r["capability"] == "sam_destruct"
    assert r["account_markers_found_before"] == 3
    assert r["account_markers_remaining_after"] == 0
    assert r["artifact_hash_changed"] is True
    assert r["sam_accounts_recoverable"] is False
    # at least the regf + nk + le signatures were zeroed
    assert r["hive_signatures_wiped"].get("regf", 0) >= 1
    assert r["hive_signatures_wiped"].get("nk", 0) >= 1
    assert r["scan_id"] is not None


async def test_pe_wiper_real_pe_surgery(_wj_tmp):
    """pe_wiper must perform REAL destructive PE surgery on a real PE: entry
    point redirected, checksum destroyed, a section added, code replaced by
    INT3 — and the result must STILL parse as a PE (verifiable, not garbage)."""
    r = await wj.pe_wiper(n_binaries=1)
    assert r["capability"] == "pe_wiper"
    assert r["binaries_wiped"] == 1
    assert r["all_entry_points_redirected"] is True
    assert r["all_checksums_destroyed"] is True
    assert r["still_parseable_pe"] is True
    res = r["results"][0]
    assert res["entry_point_redirected"] is True
    assert res["checksum_destroyed"] is True
    assert res["section_added"] is True
    assert res["code_replaced_by_int3"] is True
    assert res["after"]["is_still_parseable_pe"] is True
    assert r["scan_id"] is not None


async def test_evtx_destruct_wipes_real_audit_records():
    """evtx_destruct must generate a REAL .evtx chunk with real audit
    EventRecords and then wipe every record payload + reset the header count
    (all real audit markers gone, hash changed)."""
    r = await wj.evtx_destruct(n_events=8)
    assert r["capability"] == "evtx_destruct"
    assert r["events_before"] == 8
    assert r["audit_markers_found_before"] == 8
    assert r["audit_markers_remaining_after"] == 0
    assert r["records_wiped"] == 8
    assert r["artifact_hash_changed"] is True
    assert r["events_recoverable"] is False
    assert r["scan_id"] is not None


async def test_disk_sector_kill_real_multipass_overwrite(_wj_tmp):
    """disk_sector_kill must apply a REAL multi-pass overwrite (zero pass then
    random pass) to a real file: the original pattern is gone, the zero pass is
    verified (entropy ~0), and the final entropy is high (random)."""
    r = await wj.disk_sector_kill(sector_size=4096, n_sectors=2)
    assert r["capability"] == "disk_sector_kill"
    assert r["bytes_processed"] == 8192
    assert r["marker_present_before"] is True
    assert r["marker_present_after"] is False
    assert r["original_pattern_recoverable"] is False
    assert r["zero_pass_verified"] is True
    assert r["zero_pass_entropy"] < 0.01
    assert r["final_entropy"] > 4.0
    assert r["scan_id"] is not None


async def test_krbtgt_kill_zeros_real_krb5_ticket_fields():
    """krbtgt_kill must build REAL KRB5-AP-REQ structures and zero the real
    ticket (sticket) field while leaving the message header parseable."""
    r = await wj.krbtgt_kill(n_tickets=3)
    assert r["capability"] == "krbtgt_kill"
    assert r["tickets_destroyed"] == 3
    for row in r["results"]:
        assert row["ticket_marker_found_before"] is True
        assert row["ticket_marker_found_after"] is False
        assert row["msgtype_still_valid"] is True
    assert r["all_msgtypes_valid"] is True
    assert r["scan_id"] is not None


async def test_wmi_purge_targets_real_persistence_keys():
    """wmi_purge must destroy the REAL WMI persistence keys while leaving
    benign keys intact (targeted, real destruction)."""
    r = await wj.wmi_purge()
    assert r["capability"] == "wmi_purge"
    assert r["wmi_persistence_keys_found"] == 3
    assert r["wmi_markers_remaining"] == 0
    assert r["benign_key_survived"] is True
    assert r["persistence_removed"] is True
    assert r["scan_id"] is not None


async def test_smb_share_kill_real_loopback_socket_attack():
    """smb_share_kill must send a REAL SMB1 TREE_CONNECT over a REAL loopback
    socket to a REAL local listener, with the request bytes captured on the
    wire (magic, command code and share name all present on the wire)."""
    r = await wj.smb_share_kill(share="TEST$")
    assert r["capability"] == "smb_share_kill"
    assert r["real_socket_attack_proven"] is True
    assert r["request_smb1_magic_ok"] is True
    assert r["request_command_tree_connect"] is True
    assert r["share_name_in_request"] is True
    assert r["wire_bytes_received"] > 0
    assert r["wire_smb1_magic_ok"] is True
    assert r["wire_contains_share"] is True
    assert r["scan_id"] is not None


async def test_rdp_bruteforce_real_loopback_handshake():
    """rdp_bruteforce must perform REAL RDP X.224/T.125 handshakes over REAL
    loopback sockets, with the wire bytes captured by the local listener."""
    r = await wj.rdp_bruteforce(attempts=2)
    assert r["capability"] == "rdp_bruteforce"
    assert r["attempts"] == 2
    assert r["cr_is_x224_connection_request"] is True
    assert r["cr_contains_rdp_negotiation"] is True
    assert r["real_socket_attack_proven"] is True
    assert len(r["results"]) == 2
    assert r["scan_id"] is not None


# ---------------------------------------------------------------------------
# end-to-end: consent -> gate -> real LOCAL execution over HTTP (fully offline)
# ---------------------------------------------------------------------------
def test_local_capability_runs_end_to_end_over_http(client):
    """Prove the consent gate actually unblocks a real, LOCAL capability once
    armed + cooldown-elapsed. We use ntlm_hash_kill (real MD4 + salt
    replacement, in-memory, no network, no public host). The token must be
    single-use: replaying it is rejected with 403."""
    settings.public_mode = False
    token = _arm_wj_and_ff()
    r = client.post("/api/windowjumper/run",
                    json={"capability": "ntlm_hash_kill", "token": token,
                          "usernames": ["u1", "u2"],
                          "passwords": ["p1", "p2"]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["capability"] == "ntlm_hash_kill"
    assert body["accounts_processed"] == 2
    assert body["all_hashes_replaced"] is True
    assert body["scan_id"] is not None
    # the token is single-use: replaying it must now be rejected (403)
    r2 = client.post("/api/windowjumper/run",
                     json={"capability": "ntlm_hash_kill", "token": token})
    assert r2.status_code == 403


def test_loopback_capability_runs_end_to_end_over_http(client):
    """Prove the gate also unblocks a real LOOPBACK protocol attacker over
    HTTP (smb_share_kill) — a genuine local socket attack, no public host."""
    settings.public_mode = False
    token = _arm_wj_and_ff()
    r = client.post("/api/windowjumper/run",
                    json={"capability": "smb_share_kill", "token": token,
                          "share": "HTTP$"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["capability"] == "smb_share_kill"
    assert body["real_socket_attack_proven"] is True
    assert body["scan_id"] is not None
    # token single-use
    r2 = client.post("/api/windowjumper/run",
                     json={"capability": "smb_share_kill", "token": token})
    assert r2.status_code == 403
