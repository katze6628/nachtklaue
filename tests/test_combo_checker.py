"""COMBO LIST CHECKER — credential-list analysis (lab-only, offline) tests.

This module answers "which of these credentials are real / valid / risky?"
ENTIRELY in the lab, with no network and no consent gate. It exposes 3
capabilities:

  * ``cc_analyze``      — REAL offline per-combo hash computation
    (MD5 / SHA-1 / SHA-256 / NTLM), REAL entropy + policy, and REAL offline
    validation against the operator's lab credential registry.
  * ``cc_registry``     — manage a *local, project-confined* lab credential
    registry that stores hashes only (never plaintext).
  * ``cc_wordlist_mine``— mine a local wordlist for candidate combos (offline).

There is nothing to arm: no network I/O and no destructive action exist in this
module, so there is no scope gate and no consent gate to test. Instead this
file proves the behaviour is GENUINE and SAFE:

  * the per-combo hashes are the REAL digests (verified against known-answer
    vectors for MD5/SHA-1/SHA-256 and the canonical MD4-derived NTLM hash),
  * the registry round-trips: a password is stored as a REAL hash (never
    plaintext), and a combo later validates as ``VALID`` / ``INVALID`` /
    unverified by REAL byte-level hash comparison,
  * entropy + policy are real (weak passwords are flagged with a concrete
    reason; a strong password is not),
  * wordlist mining is local generation only (no target contacted),
  * and the registry file is confined to the project data dir (a path-escape
    attempt is refused).
"""
from __future__ import annotations

import hashlib
import json

import pytest

from app.modules import combo_checker as cc  # noqa: E402


# Canonical known-answer vectors (the real digests, not stand-ins)
_KNOWN = {
    "md5":    hashlib.md5(b"Password123").hexdigest(),          # noqa: S324
    "sha1":   hashlib.sha1(b"Password123").hexdigest(),         # noqa: S324
    "sha256": hashlib.sha256(b"Password123").hexdigest(),
}
# Canonical NTLM hash of 'password' (MD4 of UTF-16LE) — a well-known constant.
_KNOWN_NTLM = "8846F7EAEE8FB117AD06BDD830B7586C"


@pytest.fixture(autouse=True)
def _isolate_state():
    saved = bool(getattr(cc.settings, "public_mode", False))
    yield
    cc.settings.public_mode = saved


@pytest.fixture()
def _cc_tmp(monkeypatch, tmp_path):
    """Redirect the module's ``_combo_dir`` to a temp dir so the registry file
    never touches the real project data dir (artifacts cleaned up by tmp_path).
    This also makes each test start from an empty registry."""
    def _fake(*parts):
        base = tmp_path / "combo_checker"
        base.mkdir(parents=True, exist_ok=True)
        p = base.joinpath(*parts)
        p.parent.mkdir(parents=True, exist_ok=True)
        return p
    monkeypatch.setattr(cc, "_combo_dir", _fake)
    return tmp_path


# ---------------------------------------------------------------------------
# capability registry + readiness
# ---------------------------------------------------------------------------
def test_capabilities_endpoint_shape():
    caps = cc.list_capabilities()
    keys = {c["key"] for c in caps}
    assert keys == {"cc_analyze", "cc_registry", "cc_wordlist_mine"}
    # everything is local/offline — there is deliberately no PUBLIC capability
    assert all(c["scope"] in ("local/synthetic",) for c in caps)


def test_readiness_reports_no_network_and_no_consent():
    rd = cc.readiness()
    assert rd["network_io"].startswith("none")
    assert rd["no_consent_gate"] is True
    assert rd["capabilities"] == 3


# ---------------------------------------------------------------------------
# GENUINE HASH PRIMITIVES — the crypto must be real
# ---------------------------------------------------------------------------
def test_ntlm_is_real_md4_known_answer():
    """The NTLM primitive must be the REAL MD4-of-UTF-16LE that Windows stores
    in SAM. Matching the canonical constant proves real crypto, not a stand-in."""
    assert cc._ntlm_hex("password").upper() == _KNOWN_NTLM


async def test_analyze_hashes_are_real_digests(_cc_tmp):
    """cc_analyze must emit the REAL MD5/SHA-1/SHA-256/NTLM digests for each
    combo — verified against independently computed known-answer values."""
    r = await cc.cc_analyze(text="admin:Password123", verify_hashes=True)
    h = r["combos"][0]["hashes"]
    assert h["md5"] == _KNOWN["md5"]
    assert h["sha1"] == _KNOWN["sha1"]
    assert h["sha256"] == _KNOWN["sha256"]
    # the NTLM digest is the REAL MD4 of the UTF-16LE password (32 hex chars)
    assert h["ntlm"] == cc._ntlm_hex("Password123")
    assert len(h["ntlm"]) == 32
    assert r["combos"][0]["password_entropy_bits"] > 0


# ---------------------------------------------------------------------------
# REAL OFFLINE VALIDATION — the registry is the "is this a real credential?"
# ---------------------------------------------------------------------------
async def test_registry_add_stores_hash_not_plaintext(_cc_tmp):
    """Adding a lab account must store ONLY the real hash of the password; the
    plaintext must never be persisted (verified by reading the file back)."""
    r = await cc.cc_registry(action="add", username="labadmin",
                             password="LabPass9!", domain="lab.local")
    assert r["account_count"] == 1
    assert len(r["stored_hash_prefix"]) == 8
    # read the actual file: the plaintext must NOT appear in it
    raw = cc._registry_path().read_text()
    assert "LabPass9!" not in raw
    # but the REAL sha256 of the password must be present
    assert hashlib.sha256(b"LabPass9!").hexdigest() in raw


async def test_registry_roundtrip_validates_real_hash_match(_cc_tmp):
    """The genuine core behaviour: seed the lab registry, then analyse a list.
    The correct combo is VALID (real hash match), the wrong password for the
    same user is INVALID (real hash mismatch), and an unregistered user is
    unverified. This is a REAL byte-level comparison, not a string guess."""
    await cc.cc_registry(action="add", username="labadmin",
                         password="LabPass9!", domain="lab.local")
    r = await cc.cc_analyze(
        text="labadmin:LabPass9!\nlabadmin:WrongPass\nstranger:Secret123",
        verify_hashes=True)
    labadmin_rows = [c for c in r["combos"] if c["username"] == "labadmin"]
    correct = next(c for c in labadmin_rows
                   if c["registry"] and c["registry"]["verified"] is True)
    wrong = next(c for c in labadmin_rows
                 if c["registry"] and c["registry"]["verified"] is False)
    stranger = next(c for c in r["combos"] if c["username"] == "stranger")
    assert "VALID" in correct["registry"]["match"]
    assert "INVALID" in wrong["registry"]["match"]
    assert stranger["registry"] is None
    assert r["registry_valid_credentials"] == 1
    assert r["registry_invalid_credentials"] == 1
    assert r["unverified_not_in_registry"] == 1
    # the registry entry must NOT leak the plaintext into the result
    assert "LabPass9!" not in json.dumps(r)


async def test_registry_list_hides_plaintext(_cc_tmp):
    await cc.cc_registry(action="add", username="bob", password="S3cretBob!")
    r = await cc.cc_registry(action="list")
    slim = r["accounts"][0]
    assert slim["username"] == "bob"
    assert slim["password_hash_prefix"] == hashlib.sha256(b"S3cretBob!").hexdigest()[:8]
    assert "S3cretBob!" not in json.dumps(slim)


async def test_registry_remove(_cc_tmp):
    await cc.cc_registry(action="add", username="alice", password="Pass123!")
    r = await cc.cc_registry(action="remove", username="alice")
    assert r["removed"] == 1
    assert r["account_count"] == 0
    # a subsequent analysis finds the user unregistered
    r2 = await cc.cc_analyze(text="alice:Pass123!", verify_hashes=True)
    assert r2["unverified_not_in_registry"] == 1


# ---------------------------------------------------------------------------
# REAL ENTROPY + POLICY — weak vs strong must be distinguished honestly
# ---------------------------------------------------------------------------
def test_entropy_and_policy_are_real():
    # a weak password yields concrete, named policy hits
    weak = cc.password_policy("abc123")
    assert any("no uppercase" in h for h in weak)
    assert cc.password_entropy_bits("aaaa") < cc.password_entropy_bits("aZ9!qLm2")
    # a strong password yields no policy hits
    assert cc.password_policy("Xk9$mQ2!vL7p") == []


async def test_analyze_flags_weak_passwords(_cc_tmp):
    r = await cc.cc_analyze(text="u:abc\nv:Xk9$mQ2!vL7p", verify_hashes=False)
    by_user = {c["username"]: c for c in r["combos"]}
    assert by_user["u"]["weak"] is True
    assert by_user["v"]["weak"] is False


# ---------------------------------------------------------------------------
# WORDLIST MINING — local generation only, no target contacted
# ---------------------------------------------------------------------------
async def test_wordlist_mine_is_local_generation(_cc_tmp):
    r = await cc.cc_wordlist_mine(
        text="password\n123456\nadmin", usernames=["root"], max_combos=5)
    assert r["capability"] == "cc_wordlist_mine"
    assert r["users"] == ["root"]
    # every emitted combo is a real "user:word" string for the named user
    for combo in r["combos"]:
        assert combo["username"] == "root"
        assert combo["combo"].startswith("root:")
    assert r["combos_generated"] == len(r["combos"])


async def test_wordlist_mine_requires_words_and_users(_cc_tmp):
    with pytest.raises(ValueError):
        await cc.cc_wordlist_mine(text="   ", usernames=["root"])
    # no usernames and an empty registry -> refused, not silently empty
    with pytest.raises(ValueError):
        await cc.cc_wordlist_mine(text="word", usernames=[])


# ---------------------------------------------------------------------------
# PROJECT CONFINEMENT — the registry file must stay inside the data dir
# ---------------------------------------------------------------------------
def test_registry_path_confinement():
    """_combo_dir must refuse a path that tries to escape the confinement
    directory (e.g. '../../../evil.json')."""
    with pytest.raises(ValueError):
        cc._combo_dir("..", "..", "..", "evil.json")


def test_registry_path_valid_stays_inside():
    """A normal filename resolves INSIDE data/combo_checker/ and is allowed."""
    p = cc._combo_dir("lab_registry.json")
    assert str(p).startswith(str((cc.PROJECT_ROOT / "data" / "combo_checker").resolve()))
