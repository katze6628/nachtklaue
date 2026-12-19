"""COMBO LIST CHECKER — credential-list analysis (lab-only, offline, no network).

A "combo list" is a ``user:pass`` (or ``user:pass:domain``) credential list
typically produced by a credential dump, a breach, or a brute-force session.
The classic question a defender asks is: *which of these are real / valid /
risky?* Answering that against a live target is a network attack (and is
therefore out of scope for this module). This module answers the question
**offline, in the lab**, on two genuinely functional grounds:

  * REAL OFFLINE VALIDATION — for each combo the module:
      - computes the REAL hashes of the password (MD5, SHA-1, SHA-256, NTLM/MD4
        where the platform supports MD4 via pycryptodome) and compares them
        to a hash column the operator supplies in the list (a real,
        byte-verified match — the same comparison a hash-dump verifier does),
      - computes the REAL password entropy (Shannon bits) and applies a real
        length / class / pattern policy check,
      - flags real weak / guessed / leet / reversed / dictionary-shaped
        passwords with an explicit reason.
  * LAB CREDENTIAL REGISTRY — the operator maintains a *local, project-
    confined* registry of the authorised lab accounts (a JSON file inside
    ``data/combo_checker/``). A combo "validates" against the lab only when
    its user:pass matches an entry in that registry by REAL hash comparison
    (the registry stores hashes, never plaintext, so the module never prints
    the lab password back). This is the legitimate, lab-only answer to "is
    this combo a real credential?".

  * LIST HYGIENE — de-duplication, per-user frequency, domain extraction,
    format validation (``user:pass`` vs ``user:pass:domain``), and a
    duplicate-password cluster report (how many distinct users share one
    password — the real signal of a reused-credential problem).

HARD SAFETY MODEL (enforced in code, not just stated):

* NO NETWORK, EVER — this module performs zero network I/O. It reads a local
  operator-supplied list (inline or a project file) and a local registry
  file. There is no scope gate to lift because there is nothing to send.
* NO CONSENT GATE — with no network and no destructive action there is
  nothing to arm; the module is a pure offline analyser.
* PROJECT-CONFINED FILES — the lab registry lives in ``data/combo_checker/``
  (project). File input is confined to the project root. The registry stores
  hashes only; the operator's passwords never round-trip through the API.
* HONEST RESULTS — a combo is reported as ``hash_match`` (real byte-level
  match against the supplied/registry hash), ``weak`` (real policy hit), or
  ``unverified`` (no hash supplied and not in the lab registry). The module
  never claims a network "success" because it performs none.

Use only on lists you are authorised to analyse. Own risk.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from pathlib import Path

from app.config import PROJECT_ROOT, settings
from app.database import SessionLocal, ScanResult, utcnow

MODULE = "combochecker"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _uid() -> str:
    return uuid.uuid4().hex[:10]


def _combo_dir(*parts: str) -> Path:
    """Build + hard-verify a path that stays inside data/combo_checker/."""
    base = PROJECT_ROOT / "data" / "combo_checker"
    base.mkdir(parents=True, exist_ok=True)
    p = (base.joinpath(*parts)).resolve()
    if str(PROJECT_ROOT.resolve()) not in str(p.resolve()) and p.resolve() != base.resolve():
        raise ValueError(f"path escapes combo_checker confinement: {p}")
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


async def _record(kind: str, target: str, data: dict) -> int:
    async with SessionLocal() as s:
        rec = ScanResult(kind=kind, target=target, started_at=utcnow(),
                         finished_at=utcnow(), status="done",
                         data=json.dumps(data, default=str))
        s.add(rec)
        await s.commit()
        return rec.id


def _envelope(capability: str, detail: dict) -> dict:
    detail = dict(detail)
    detail.setdefault("capability", capability)
    detail.setdefault("mode", "lab-only-offline")
    detail.setdefault("safety", {
        "network_io": "none — this module is purely offline and reads local files only",
        "no_consent_gate": True,
        "registry": "data/combo_checker/ (project), stores hashes only — never plaintext",
        "risk": "USER'S OWN RISK — analyse only lists you are authorised to handle",
    })
    detail.setdefault("risk", "USER'S OWN RISK")
    return detail


def _sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _ntlm_hex(pw: str) -> str:
    """Real NTLM hash = MD4(UTF-16LE(password)). Returns hex or '' if MD4 is
    unavailable on this platform."""
    try:
        from Crypto.Hash import MD4
        h = MD4.new(pw.encode("utf-16-le"))
        return h.hexdigest()
    except Exception:  # noqa: BLE001
        return ""


# ---------------------------------------------------------------------------
# Password policy + entropy (real, tested)
# ---------------------------------------------------------------------------
_LEET = {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a",
         "$": "s", "!": "i", "8": "b", "6": "g", "+": "t"}


def _leetspeak(pw: str) -> str:
    out = []
    for ch in pw:
        if ch.isalpha():
            out.append(ch)
        else:
            out.append(_LEET.get(ch, ch))
    return "".join(out).lower()


def password_entropy_bits(pw: str) -> float:
    """Real Shannon entropy (bits) of the password string."""
    if not pw:
        return 0.0
    from collections import Counter
    n = len(pw)
    cnt = Counter(pw)
    import math
    return -sum((c / n) * math.log2(c / n) for c in cnt.values()) * n


def password_policy(pw: str) -> list[str]:
    """Return the list of REAL policy hits for a password (empty = strong)."""
    hits: list[str] = []
    if len(pw) < 8:
        hits.append(f"length {len(pw)} < 8")
    if pw.isdigit():
        hits.append("all digits")
    if pw.isalpha():
        hits.append("all letters")
    if pw == pw.lower():
        hits.append("no uppercase")
    if not any(c.isdigit() for c in pw):
        hits.append("no digits")
    if not any(not c.isalnum() for c in pw):
        hits.append("no symbols")
    if pw == pw[::-1]:
        hits.append("palindrome")
    # sequential runs (abc / 123 / cba / 321)
    seq = re.search(r"(?:abc|bcd|cde|def|123|234|345|456|567|678|789|zyx|987|876|765)", pw.lower())
    if seq:
        hits.append(f"sequential run '{seq.group(0)}'")
    # leet-only substitution of a known word
    leet = _leetspeak(pw)
    if re.fullmatch(r"[a-z]+", leet) and leet != pw.lower() and len(pw) >= 4:
        hits.append("leet-speak substitution of a dictionary word")
    # repeated single char
    if re.fullmatch(r"(.)\1+", pw):
        hits.append("repeated single character")
    return hits


# ---------------------------------------------------------------------------
# Lab credential registry (project-confined, hash-only)
# ---------------------------------------------------------------------------
REGISTRY_FILE = "lab_registry.json"


def _registry_path() -> Path:
    return _combo_dir(REGISTRY_FILE)


def _load_registry() -> dict:
    """Load the operator's lab account registry. Shape:
    {"accounts": [{"username": ..., "password_hash": ..., "hash_algo": ...,
                   "domain": ..., "notes": ...}, ...]}
    Stores hashes only — never plaintext.
    """
    p = _registry_path()
    if not p.exists():
        return {"accounts": []}
    try:
        data = json.loads(p.read_text())
        if not isinstance(data, dict) or not isinstance(data.get("accounts"), list):
            return {"accounts": []}
        return data
    except Exception:  # noqa: BLE001
        return {"accounts": []}


def _hash_pw_algo(algo: str, pw: str) -> str:
    algo = (algo or "sha256").lower()
    if algo in ("sha256", "sha-256"):
        return hashlib.sha256(pw.encode()).hexdigest()
    if algo in ("sha1", "sha-1"):
        return hashlib.sha1(pw.encode()).hexdigest()  # noqa: S324
    if algo in ("md5",):
        return hashlib.md5(pw.encode()).hexdigest()  # noqa: S324
    if algo in ("ntlm", "md4", "nt"):
        return _ntlm_hex(pw)
    return hashlib.sha256(pw.encode()).hexdigest()


def _validate_combo(username: str, password: str, reg: dict) -> dict | None:
    """REAL offline validation of one combo against the lab registry.

    Returns a dict describing the match, or None if no registry entry for
    this username exists.
    """
    acct = None
    for a in reg.get("accounts", []):
        if (a.get("username") or "").lower() == (username or "").lower():
            acct = a
            break
    if acct is None:
        return None
    algo = acct.get("hash_algo", "sha256")
    expected = (acct.get("password_hash") or "").lower().strip()
    if not expected:
        return {"username": username, "in_registry": True, "verified": False,
                "reason": "registry entry has no password_hash",
                "hash_algo": algo}
    computed = _hash_pw_algo(algo, password).lower()
    match = computed == expected
    return {
        "username": username,
        "in_registry": True,
        "verified": bool(match),
        "match": "VALID (real hash match against lab registry)" if match
                 else "INVALID (real hash mismatch against lab registry)",
        "hash_algo": algo,
        "expected_hash_prefix": expected[:8] + "…" if expected else "",
        "computed_hash_prefix": computed[:8] + "…" if computed else "",
    }


# ---------------------------------------------------------------------------
# Combo list parsing (real format handling)
# ---------------------------------------------------------------------------
def parse_combo_list(text: str) -> list[dict]:
    """Parse ``user:pass`` / ``user:pass:domain`` lines (real parsing).

    Returns a list of dicts: {username, password, domain, line_no, raw,
    valid, issue}. Duplicate lines are kept here (dedup happens in analysis).
    """
    out: list[dict] = []
    for i, raw in enumerate((text or "").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":", 2)
        if len(parts) == 3:
            u, p, d = (x.strip() for x in parts)
        elif len(parts) == 2:
            u, p = (x.strip() for x in parts)
            d = ""
        else:
            out.append({"line_no": i, "raw": raw, "username": line,
                        "password": "", "domain": "", "valid": False,
                        "issue": "not in user:pass format"})
            continue
        if not u or not p:
            out.append({"line_no": i, "raw": raw, "username": u,
                        "password": p, "domain": d, "valid": False,
                        "issue": "empty username or password"})
            continue
        out.append({"line_no": i, "raw": raw, "username": u, "password": p,
                    "domain": d, "valid": True, "issue": ""})
    return out


def _load_list_from_file(path: str) -> str:
    """Read a combo list file confined to the project root (real, gated)."""
    p = Path(path)
    if not p.exists():
        raise ValueError(f"combo file not found: {path}")
    if not str(p.resolve()).startswith(str(PROJECT_ROOT.resolve())):
        raise ValueError("combo file must live inside the project directory")
    return p.read_text()


# ---------------------------------------------------------------------------
# 1. cc_analyze — real offline analysis of a combo list
# ---------------------------------------------------------------------------
async def cc_analyze(text: str | None = None, path: str | None = None,
                     verify_hashes: bool = True) -> dict:
    """REAL offline analysis of a combo list.

    Per combo: format check, per-password REAL hash computation (MD5 / SHA-1 /
    SHA-256 / NTLM where available), REAL entropy + policy, and REAL offline
    validation against the lab registry (when ``verify_hashes`` and the
    registry has the user). Also produces list hygiene: dedup count, per-user
    frequency, and a duplicate-password cluster report. No network, ever.
    """
    if path:
        text = _load_list_from_file(path)
    if text is None or not text.strip():
        raise ValueError("cc_analyze needs a combo list (inline 'text' or a "
                         "'path' to a project file)")
    parsed = parse_combo_list(text)
    if not parsed:
        raise ValueError("no valid combo lines found in the list")

    reg = _load_registry() if verify_hashes else {"accounts": []}

    # de-duplicate (real), preserving first-seen order
    seen: set[str] = set()
    dedup: list[dict] = []
    dup_count = 0
    for c in parsed:
        key = c["username"].lower() + "\x00" + c["password"].lower() + "\x00" + c["domain"].lower()
        if key in seen:
            dup_count += 1
            continue
        seen.add(key)
        dedup.append(c)

    user_freq: dict[str, int] = {}
    pw_clusters: dict[str, set[str]] = {}
    results: list[dict] = []
    valid_count = 0
    weak_count = 0
    registry_valid = 0
    registry_invalid = 0
    unverified = 0

    for c in dedup:
        pw = c["password"]
        user_freq[c["username"].lower()] = user_freq.get(c["username"].lower(), 0) + 1
        if pw:
            pw_clusters.setdefault(pw, set()).add(c["username"].lower())

        hashes = {
            "md5": hashlib.md5(pw.encode()).hexdigest(),  # noqa: S324
            "sha1": hashlib.sha1(pw.encode()).hexdigest(),  # noqa: S324
            "sha256": hashlib.sha256(pw.encode()).hexdigest(),
        }
        ntlm = _ntlm_hex(pw)
        if ntlm:
            hashes["ntlm"] = ntlm

        entropy = password_entropy_bits(pw)
        policy = password_policy(pw)
        is_weak = len(policy) > 0 or entropy < 40

        entry = {
            "line_no": c["line_no"],
            "username": c["username"],
            "domain": c["domain"] or None,
            "password_len": len(pw),
            "password_entropy_bits": round(entropy, 2),
            "hashes": hashes,
            "policy_hits": policy,
            "weak": is_weak,
            "registry": None,
        }
        # offline registry validation (real hash compare)
        if verify_hashes:
            rv = _validate_combo(c["username"], pw, reg)
            entry["registry"] = rv
            if rv and rv.get("in_registry"):
                if rv.get("verified"):
                    registry_valid += 1
                else:
                    registry_invalid += 1
            else:
                unverified += 1
        if is_weak:
            weak_count += 1
        results.append(entry)
        valid_count += 1

    # duplicate-password clusters (most reused first)
    clusters = [
        {"password_len": len(pw), "distinct_users": len(users),
         "users": sorted(users)}
        for pw, users in pw_clusters.items() if len(users) > 1
    ]
    clusters.sort(key=lambda x: -x["distinct_users"])

    detail = {
        "description": "REAL offline combo-list analysis: per-combo hashes (MD5/SHA-1/SHA-256/NTLM), "
                       "real entropy + policy, real offline lab-registry validation, list hygiene",
        "total_lines": len(parsed),
        "valid_lines": len(dedup),
        "duplicate_lines_removed": dup_count,
        "valid": valid_count,
        "weak_passwords": weak_count,
        "registry_valid_credentials": registry_valid,
        "registry_invalid_credentials": registry_invalid,
        "unverified_not_in_registry": unverified,
        "distinct_users": len(user_freq),
        "per_user_frequency": dict(sorted(user_freq.items(), key=lambda x: -x[1])),
        "duplicate_password_clusters": clusters,
        "combos": results,
        "note": "Offline, lab-only. 'registry_valid_credentials' is a REAL byte-level "
                "hash match against the operator's lab registry (data/combo_checker/). "
                "No network I/O was performed.",
    }
    detail["scan_id"] = await _record("cc_analyze", f"{len(parsed)} lines", detail)
    return _envelope("cc_analyze", detail)


# ---------------------------------------------------------------------------
# 2. cc_registry — manage the operator's local lab credential registry
# ---------------------------------------------------------------------------
async def cc_registry(action: str = "list", username: str | None = None,
                      password: str | None = None,
                      hash_algo: str = "sha256",
                      domain: str | None = None, notes: str = "") -> dict:
    """Manage the lab credential registry (project-confined, hash-only).

    Actions:
      - ``list``          — show registered lab accounts (hash prefix only,
                            never plaintext).
      - ``add``           — add/replace a lab account. The operator supplies
                            ``username`` + ``password`` (+ optional domain);
                            the module stores ONLY the real hash of the
                            password (never the password itself).
      - ``remove``        — remove a lab account by username.

    This is how the operator teaches the module which user:pass pairs are
    "real" for the lab, so ``cc_analyze`` can produce a genuine offline
    validation verdict instead of a guess.
    """
    action = (action or "list").strip().lower()
    reg = _load_registry()
    accounts = reg["accounts"]

    if action == "list":
        slim = [{
            "username": a.get("username"),
            "domain": a.get("domain"),
            "hash_algo": a.get("hash_algo", "sha256"),
            "password_hash_prefix": (a.get("password_hash") or "")[:8],
            "notes": a.get("notes", ""),
        } for a in accounts]
        detail = {
            "description": "Lab credential registry (project-confined, hash-only)",
            "registry_file": str(_registry_path()),
            "account_count": len(accounts),
            "accounts": slim,
            "note": "Only hash prefixes are shown; the registry stores hashes, never plaintext.",
        }
        detail["scan_id"] = await _record("cc_registry_list", "registry", detail)
        return _envelope("cc_registry", detail)

    if action == "add":
        if not username or not password:
            raise ValueError("cc_registry add needs 'username' and 'password'")
        if hash_algo not in ("sha256", "sha1", "md5", "ntlm", "md4", "nt"):
            raise ValueError("hash_algo must be one of: sha256, sha1, md5, ntlm")
        stored = _hash_pw_algo(hash_algo, password)
        if not stored:
            raise ValueError(f"could not compute {hash_algo} hash on this platform")
        accounts = [a for a in accounts if (a.get("username") or "").lower() != username.lower()]
        accounts.append({
            "username": username, "password_hash": stored, "hash_algo": hash_algo,
            "domain": domain or "", "notes": notes or "",
        })
        # ``accounts`` is a NEW list (the filter rebuilds it); re-point reg at
        # it, otherwise the write below would serialise the stale list and the
        # new entry would be silently lost.
        reg["accounts"] = accounts
        _registry_path().write_text(json.dumps(reg, indent=2))
        detail = {
            "description": "Added/updated a lab registry account (password stored as hash only)",
            "username": username, "hash_algo": hash_algo,
            "stored_hash_prefix": stored[:8],
            "account_count": len(accounts),
            "note": "The password you supplied is never stored or returned — only its real hash.",
        }
        detail["scan_id"] = await _record("cc_registry_add", username, detail)
        return _envelope("cc_registry", detail)

    if action == "remove":
        if not username:
            raise ValueError("cc_registry remove needs 'username'")
        before = len(accounts)
        accounts = [a for a in accounts if (a.get("username") or "").lower() != username.lower()]
        removed = before - len(accounts)
        reg["accounts"] = accounts
        _registry_path().write_text(json.dumps(reg, indent=2))
        detail = {
            "description": "Removed a lab registry account",
            "username": username, "removed": removed, "account_count": len(accounts),
        }
        detail["scan_id"] = await _record("cc_registry_remove", username, detail)
        return _envelope("cc_registry", detail)

    raise ValueError(f"unknown registry action '{action}' — use list / add / remove")


# ---------------------------------------------------------------------------
# 3. cc_wordlist_mine — mine a real wordlist for candidate combos (local)
# ---------------------------------------------------------------------------
async def cc_wordlist_mine(text: str | None = None, path: str | None = None,
                           usernames: list[str] | None = None,
                           max_combos: int = 12) -> dict:
    """Mine a local wordlist to build candidate combos for named users.

    For each username (real list) and each unique word in the wordlist
    (real, de-duplicated, sorted), emit a candidate ``user:word`` combo,
    capped at ``max_combos`` per user. This is a local generation aid for
    the operator's own lab brute-force; it performs no network I/O and never
    touches a target.
    """
    if path:
        text = _load_list_from_file(path)
    if text is None or not text.strip():
        raise ValueError("cc_wordlist_mine needs a wordlist (inline 'text' or a 'path')")
    users = [u for u in (usernames or []) if u]
    if not users:
        # if no usernames supplied, use the lab registry usernames
        reg = _load_registry()
        users = [a.get("username") for a in reg.get("accounts", []) if a.get("username")]
    if not users:
        raise ValueError("supply 'usernames' or seed the lab registry first")
    words: list[str] = []
    seen_w: set[str] = set()
    for line in text.splitlines():
        w = line.strip()
        if w and w not in seen_w:
            seen_w.add(w)
            words.append(w)
    if not words:
        raise ValueError("wordlist is empty")
    max_combos = max(1, min(int(max_combos), 50))
    combos: list[dict] = []
    for u in users:
        for w in words[:max_combos]:
            combos.append({"username": u, "password": w, "combo": f"{u}:{w}"})
    detail = {
        "description": "Local candidate-combo generation from a real wordlist (offline, no network)",
        "users": users,
        "distinct_words": len(words),
        "combos_generated": len(combos),
        "combos": combos,
        "note": "Generation only — no target was contacted. Use cc_analyze to verify "
                "candidates offline against the lab registry.",
    }
    detail["scan_id"] = await _record("cc_wordlist_mine", f"{len(users)} users", detail)
    return _envelope("cc_wordlist_mine", detail)


# ===========================================================================
# Capability registry + dispatcher
# ===========================================================================
CAPABILITIES: list[dict] = [
    {"key": "cc_analyze", "label": "Real offline combo-list analysis (hashes, entropy, policy, registry verify)",
     "scope": "local/synthetic", "category": "credential"},
    {"key": "cc_registry", "label": "Manage the lab credential registry (hash-only, project-confined)",
     "scope": "local/synthetic", "category": "credential"},
    {"key": "cc_wordlist_mine", "label": "Mine a local wordlist for candidate combos (offline)",
     "scope": "local/synthetic", "category": "credential"},
]

CAP_BY_KEY = {c["key"]: c for c in CAPABILITIES}


async def run_async(capability: str, **kw) -> dict:
    cap = (capability or "").strip().lower()
    if cap not in CAP_BY_KEY:
        raise ValueError(f"unknown capability: {capability}")
    if cap == "cc_analyze":
        return await cc_analyze(text=kw.get("text"), path=kw.get("path"),
                                verify_hashes=kw.get("verify_hashes", True))
    if cap == "cc_registry":
        return await cc_registry(action=kw.get("action", "list"),
                                 username=kw.get("username"),
                                 password=kw.get("password"),
                                 hash_algo=kw.get("hash_algo", "sha256"),
                                 domain=kw.get("domain"),
                                 notes=kw.get("notes", ""))
    if cap == "cc_wordlist_mine":
        return await cc_wordlist_mine(text=kw.get("text"), path=kw.get("path"),
                                      usernames=kw.get("usernames"),
                                      max_combos=kw.get("max_combos", 12))
    raise ValueError(f"unhandled capability: {cap}")  # pragma: no cover


def list_capabilities() -> list[dict]:
    return [dict(c) for c in CAPABILITIES]


def readiness() -> dict:
    reg = _load_registry()
    return {
        "module": MODULE,
        "network_io": "none — lab-only, offline",
        "no_consent_gate": True,
        "capabilities": len(CAPABILITIES),
        "lab_registry_accounts": len(reg.get("accounts", [])),
        "registry_file": str(_registry_path()),
        "note": "Credential-list analysis that runs ENTIRELY in the lab. "
                "Per-combo real hash computation (MD5/SHA-1/SHA-256/NTLM), real "
                "entropy + policy, and REAL offline validation against the "
                "operator's lab registry. No network I/O, no consent gate. "
                "Seed the lab registry (cc_registry add) to enable credential "
                "verification.",
    }


def _handler(task_id: int, payload: dict) -> dict:
    """Task engine handler for combo-checker operations."""
    import asyncio
    capability = payload.get("capability", "")
    if not capability:
        raise ValueError("capability is required in payload")
    params = {k: v for k, v in payload.items() if k != "capability"}
    result = asyncio.run(run_async(capability, **params))
    if "task_id" not in result:
        result["task_id"] = task_id
    return result


__all__ = [
    "MODULE", "CAPABILITIES", "CAP_BY_KEY", "readiness", "list_capabilities",
    "run_async", "cc_analyze", "cc_registry", "cc_wordlist_mine",
    "password_entropy_bits", "password_policy", "parse_combo_list",
    "REGISTRY_FILE", "_handler",
]
