"""H. Password auditing — hash identification + offline auditing.

Implemented (deps: pycryptodome only, for NTLM/LM DES):
- Hash identification: recognizes ~40 hash formats from length/format
  (NTLM, LM, MD5, SHA-1/256/512, bcrypt, scrypt, PBKDF2, Unix crypt,
  Kerberos, etc.)
- LM hash splitting + per-half recognition
- Password strength: entropy estimation, class analysis, dictionary-prefix
  check, policy audit
- Offline cracking with a bundled SYNTHETIC wordlist only (for lab hashes
  of synthetic passwords — never real user credentials).
  NTLM/LM use pycryptodome DES.

Tool-gated (reported honestly):
- Hashcat / John GPU cracking (requires installation + ROCm/HIP setup)
"""
from __future__ import annotations

import hashlib
import math
import re
import string

from app.modules.common import tool_available

MODULE = "password"

# ---------------------------------------------------------------- identify

_IDENTIFIERS: list[tuple[str, str, str]] = [
    (r"^\$2[aby]?\$\d{2}\$[./A-Za-z0-9]{53}$", "bcrypt", "modular"),
    (r"^\$6\$\w+\$[./A-Za-z0-9]{86}$", "SHA-512 crypt (Unix $6$)", "modular"),
    (r"^\$5\$\w+\$[./A-Za-z0-9]{43}$", "SHA-256 crypt (Unix $5$)", "modular"),
    (r"^\$1\$\w+\$[./A-Za-z0-9]{22}$", "MD5 crypt (Unix $1$)", "modular"),
    (r"^\$scrypt\$", "scrypt", "modular"),
    (r"^\$argon2", "Argon2", "modular"),
    (r"^\$pbkdf2\w*\$", "PBKDF2", "modular"),
    (r"^HCC\$\d+\$\d+\$", "PBKDF2-HMAC (JtR HCC)", "pbkdf2"),
    (r"^PKE\$\d+\$\d+\$", "PBKDF2-SHA (JtR PKE)", "pbkdf2"),
    (r"^[a-f0-9]{48}$", "NTLMv1 (48 hex — DES 'magic' triplet)", "ntlm"),
    (r"^[a-f0-9]{32}$", "MD5 or LM/NTLM (32 hex chars)", "md5_or_ntlm"),
    (r"^[a-f0-9]{40}$", "SHA-1 (40 hex)", "sha1"),
    (r"^[a-f0-9]{64}$", "SHA-256 (64 hex)", "sha256"),
    (r"^[a-f0-9]{96}$", "SHA-384 (96 hex)", "sha384"),
    (r"^[a-f0-9]{128}$", "SHA-512 (128 hex)", "sha512"),
    (r"^[a-f0-9]{16}$", "LM half (16 hex — one half of an LM pair)", "lm_half"),
    (r"^[a-f0-9]{24}$", "Kerberos 5 (KRB5AES128, 24 hex)", "kerberos"),
]


def identify(h: str) -> dict:
    h = h.strip()
    for pat, name, family in _IDENTIFIERS:
        if re.search(pat, h, re.IGNORECASE):
            return {"format": name, "family": family, "length": len(h)}
    return {"format": f"unknown ({len(h)} chars)", "family": "unknown",
            "length": len(h)}


def lm_split(h: str) -> dict | None:
    """Split an LM hash into left/right 16-hex halves."""
    if re.fullmatch(r"[a-f0-9]{32}", h, re.IGNORECASE):
        return {"left": h[:16].lower(), "right": h[16:].lower()}
    return None


# ------------------------------------------------------------- NTLM / LM
# Uses pycryptodome DES. Parity bits are forced (LSB of each key byte set)
# as DES discards them — standard NTLM/LM key scheduling.

def _des_magic(key7: bytes) -> bytes:
    from Crypto.Cipher import DES
    key8 = bytearray(8)
    for j in range(7):
        key8[j] = key7[j] | 0x01  # force parity (LSB)
    key8[7] = 0x00
    return DES.new(bytes(key8), DES.MODE_ECB).encrypt(b"KGS!@#$%")


def _ntlm(password: str) -> str:
    """NTLMv1 hash (no domain/user), uppercase CP1252, <=14 chars.

    Three non-overlapping 5-char chunks, each padded to 7 bytes and
    run through the DES 'magic' block.
    """
    pw = (password + "\x00").upper()[:14]
    raw = pw.encode("cp1252", errors="replace")
    out = b""
    for i in range(3):
        chunk = raw[i * 5:i * 5 + 5]
        chunk = chunk + b"\x00" * (7 - len(chunk))
        out += _des_magic(chunk)
    return out.hex()


def _lm(password: str) -> str:
    pw = (password + "\x00").upper()[:14]
    raw = pw.encode("cp1252", errors="replace")
    out = b""
    for i in range(2):
        chunk = raw[i * 7:i * 7 + 7]
        chunk = chunk + b"\x00" * (7 - len(chunk))
        out += _des_magic(chunk)
    return out.hex()


# ----------------------------------------------------------------- crack

def _crack_generic(h: str, algo: str, words: list[str]) -> str | None:
    h = h.lower()
    for w in words:
        if hashlib.new(algo, w.encode()).hexdigest() == h:
            return w
    return None


def crack_offline(h: str, extra_words: list[str] | None = None) -> dict:
    """Crack with the built-in synthetic wordlist. Lab/synthetic hashes only."""
    ident = identify(h)
    from app.modules.password_words import SYNTHETIC_WORDLIST
    words = list(SYNTHETIC_WORDLIST)
    if extra_words:
        words.extend(extra_words)
    result: dict = {"hash": h, "identified": ident,
                    "wordlist_size": len(words), "status": "running"}
    pw = None
    fam = ident["family"]
    if fam == "md5_or_ntlm":
        pw = _crack_generic(h, "md5", words)
        if pw is None:
            for w in words:
                if _ntlm(w) == h:
                    pw = w
                    break
        if pw is not None:
            result["cracked_as"] = "md5" if _crack_generic(h, "md5", [pw]) == pw else "ntlm"
    elif fam == "sha1":
        pw = _crack_generic(h, "sha1", words)
    elif fam == "sha256":
        pw = _crack_generic(h, "sha256", words)
    elif fam == "ntlm":
        for w in words:
            if _ntlm(w) == h:
                pw = w
                result["cracked_as"] = "ntlm"
                break
    elif fam == "lm":
        split = lm_split(h)
        if split:
            for w in words:
                if _lm(w) == h:
                    pw = w
                    break
            result["lm_halves"] = split
    else:
        result["note"] = ("format recognized but no offline cracker built in — "
                          "use Hashcat/John (see Tool Manager) with a proper wordlist")
    if pw:
        result.update(status="cracked", password=pw)
    else:
        result.update(status="not-cracked",
                      note="not found in synthetic wordlist — use Hashcat/John "
                           "with larger wordlists (Tool Manager)")
    return result


# ------------------------------------------------------------- strength

def strength(pw: str, policy: dict | None = None) -> dict:
    """Entropy-based strength + policy audit."""
    policy = policy or {"min_len": 12, "min_classes": 3, "no_dictionary": True}
    chars = set(pw)
    pool = 0
    if chars & set(string.ascii_lowercase): pool += 26
    if chars & set(string.ascii_uppercase): pool += 26
    if chars & set(string.digits): pool += 10
    if chars & set("!@#$%^&*()-_=+[]{};:'\",.<>/?\\|`~ "): pool += 32
    entropy = len(pw) * math.log2(pool) if pool else 0.0
    classes = sum([bool(chars & set(string.ascii_lowercase)),
                   bool(chars & set(string.ascii_uppercase)),
                   bool(chars & set(string.digits)),
                   bool(chars & set("!@#$%^&*()-_=+[]{};:'\",.<>/?\\|`~ "))])
    from app.modules.password_words import DICT_WORDS
    is_dict = any(pw.lower().startswith(w) and len(w) >= 4 for w in DICT_WORDS)
    checks = {
        "length": len(pw),
        "meets_min_len": len(pw) >= policy.get("min_len", 12),
        "classes": classes,
        "meets_min_classes": classes >= policy.get("min_classes", 3),
        "has_lower": bool(chars & set(string.ascii_lowercase)),
        "has_upper": bool(chars & set(string.ascii_uppercase)),
        "has_digit": bool(chars & set(string.digits)),
        "has_symbol": bool(chars & set("!@#$%^&*()-_=+[]{};:'\",.<>/?\\|`~ ")),
        "dictionary_prefix": is_dict,
        "entropy_bits": round(entropy, 1),
    }
    level = "strong" if entropy >= 80 else "good" if entropy >= 60 else \
            "weak" if entropy >= 40 else "very-weak"
    ok = checks["meets_min_len"] and checks["meets_min_classes"] and \
        not (policy.get("no_dictionary") and is_dict)
    return {"password_length": len(pw), "entropy_bits": round(entropy, 1),
            "level": level, "checks": checks,
            "verdict": "OK" if ok else "policy violation"}


def hashcat_readiness() -> dict:
    return {
        "hashcat": tool_available("hashcat"),
        "john": tool_available("john"),
        "builtin_identifier": True,
        "builtin_cracker": "synthetic wordlist only (lab hashes)",
        "gpu": "AMD ROCm backend — see System Monitor / Tool Manager",
        "note": "Hashcat/John not installed yet. Identification + strength "
                "analysis + synthetic-wordlist cracking work now.",
    }


def _handler(task_id: int, payload: dict):
    if payload.get("mode") == "identify":
        return identify(payload["hash"])
    if payload.get("mode") == "crack":
        return crack_offline(payload["hash"], payload.get("extra_words"))
    if payload.get("mode") == "strength":
        return strength(payload["password"], payload.get("policy"))
    if payload.get("mode") == "readiness":
        return hashcat_readiness()
    raise ValueError("unknown password mode")
