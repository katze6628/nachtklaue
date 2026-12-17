"""Synthetic wordlists for lab password auditing.

These are SHORT, generated/synthetic lists for educational hash-cracking
practice. They are NOT real user passwords and contain no data collected
from the host. The policy audit's dictionary check uses DICT_WORDS.
"""
from __future__ import annotations

import itertools

# Small synthetic base set — deliberately common lab test values.
_BASE = [
    "password", "letmein", "admin", "root", "toor", "qwerty", "123456",
    "12345678", "123456789", "12345", "abc123", "iloveyou", "welcome",
    "monkey", "dragon", "master", "shadow", "sunshine", "princess",
    "football", "baseball", "superman", "batman", "trustno1", "654321",
    "666666", "696969", "111111", "000000", "pass", "test", "demo",
    "sample", "lab", "nachtklaue", "s3cr3t", "hunter2", "correct",
    "horse", "battery", "staple", "correcthorsebatterystaple",
    "changeme", "default", "initial", "setup",
]

# Derived synthetic variants (still synthetic, not real credentials).
def _gen() -> list[str]:
    out = list(_BASE)
    # capitalization + digit suffix variants for a few common words
    for w in ["password", "admin", "letmein", "welcome", "master", "dragon",
              "football", "baseball", "superman", "hunter2", "changeme"]:
        out.append(w.capitalize() + "1")
        out.append(w.capitalize() + "!")
        out.append(w + "2024")
        out.append(w + "2025")
        out.append(w + "2026")
        out.append(w.upper())
    # leetspeak for a few
    for w, leet in [("password", "p4ssw0rd"), ("admin", "4dmin"),
                    ("letmein", "l3tm3in"), ("welcome", "w3lcome"),
                    ("master", "m4ster"), ("dragon", "dr4gon")]:
        out.append(leet)
    # short numeric
    for i in range(1000, 1090):
        out.append(str(i))
    # letter patterns
    for s in ["aaaa", "bbbb", "qwertyuiop", "asdfghjkl", "zxcvbnm",
              "asdf1234", "qwer1234"]:
        out.append(s)
    # year + month combos (synthetic calendar, not personal dates)
    for y in (2020, 2021, 2022, 2023, 2024, 2025, 2026):
        for m in (1, 12, 7):
            out.append(f"{y}{m:02d}")
    return out


SYNTHETIC_WORDLIST: list[str] = _gen()

# Common English words for the dictionary-prefix policy check.
DICT_WORDS: list[str] = [
    "password", "admin", "letmein", "welcome", "master", "dragon",
    "football", "baseball", "superman", "batman", "monkey", "shadow",
    "sunshine", "princess", "hunter", "correct", "horse", "battery",
    "staple", "ilove", "changeme", "default", "qwerty", "abc", "letme",
]
