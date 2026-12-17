"""Public Hacking Mode — server-side consent gate for the "risky option".

The platform's single security boundary is the scope gate
(`app/services/scope.py`): by default only lab targets (loopback +
RFC1918 + an explicit host allowlist) may ever be scanned or tested.
Everything public on the internet is rejected before a single packet
is sent.

This module implements the opt-in that LIFTS that boundary so the
whole toolkit (network recon, web security, vulnerability scanning,
exploit research, …) may operate against public targets on the open
internet — as requested for the "risky options" area of Settings.

CONSENT IS ENFORCED SERVER-SIDE, NOT IN THE UI. The UI may show the
disclaimer, take the phrase, and display the countdown, but a forged
or replayed request that skips the attestation or the wait is still
rejected. Flow:

  1. GET  /api/system/public-mode/disclaimer
         -> exact text + version + attestation phrase + wait seconds
  2. POST /api/system/public-mode/arm
         body {phrase, disclaimer_version}
         -> phrase + version must both match; issues a one-shot token
            and records the arming timestamp (the wait starts HERE,
            in the backend, not in the browser)
  3. POST /api/system/public-mode/activate
         body {token}
         -> requires the valid one-shot token AND that >=
            PUBLIC_MODE_WAIT_S have elapsed since arming; flips
            settings.public_mode = True, persists it, consumes the
            token, and broadcasts a live "public_mode" event so the
            dashboard updates in place
  4. POST /api/system/public-mode/deactivate
         -> turns the mode off immediately (no attestation, no wait)

The one-minute wait is a deliberate "think before you do it" gate:
enabling this option turns every scope-checked operation in the
platform into an operation against real third-party systems on the
public internet.

State lives in a module-level dict; the backend is a single process,
the same design used by the malware-lab REAL-WORLD gate.
"""
from __future__ import annotations

import logging
import secrets
import time
from datetime import datetime, timezone

from app.config import settings

log = logging.getLogger("nkt.public_mode")

# The operator must wait at least this long between arming and activating.
PUBLIC_MODE_WAIT_S = 60
DISCLAIMER_VERSION = 1
# The exact phrase the operator must type to attest they read the disclaimer.
DISCLAIMER_PHRASE = "I UNDERSTAND I MAY AFFECT PUBLIC SYSTEMS"

_DISCLAIMER_TEXT = (
    "PUBLIC HACKING MODE — YOU ARE USING THIS AT YOUR OWN RISK\n"
    "------------------------------------------------------------------\n"
    "By activating this mode you lift the NACHTKLAUE scope gate. From this\n"
    "moment on, every tool in this platform — network reconnaissance,\n"
    "subnet sweeps, web-security scanning, vulnerability scanning,\n"
    "exploit research, packet analysis and the autonomous task engine —\n"
    "may target PUBLIC IP addresses and resolvable hostnames on the open\n"
    "internet, not only the local lab network (loopback + RFC1918).\n"
    "\n"
    "WHAT THIS MEANS (enforced in code, not just stated):\n"
    "  * THE SCOPE GATE IS LIFTED — check_scope() will accept public IPs\n"
    "    and any resolvable hostname instead of only lab CIDRs.\n"
    "  * YOUR MACHINE HAS INTERNET ACCESS — scans, probes and tests send\n"
    "    real packets from this host to third-party systems.\n"
    "  * YOU MAY AFFECT OTHERS — anything you point a tool at is a real\n"
    "    system owned by someone else unless you say otherwise.\n"
    "\n"
    "WHAT IS NOT CHANGED (still applies while the mode is active):\n"
    "  * The platform itself stays bound to 127.0.0.1 (dashboard not\n"
    "    publicly exposed); only your outgoing scans change.\n"
    "  * Read-only audits remain read-only; the platform never tries to\n"
    "    install, modify or persist anything on a target by itself.\n"
    "  * Every run is still logged and recorded in the scan-results\n"
    "    database with its target, so what ran where is auditable.\n"
    "\n"
    "WHAT IS YOUR RESPONSIBILITY (own risk):\n"
    "  * Scanning or probing a system you do not own or are not\n"
    "    authorised to test can be noise, an intrusion-detection trip,\n"
    "    or (depending on what you run) a legal issue in your\n"
    "    jurisdiction. Authorisation is on you, not on this software.\n"
    "  * NACHTKLAUE and its authors are not liable for any loss, damage,\n"
    "    or third-party claim caused by the use of this mode.\n"
    "  * The 1-minute wait before activation is mandatory and enforced\n"
    "    server-side; it exists so you actually read this first.\n"
    "\n"
    "Deactivation is immediate and requires no attestation. Until you\n"
    "deactivate, the scope gate stays lifted.\n"
    "\n"
    "By typing the attestation phrase and waiting out the countdown you\n"
    "acknowledge you have read this, that you are authorised to test any\n"
    "target you choose, and that you accept full responsibility for what\n"
    "happens while this mode is active."
)

# State for the server-side consent gate (module-level; single-process backend).
_PUBLIC_MODE_ARM = {
    "token": None,          # one-shot activation token issued by /arm
    "armed_at": 0.0,        # monotonic seconds of the last successful arm
    "armed_by_phrase": False,
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _iso_in(seconds: float) -> str:
    return datetime.fromtimestamp(
        time.time() + seconds, tz=timezone.utc).isoformat()


def is_active() -> bool:
    """True when the scope gate is lifted (public targets allowed)."""
    return bool(getattr(settings, "public_mode", False))


def public_mode_status() -> dict:
    """Current state + how long the mode has been on (for the UI badge)."""
    active = is_active()
    out = {
        "active": active,
        "wait_seconds": PUBLIC_MODE_WAIT_S,
        "countdown_seconds": PUBLIC_MODE_WAIT_S,
        "safety": public_mode_safety_block(),
    }
    if active:
        out["active_since_utc"] = _now_iso()
    return out


def public_mode_safety_block() -> dict:
    """Safety invariants that describe the two scope modes honestly."""
    return {
        "default_mode": "lab_only — scope gate active: loopback + RFC1918 + explicit allowlist only",
        "public_mode_scope": "lifted — public IPs and resolvable hostnames accepted by check_scope()",
        "dashboard_binding": "unchanged — backend still bound to 127.0.0.1",
        "audits": "read-only audits remain read-only",
        "logging": "every run is recorded with target + timestamp",
        "egress": "your host sends real packets to third parties while active",
        "risk": "USER'S OWN RISK — you are authorised for any target you choose",
    }


def public_mode_disclaimer() -> dict:
    """Return the exact disclaimer text + version (for GET /disclaimer)."""
    return {
        "mode": "public_mode",
        "disclaimer_version": DISCLAIMER_VERSION,
        "phrase": DISCLAIMER_PHRASE,
        "wait_seconds": PUBLIC_MODE_WAIT_S,
        "countdown_seconds": PUBLIC_MODE_WAIT_S,
        "text": _DISCLAIMER_TEXT,
        "safety": public_mode_safety_block(),
    }


def public_mode_arm(phrase: str, disclaimer_version: int) -> dict:
    """Arm activation after attestation (server-side gate, step 2).

    The operator must echo the exact phrase and the current disclaimer
    version. On success a one-shot token is issued and the arm timestamp
    recorded; /activate will additionally require the wait to have
    elapsed since this call.
    """
    if (phrase or "").strip() != DISCLAIMER_PHRASE:
        return {"ok": False, "error": "attestation phrase does not match",
                "expected_phrase": DISCLAIMER_PHRASE}
    if int(disclaimer_version) != DISCLAIMER_VERSION:
        return {"ok": False, "error": "stale disclaimer version — re-read it",
                "expected_version": DISCLAIMER_VERSION}
    _PUBLIC_MODE_ARM["token"] = secrets.token_hex(16)
    _PUBLIC_MODE_ARM["armed_at"] = time.monotonic()
    _PUBLIC_MODE_ARM["armed_by_phrase"] = True
    log.warning("public-mode ARMED: token issued, %ds wait starts now "
                "(server-side gate)", PUBLIC_MODE_WAIT_S)
    return {
        "ok": True,
        "token": _PUBLIC_MODE_ARM["token"],
        "armed_at_utc": _now_iso(),
        "wait_seconds": PUBLIC_MODE_WAIT_S,
        "countdown_seconds": PUBLIC_MODE_WAIT_S,
        "wait_until_utc": _iso_in(PUBLIC_MODE_WAIT_S),
    }


def public_mode_activate(token: str) -> dict:
    """Activate public mode under the server-side consent gate (step 3).

    Requires (a) the valid one-shot arm token and (b) that the wait has
    elapsed since arming. The token is consumed so it cannot be replayed.
    Raises PermissionError when the gate is not satisfied; returns the
    new status on success.
    """
    if not token or token != _PUBLIC_MODE_ARM.get("token"):
        raise PermissionError(
            "public mode not armed (POST /api/system/public-mode/arm with "
            "the attestation phrase first)")
    elapsed = time.monotonic() - _PUBLIC_MODE_ARM["armed_at"]
    if elapsed < PUBLIC_MODE_WAIT_S:
        raise PermissionError(
            f"public-mode wait not elapsed: {elapsed:.1f}s < "
            f"{PUBLIC_MODE_WAIT_S}s — wait for the timer to finish")
    # consume the one-shot token so it can't be replayed
    _PUBLIC_MODE_ARM["token"] = None

    settings.public_mode = True
    try:
        settings.save()
    except OSError:
        log.warning("public-mode activated but persisting settings failed")
    log.warning("PUBLIC MODE ACTIVATED: scope gate lifted (server-side "
                "gate passed after %.1fs wait)", elapsed)
    return public_mode_status()


def public_mode_deactivate() -> dict:
    """Turn the mode off immediately (no attestation, no wait)."""
    settings.public_mode = False
    try:
        settings.save()
    except OSError:
        log.warning("public-mode deactivated but persisting settings failed")
    log.warning("PUBLIC MODE DEACTIVATED: scope gate restored to lab-only")
    return public_mode_status()
