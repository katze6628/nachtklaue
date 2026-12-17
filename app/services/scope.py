"""Security boundary: scope enforcement for all active testing.

Every scan/audit that touches a target must pass through check_scope().
Only registered lab targets (private CIDRs + explicit host allowlist) are
ever accepted. This module is the single gate; no module bypasses it.
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

from app.config import settings


class ScopeViolation(Exception):
    pass


def _cidrs() -> list[ipaddress._BaseNetwork]:
    nets = []
    for part in settings.allowed_scan_cidrs.split(","):
        part = part.strip()
        if part:
            nets.append(ipaddress.ip_network(part, strict=False))
    return nets


def check_scope(target: str) -> str:
    """Validate a target (IP, hostname or URL) against the authorised scope.

    Returns the normalised target. Raises ScopeViolation otherwise.
    """
    if not target or not target.strip():
        raise ScopeViolation("empty target")
    target = target.strip()

    parsed = urlparse(target)
    host = parsed.hostname or target
    if parsed.scheme and parsed.scheme not in ("http", "https"):
        raise ScopeViolation(f"scheme not allowed: {parsed.scheme}")

    # PUBLIC MODE (risky opt-in, lifted server-side by the consent gate in
    # app/services/public_mode.py): the scope gate is opened, so any host —
    # public IP or resolvable hostname — is accepted. The scheme check above
    # (http/https only) still applies. This is the single switch that lets
    # every tool target the open internet instead of only the lab network.
    if getattr(settings, "public_mode", False):
        return target

    explicit = [h.strip().lower() for h in settings.allowed_scan_hosts.split(",") if h.strip()]
    if host.lower() in explicit:
        return target
    if host.lower() in ("localhost",):
        return target

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        # hostname that is not in the explicit allowlist -> reject (no DNS
        # resolution performed by the scope gate; keep it deterministic)
        raise ScopeViolation(
            f"host '{host}' not in explicit allowlist "
            f"({', '.join(explicit)}) and not an IP address")

    for net in _cidrs():
        if ip.version != net.version:
            continue
        if ip in net:
            return target

    raise ScopeViolation(f"target '{target}' outside authorised lab scope")


def describe_scope() -> dict:
    if getattr(settings, "public_mode", False):
        return {
            "allowed_cidrs": [n.strip() for n in settings.allowed_scan_cidrs.split(",") if n.strip()],
            "allowed_hosts": [h.strip() for h in settings.allowed_scan_hosts.split(",") if h.strip()],
            "public_mode": True,
            "effective_scope": "PUBLIC — scope gate lifted: any IP or resolvable hostname accepted",
            "note": "PUBLIC HACKING MODE is ACTIVE. Every tool may now target "
                    "public systems on the internet at the operator's own "
                    "risk. Deactivate it in Settings to restore lab-only scope.",
        }
    return {
        "allowed_cidrs": [n.strip() for n in settings.allowed_scan_cidrs.split(",") if n.strip()],
        "allowed_hosts": [h.strip() for h in settings.allowed_scan_hosts.split(",") if h.strip()],
        "public_mode": False,
        "effective_scope": "LAB — loopback + RFC1918 + explicit allowlist only",
        "note": "Only these targets may be actively scanned or tested. "
                "Everything else is read-only observation at most. "
                "Public mode (risky option in Settings) can lift this gate.",
    }
