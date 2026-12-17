"""E. Linux security auditing (runs directly on the host, read-only).

Implemented without root:
- SSH daemon config review (sshd_config)
- SUID/SGID binary inventory (readable via /proc scan of common dirs)
- File permission analysis (world-writable files in key paths)
- Service inventory (systemd units + listening sockets)
- Kernel hardening knobs from /proc/sys
- User/permission baseline (uid 0 accounts, empty passwords via /etc/shadow if
  readable)
- Package audit hook (needs apt list output; runs non-destructively)

Root-only checks are marked and skipped gracefully (no sudo in this sandbox).
"""
from __future__ import annotations

import asyncio
import json
import os
import pwd
import re
import socket
import subprocess
from datetime import datetime
from pathlib import Path

import httpx

from app.database import SessionLocal, ScanResult, utcnow
from app.modules.common import ToolMissing, require_tool, tool_available
from app.services.scope import describe_scope

MODULE = "linux"


def _read(path: str) -> str | None:
    try:
        return Path(path).read_text(errors="replace")
    except OSError:
        return None


# Debian security release codename for display. Read from os-release so the
# audit is portable across releases.
def _debian_codename() -> str:
    text = _read("/etc/os-release") or ""
    m = re.search(r'VERSION_CODENAME="?([a-z0-9]+)"?', text)
    if m:
        return m.group(1)
    m = re.search(r'VERSION_ID="?(\d+)"?', text)
    return m.group(1) if m else "stable"


# OSV's Debian ecosystem tag is the *major release number* (e.g. "Debian:13"),
# not the codename ("Debian:trixie" returns nothing). Extract the number from
# VERSION_ID (e.g. "13.0" -> "13"); fall back to the codename.
def _debian_osv_ecosystem() -> str:
    text = _read("/etc/os-release") or ""
    m = re.search(r'VERSION_ID="?(\d+)', text)
    if m:
        return f"Debian:{m.group(1)}"
    return f"Debian:{_debian_codename()}"


def _sshd_audit() -> list[dict]:
    findings = []
    text = _read("/etc/ssh/sshd_config")
    if text is None:
        findings.append({"check": "sshd_config", "severity": "info",
                         "evidence": "not readable (no root)", "recommendation": ""})
        return findings
    config: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            config[parts[0].lower()] = parts[1]

    checks = [
        ("PermitRootLogin", "no", "root login via SSH is enabled"),
        ("PasswordAuthentication", "no", "password auth enabled (key-based preferred)"),
        ("PermitEmptyPasswords", "no", "empty passwords permitted"),
        ("X11Forwarding", "no", "X11 forwarding enabled"),
        ("Protocol", "2", "non-default SSH protocol"),
    ]
    for key, wanted, msg in checks:
        if key in config and config[key] != wanted:
            sev = "high" if key in ("PermitRootLogin", "PermitEmptyPasswords") else "medium"
            findings.append({"check": f"sshd {key}", "severity": sev,
                             "evidence": f"{key} {config[key]} (want {wanted})",
                             "recommendation": f"Set {key} {wanted} in sshd_config"})
    if "MaxAuthTries" not in config:
        findings.append({"check": "sshd MaxAuthTries", "severity": "low",
                         "evidence": "unset (default 6)",
                         "recommendation": "Set MaxAuthTries 3"})
    port = config.get("Port", "22")
    if port != "22":
        findings.append({"check": "sshd Port", "severity": "info",
                         "evidence": f"non-standard port {port}",
                         "recommendation": "Document the non-standard port"})
    if not findings:
        findings.append({"check": "sshd_config", "severity": "info",
                         "evidence": "no obvious weaknesses found in readable config",
                         "recommendation": ""})
    return findings


def _suid_inventory(limit: int = 40) -> list[dict]:
    """Find SUID/SGID binaries (read-only stat scan of common dirs)."""
    results = []
    dirs = ["/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin",
            "/usr/local/sbin", "/opt"]
    for d in dirs:
        p = Path(d)
        if not p.is_dir():
            continue
        try:
            for f in p.iterdir():
                try:
                    st = f.stat()
                except OSError:
                    continue
                if st.st_mode & 0o4000 or st.st_mode & 0o2000:
                    kind = "suid" if st.st_mode & 0o4000 else "sgid"
                    results.append({"path": str(f), "kind": kind,
                                    "uid": st.st_uid, "gid": st.st_gid,
                                    "size": st.st_size})
        except PermissionError:
            continue
    results.sort(key=lambda x: x["path"])
    return results[:limit]


def _world_writable(limit: int = 40) -> list[dict]:
    results = []
    for d in ["/etc", "/usr/local", "/var/www", "/home"]:
        p = Path(d)
        if not p.is_dir():
            continue
        try:
            for root, dirs, files in os.walk(d, topdown=True, onerror=lambda e: None):
                if root.count("/") > 6:
                    dirs[:] = []
                    continue
                for name in files[:200]:
                    fp = os.path.join(root, name)
                    try:
                        st = os.stat(fp)
                    except OSError:
                        continue
                    if st.st_mode & 0o002 and not (st.st_mode & 0o100000):
                        results.append({"path": fp, "mode": oct(st.st_mode & 0o777),
                                        "owner": st.st_uid})
                for dn in dirs[:50]:
                    try:
                        st = os.stat(os.path.join(root, dn))
                        if st.st_mode & 0o002 and not (st.st_mode & 0o100000):
                            results.append({"path": os.path.join(root, dn) + "/",
                                            "mode": oct(st.st_mode & 0o777),
                                            "owner": st.st_uid})
                    except OSError:
                        continue
        except PermissionError:
            continue
    return results[:limit]


def _listening_sockets() -> list[dict]:
    results = []
    for path, proto in (("/proc/net/tcp", "tcp"), ("/proc/net/tcp6", "tcp"),
                        ("/proc/net/udp", "udp"), ("/proc/net/udp6", "udp")):
        text = _read(path)
        if not text:
            continue
        for line in text.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 4:
                continue
            local = parts[1]
            state = parts[3]
            if proto == "udp" or state == "0A":  # LISTEN or all udp
                ip_hex, port_hex = local.rsplit(":", 1)
                port = int(port_hex, 16)
                ip = socket.inet_ntop(socket.AF_INET,
                                      bytes.fromhex(ip_hex)[::-1]) \
                    if len(ip_hex) == 8 else ip_hex
                results.append({"proto": proto, "addr": ip, "port": port,
                                "state": "LISTEN" if proto == "tcp" else "-"})
    return results[:60]


def _kernel_hardening() -> list[dict]:
    findings = []
    knobs = {
        "kernel.randomize_va_space": (2, "ASLR disabled or partial"),
        "kernel.dmesg_restrict": (1, "dmesg readable by all users"),
        "kernel.kptr_restrict": (1, "kernel pointers exposed"),
        "kernel.yama.ptrace_scope": (1, "ptrace scope too permissive"),
        "fs.protected_symlinks": (1, "protected_symlinks off"),
        "fs.protected_hardlinks": (1, "protected_hardlinks off"),
    }
    for path, (wanted, msg) in knobs.items():
        text = _read("/proc/sys/" + path.replace(".", "/"))
        if text is None:
            continue
        try:
            val = int(text.strip())
        except ValueError:
            continue
        if val != wanted:
            sev = "medium" if path.startswith("kernel") else "low"
            findings.append({"check": f"kernel {path}", "severity": sev,
                             "evidence": f"{path} = {val} (want >= {wanted})",
                             "recommendation": msg + " — adjust via sysctl"})
    return findings


def _accounts_audit() -> list[dict]:
    findings = []
    try:
        for pw in pwd.getpwall():
            if pw.pw_uid == 0 and pw.pw_name not in ("root",):
                findings.append({"check": "uid-0 account", "severity": "high",
                                 "evidence": f"non-root account with uid 0: {pw.pw_name}",
                                 "recommendation": "Review and remove unexpected uid-0 accounts"})
    except KeyError:
        pass
    shadow = _read("/etc/shadow")
    if shadow is None:
        findings.append({"check": "shadow", "severity": "info",
                         "evidence": "/etc/shadow not readable (requires root)",
                         "recommendation": "Run as root to audit for empty passwords"})
        return findings
    for line in shadow.splitlines():
        parts = line.split(":")
        if len(parts) >= 2:
            user, pw = parts[0], parts[1]
            if pw in ("", "::"):
                findings.append({"check": "empty password", "severity": "critical",
                                 "evidence": f"account '{user}' has empty password field",
                                 "recommendation": "Lock or set a password immediately"})
            elif not pw.startswith(("!", "*", "$")):
                findings.append({"check": "legacy password hash", "severity": "medium",
                                 "evidence": f"account '{user}' uses pre-shadow hash format",
                                 "recommendation": "Migrate to modern hash (yescrypt/sha512)"})
    return findings


def _dpkg_packages() -> list[dict]:
    """Installed binary packages with their *source* package and version,
    parsed from /var/lib/dpkg/status (world-readable, no root needed)."""
    text = _read("/var/lib/dpkg/status") or ""
    pkgs = []
    for block in text.split("\n\n"):
        pkg = ver = source = arch = None
        for line in block.splitlines():
            if line.startswith("Package:"):
                pkg = line.split(":", 1)[1].strip()
            elif line.startswith("Version:"):
                ver = line.split(":", 1)[1].strip()
            elif line.startswith("Source:"):
                source = line.split(":", 1)[1].strip().split(" ")[0]
            elif line.startswith("Architecture:"):
                arch = line.split(":", 1)[1].strip()
        if pkg and ver:
            pkgs.append({"package": pkg, "version": ver,
                         "source": source or pkg, "arch": arch})
    return pkgs


def _apt_security_upgrades() -> list[dict]:
    """Packages with a pending *security* upgrade available from the apt
    mirrors — an authoritative, fully offline 'a patch exists' signal."""
    try:
        p = subprocess.run(["apt", "list", "--upgradable"],
                           capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return []
    out = []
    for line in p.stdout.splitlines():
        # e.g. "libc-bin/stable-security 2.41-12+deb13u6 amd64 [upgradable from: 2.41-12+deb13u5]"
        m = re.match(r"^([\w.+-]+)/([\w./+-]+)\s+([\d][\w.:+~-]*)\s+(\S+)\s+\[upgradable from:\s*([\d][\w.:+~-]*)\]", line)
        if not m:
            continue
        name, area, new_ver, _arch, old_ver = m.groups()
        if "security" not in area:
            continue
        out.append({"package": name, "current": old_ver,
                    "fixed_in": new_ver, "area": area,
                    "severity": "high",
                    "recommendation": "apt upgrade " + name + " (security fix available)"})
    return out


_OSV_CHUNK = 100
_OSV_TIMEOUT = 30.0


async def _osv_debian_vulns(pkgs: list[dict]) -> dict[str, list[dict]]:
    """Query OSV (Google) for Debian CVEs affecting the installed versions of
    each *source* package. Returns {source_pkg: [cve entries]}.

    OSV 'Debian' ecosystem versioning: a vuln entry with ``introduced 0`` and
    no ``fixed`` event affects every version (Debian has not shipped a fix yet);
    entries with a ``fixed`` event only affect older versions. We report the
    raw list and let the caller decide severity from the local patch state.
    """
    codename = _debian_codename()
    ecosystem = _debian_osv_ecosystem()
    # dedup on source package (keep the max version seen)
    by_src: dict[str, str] = {}
    for p in pkgs:
        s = p["source"]
        if s not in by_src or p["version"] > by_src[s]:
            by_src[s] = p["version"]

    queries = [{"package": {"name": s, "ecosystem": ecosystem},
                "version": v} for s, v in sorted(by_src.items())]
    hits: dict[str, list[dict]] = {}
    async with httpx.AsyncClient(timeout=_OSV_TIMEOUT) as client:
        for i in range(0, len(queries), _OSV_CHUNK):
            chunk = queries[i:i + _OSV_CHUNK]
            try:
                r = await client.post("https://api.osv.dev/v1/querybatch",
                                      json={"queries": chunk})
                r.raise_for_status()
            except httpx.HTTPError:
                break  # no more enrichment; local patch data still reported
            for q, res in zip(chunk, r.json().get("results", [])):
                vulns = res.get("vulns", [])
                if vulns:
                    hits[q["package"]["name"]] = [
                        {"id": v.get("id"), "modified": v.get("modified", "")[:10]}
                        for v in vulns]
    return hits


async def _package_vuln_audit() -> dict:
    """Package-vulnerability section: offline apt security-upgrade detection
    (authoritative 'patch available') cross-referenced with OSV/Debian CVE
    enrichment (online, best-effort). Read-only, no root."""
    codename = _debian_codename()
    pkgs = await asyncio.to_thread(_dpkg_packages)
    apt_sec = await asyncio.to_thread(_apt_security_upgrades)
    osv = await _osv_debian_vulns(pkgs)
    osv_by_src = {p["source"]: p for p in pkgs}

    findings = []
    patched_count = 0
    patched_sources = set()
    # 1) authoritative: security patch available but not installed
    for a in apt_sec:
        src = next((p["source"] for p in pkgs if p["package"] == a["package"]), a["package"])
        patched_sources.add(src)
        cves = osv.get(src, [])
        finding = {
            "check": "package-vuln",
            "severity": "high",
            "package": a["package"],
            "current_version": a["current"],
            "fixed_in": a["fixed_in"],
            "cves": [c["id"] for c in cves[:8]],
            "cve_source": "apt security feed (patch available)"
                          + (" + OSV/Debian tracker" if cves else ""),
            "recommendation": a["recommendation"],
        }
        findings.append(finding)
        patched_count += 1

    # 2) online-only knowledge: CVEs tracked for the source, but no local
    #    security-upgrade pending (Debian may not have released a fix yet, or
    #    the CVE is marked unimportant/won't-fix). Reported at lower severity,
    #    clearly labelled, so it never masquerades as 'just run apt upgrade'.
    unpatched = []
    for src, cves in sorted(osv.items()):
        if src in patched_sources:
            continue
        p = osv_by_src.get(src)
        unpatched.append({
            "source_package": src,
            "installed_version": p["version"] if p else None,
            "tracked_cves": [c["id"] for c in cves[:8]],
            "cve_count": len(cves),
            "note": "CVEs tracked in Debian/OSV for this package; no security "
                    "upgrade currently offered by apt (fix may be pending, "
                    "scheduled for a later release, or marked unimportant).",
        })

    section = {
        "codename": codename,
        "packages_installed": len(pkgs),
        "packages_with_pending_security_upgrade": patched_count,
        "packages_with_tracked_cves_no_local_fix": len(unpatched),
        "patched_available": findings,
        "tracked_no_local_fix": unpatched,
        "online_enrichment": "osv.dev" if osv else "unavailable (offline)",
    }
    return section


async def scan_linux() -> dict:
    report: dict = {
        "target": "local-host",
        "started_at": datetime.now().isoformat(),
        "scope": describe_scope(),
        "sections": {},
        "findings": [],
    }
    report["sections"]["sshd"] = await asyncio.to_thread(_sshd_audit)
    report["sections"]["suid_sgid"] = await asyncio.to_thread(_suid_inventory)
    report["sections"]["world_writable"] = await asyncio.to_thread(_world_writable)
    report["sections"]["listening"] = await asyncio.to_thread(_listening_sockets)
    report["sections"]["kernel"] = await asyncio.to_thread(_kernel_hardening)
    report["sections"]["accounts"] = await asyncio.to_thread(_accounts_audit)
    # Package-vulnerability audit: offline apt security-upgrade detection +
    # online OSV/Debian CVE enrichment (best-effort, degrades cleanly offline).
    try:
        report["sections"]["package_vuln"] = await _package_vuln_audit()
    except Exception as exc:  # noqa: BLE001 — must never break the scan
        report["sections"]["package_vuln"] = {
            "error": f"package-vuln audit failed: {exc}",
            "packages_with_pending_security_upgrade": None,
        }

    for section, rows in report["sections"].items():
        if isinstance(rows, list) and rows and isinstance(rows[0], dict) \
                and "severity" in rows[0]:
            report["findings"] += rows
        elif isinstance(rows, dict) and "patched_available" in rows:
            report["findings"] += [
                f for f in rows["patched_available"] if isinstance(f, dict)]
        # inventory lists (suid, listening) reported as data
    counts = {}
    for f in report["findings"]:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    pkg = report["sections"]["package_vuln"]
    report["summary"] = {
        "findings": len(report["findings"]), **counts,
        "suid_count": len(report["sections"]["suid_sgid"]),
        "world_writable_count": len(report["sections"]["world_writable"]),
        "listeners": len(report["sections"]["listening"]),
        "packages_with_pending_security_upgrade":
            pkg.get("packages_with_pending_security_upgrade"),
        "risk": "high" if counts.get("high", 0) + counts.get("critical", 0) else
                "medium" if counts.get("medium", 0) else "low",
    }
    report["finished_at"] = datetime.now().isoformat()
    async with SessionLocal() as s:
        rec = ScanResult(kind="linux", target="local-host",
                         started_at=utcnow(), finished_at=utcnow(),
                         status="done", data=json.dumps(report, default=str))
        s.add(rec)
        await s.commit()
        report["scan_id"] = rec.id
    return report


def _handler(task_id: int, payload: dict):
    return scan_linux()
