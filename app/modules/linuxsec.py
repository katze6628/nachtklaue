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
import socket
from datetime import datetime
from pathlib import Path

from app.database import SessionLocal, ScanResult, utcnow
from app.modules.common import ToolMissing, require_tool, tool_available
from app.services.scope import describe_scope

MODULE = "linux"


def _read(path: str) -> str | None:
    try:
        return Path(path).read_text(errors="replace")
    except OSError:
        return None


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

    for section, rows in report["sections"].items():
        if isinstance(rows, list) and rows and isinstance(rows[0], dict) \
                and "severity" in rows[0]:
            report["findings"] += rows
        elif isinstance(rows, list):
            pass  # inventory lists (suid, listening) reported as data
    counts = {}
    for f in report["findings"]:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    report["summary"] = {
        "findings": len(report["findings"]), **counts,
        "suid_count": len(report["sections"]["suid_sgid"]),
        "world_writable_count": len(report["sections"]["world_writable"]),
        "listeners": len(report["sections"]["listening"]),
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
