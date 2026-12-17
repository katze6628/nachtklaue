"""Tool inventory: detect which security tools exist on the host.

Read-only probing (which/version). The UI shows what is usable now and what
needs installation; nothing is auto-installed without approval.
"""
from __future__ import annotations

import asyncio
import shutil
import subprocess
from datetime import datetime

from app.database import SessionLocal, SecurityTool

# name -> (category, binary(s), description)
CATALOG: dict[str, tuple[str, list[str], str]] = {
    # Network
    "nmap": ("network", ["nmap"], "Port/service scanning and host discovery"),
    "arp-scan": ("network", ["arp-scan"], "ARP-based LAN host discovery"),
    "tshark": ("network", ["tshark"], "CLI packet analysis (Wireshark engine)"),
    "tcpdump": ("network", ["tcpdump"], "Raw packet capture"),
    # Web
    "nuclei": ("web", ["nuclei"], "Template-based vulnerability scanner"),
    "nikto": ("web", ["nikto"], "Legacy web server scanner"),
    # Windows / AD
    "impacket": ("windows", ["impacket-secretsdump"], "Windows/AD protocol toolkit (Impacket)"),
    "bloodhound": ("windows", ["bloodhound.py", "bloodhound"], "AD attack-path analysis"),
    # Linux
    "lynis": ("linux", ["lynis"], "System security audit framework"),
    "chkrootkit": ("linux", ["chkrootkit"], "Rootkit detector"),
    "rkhunter": ("linux", ["rkhunter"], "Rootkit detection"),
    # Malware
    "yara": ("malware", ["yara", "yara64"], "Pattern-matching malware engine"),
    "capa": ("malware", ["capa"], "Behavior-based static analysis (Mandiant)"),
    "floss": ("malware", ["floss"], "Obfuscated string discovery"),
    "volatility": ("malware", ["vol", "volatility3"], "Memory forensics (Volatility 3)"),
    "ghidra": ("malware", ["ghidraRun"], "Decompiler / static analysis IDE"),
    # Exploit
    "gdb": ("exploit", ["gdb"], "GNU debugger"),
    "pwndbg": ("exploit", ["pwndbg"], "GDB exploit-dev extension (via gdbinit)"),
    "afl": ("exploit", ["afl-fuzz"], "AFL++ coverage-guided fuzzer"),
    "msfconsole": ("exploit", ["msfconsole"], "Metasploit framework"),
    # Password
    "hashcat": ("password", ["hashcat"], "GPU-accelerated offline hash auditing"),
    "john": ("password", ["john"], "John the Ripper hash cracker"),
    # Forensics
    "tsk": ("forensics", ["fls", "mmls", "blkcat"], "The Sleuth Kit disk analysis"),
    "plaso": ("forensics", ["log2timeline", "plaso"], "Log/timeline correlation (Plaso)"),
    "autopsy": ("forensics", ["autopsy"], "Disk image examination GUI"),
    # AI
    "ollama": ("ai", ["ollama"], "Local LLM runtime"),
}

_GPU_TOOLS = {"hashcat"}


async def _version(binary: str) -> str:
    try:
        proc = await asyncio.create_subprocess_exec(
            binary, "--version", stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT)
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=8)
        text = out.decode(errors="replace").strip().splitlines()
        return text[0][:120] if text else ""
    except (asyncio.TimeoutError, OSError, subprocess.SubprocessError):
        # some tools use -V or -v
        for flag in ("-V", "-v"):
            try:
                proc = await asyncio.create_subprocess_exec(
                    binary, flag, stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.STDOUT)
                out, _ = await asyncio.wait_for(proc.communicate(), timeout=8)
                text = out.decode(errors="replace").strip().splitlines()
                if text:
                    return text[0][:120]
            except (asyncio.TimeoutError, OSError, subprocess.SubprocessError):
                continue
        return ""


def _hashcat_gpu() -> bool:
    if shutil.which("hashcat") is None:
        return False
    try:
        p = subprocess.run(["hashcat", "-I"], capture_output=True, timeout=10, text=True)
        text = p.stdout + p.stderr
        if "OpenCL" in text or "CUDA" in text:
            for line in text.splitlines():
                if "device" in line.lower() and ("Radeon" in line or "AMD" in line):
                    return True
            if "0 devices" not in text and "no OpenCL" not in text:
                return "OpenCL" in text
        return False
    except (subprocess.TimeoutExpired, OSError):
        return False


def _upsert_insert(model):
    """Return a dialect-aware ``insert`` that supports ON CONFLICT upserts.

    SQLite and PostgreSQL both expose the SQLAlchemy dialect insert with an
    ``on_conflict_do_update`` method. We never auto-install; this only guards
    the *write* so concurrent rescans (initial lifespan scan + a manual one,
    or two workers) cannot collide on the unique ``name`` key.
    """
    from app.database import engine as _db_engine
    dialect = _db_engine.dialect.name
    if dialect == "postgresql":
        from sqlalchemy.dialects.postgresql import insert
        return insert(model)
    from sqlalchemy.dialects.sqlite import insert
    return insert(model)


async def rescan() -> list[dict]:
    """Probe every catalogued tool and persist the results atomically.

    Each row is written with INSERT ... ON CONFLICT(name) DO UPDATE, so the
    operation is idempotent and safe when two rescans overlap (the lifespan
    initial scan and a manual ``/tools/rescan`` are the common case).
    """
    now = datetime.now()
    results: list[dict] = []
    async with SessionLocal() as s:
        for name, (category, binaries, desc) in CATALOG.items():
            binary = next((b for b in binaries if shutil.which(b)), "")
            installed = bool(binary)
            version = await _version(binary) if installed else ""
            gpu = _hashcat_gpu() if name in _GPU_TOOLS else False
            fields = {
                "category": category, "description": desc, "binary": binary,
                "version": version, "installed": installed,
                "gpu_accel": gpu, "checked_at": now,
            }
            stmt = _upsert_insert(SecurityTool).values(name=name, **fields)
            await s.execute(stmt.on_conflict_do_update(
                index_elements=[SecurityTool.name],
                set_={k: v for k, v in fields.items()}))
            results.append({
                "name": name, "category": category, "description": desc,
                "binary": binary, "version": version,
                "installed": installed, "gpu_accel": gpu,
            })
        await s.commit()
    return results


def snapshot() -> dict:
    """Cheap in-memory snapshot (no re-probing) from the last rescan."""
    return {
        "total": len(CATALOG),
        "installed": 0,  # filled by caller from DB
        "catalog": {k: (v[0], v[1], v[2]) for k, v in CATALOG.items()},
    }
