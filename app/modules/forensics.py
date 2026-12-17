"""I. Digital forensics.

Implemented (no external tools required):
- File evidence: hash set + metadata (size, mtime/ctime/atime, perms, owner)
- Directory/file timeline: mtime/ctime/atime table with sorting — real data
  from the host filesystem (read-only)
- Simple file-system artifact extraction: extended attributes, sparse flag
- Evidence chain-of-custody log (append-only JSONL) — hash on ingest

Tool-gated (reported honestly, never faked):
- Disk image examination (The Sleuth Kit / Autopsy / plaso)
- Memory analysis (Volatility 3)
- Log correlation across full syslog (journald available — basic)
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import time
from datetime import datetime
from pathlib import Path

from app.database import SessionLocal, utcnow
from app.modules.common import tool_available

MODULE = "forensics"

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
EVIDENCE_LOG = PROJECT_ROOT / "evidence" / "custody_log.jsonl"
EVIDENCE_LOG.parent.mkdir(parents=True, exist_ok=True)


def _hash_file(p: Path) -> dict:
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(),
            "sha256": sha256.hexdigest()}


def _log_custody(event: str, path: str, sha256: str, note: str = "") -> None:
    rec = {"ts": datetime.now().isoformat(), "event": event, "path": path,
           "sha256": sha256, "actor": "nachtklaue", "note": note}
    with EVIDENCE_LOG.open("a") as f:
        f.write(json.dumps(rec) + "\n")


async def examine_file(path: str) -> dict:
    """Metadata + hash of a single file. Read-only; logs custody."""
    p = Path(path)
    if not p.exists():
        raise LookupError(f"not found: {path}")
    st = p.stat()
    h = await asyncio.to_thread(_hash_file, p)
    rep = {
        "file": str(p),
        "size": st.st_size,
        "mode": oct(st.st_mode),
        "uid": st.st_uid,
        "gid": st.st_gid,
        "mtime": datetime.fromtimestamp(st.st_mtime).isoformat(),
        "atime": datetime.fromtimestamp(st.st_atime).isoformat(),
        "ctime": datetime.fromtimestamp(st.st_ctime).isoformat(),
        "hashes": h,
        "is_sparse": (st.st_blocks * 512) < st.st_size,
        "examined_at": datetime.now().isoformat(),
    }
    try:
        import os as _os
        xattrs = _os.listxattr(str(p))
        rep["xattrs"] = {x: _os.getxattr(str(p), x).decode(errors="replace")
                         for x in xattrs[:20]}
    except (OSError, PermissionError, ImportError):
        rep["xattrs"] = []
    await asyncio.to_thread(_log_custody, "examine", str(p), h["sha256"],
                            "metadata + hash")
    return rep


async def timeline(root: str, max_files: int = 200) -> dict:
    """Real atime/mtime/ctime timeline for a directory tree (read-only)."""
    base = Path(root)
    if not base.exists():
        raise LookupError(f"not found: {root}")
    rows = []
    count = 0
    for dirpath, dirnames, filenames in os.walk(base):
        for name in filenames:
            fp = Path(dirpath) / name
            try:
                st = fp.lstat()
                rows.append({
                    "path": str(fp.relative_to(base)) if base in fp.parents or fp != base
                            else str(fp),
                    "size": st.st_size,
                    "atime": datetime.fromtimestamp(st.st_atime).isoformat(),
                    "mtime": datetime.fromtimestamp(st.st_mtime).isoformat(),
                    "ctime": datetime.fromtimestamp(st.st_ctime).isoformat(),
                    "mode": oct(st.st_mode),
                })
                count += 1
                if count >= max_files:
                    break
            except OSError:
                continue
        if count >= max_files:
            break
    rows.sort(key=lambda r: r["mtime"], reverse=True)
    return {
        "root": str(base),
        "files_scanned": len(rows),
        "truncated": count >= max_files,
        "note": "atime may be affected by 'relatime' mount option — mtime/ctime "
                "are the reliable fields for timeline work",
        "generated_at": datetime.now().isoformat(),
        "timeline": rows,
    }


def readiness() -> dict:
    return {
        "sleuthkit": tool_available("fls", "icat", "mmls"),
        "autopsy": tool_available("autopsy"),
        "plaso": tool_available("log2timeline"),
        "volatility3": tool_available("vol", "volatility3"),
        "journald": tool_available("journalctl"),
        "builtin": ["file evidence (hash + metadata)",
                    "directory timeline (atime/mtime/ctime)",
                    "chain-of-custody log"],
        "note": "File metadata + timeline + custody logging work now. "
                "Disk-image and memory analysis need The Sleuth Kit / "
                "Volatility 3 (Tool Manager).",
    }


def _handler(task_id: int, payload: dict):
    if payload.get("mode") == "file":
        return examine_file(payload["path"])
    if payload.get("mode") == "timeline":
        return timeline(payload.get("root", "."),
                        max_files=int(payload.get("max_files", 200)))
    if payload.get("mode") == "readiness":
        return readiness()
    raise ValueError("unknown forensics mode")
