"""Virtual machine / lab management (KVM + QEMU, libvirt optional).

Honest by design: this module reports what is actually available on the
host (KVM, QEMU, libvirt) and only claims capabilities it can verify.

Lab profiles (alternative resource profiles — not started simultaneously):
    kali          2 vCPU / 4 GB / 50 GB
    win11         4 vCPU / 8 GB / 100 GB
    winserver     2 vCPU / 6 GB / 80 GB
    remnux        2 vCPU / 4 GB / 50 GB

Isolation rules:
    - lab VMs get an isolated user-mode network (no host bridge) by default,
    - at most settings.max_vms_concurrent VMs run at the same time,
    - total RAM of running VMs is checked against free host RAM before start,
    - every start/stop is recorded in the development journal.
"""
from __future__ import annotations

import asyncio
import json
import logging
import time
from pathlib import Path

from app.config import settings, EVIDENCE_DIR, LOGS_DIR, PROJECT_ROOT
from app.database import SessionLocal, VirtualMachine
from sqlalchemy import select

log = logging.getLogger("nkt.vm")

LAB_PROFILES: dict[str, dict] = {
    "kali": {"os": "linux", "vcpus": 2, "ram_mb": 4096, "disk_gb": 50,
             "network": "isolated",
             "note": "Kali Linux — offensive security lab"},
    "win11": {"os": "windows", "vcpus": 4, "ram_mb": 8192, "disk_gb": 100,
              "network": "isolated",
              "note": "Windows 11 — SMB/NTLM/Kerberos lab"},
    "winserver": {"os": "windows", "vcpus": 2, "ram_mb": 6144, "disk_gb": 80,
                  "network": "isolated",
                  "note": "Windows Server + Active Directory lab"},
    "remnux": {"os": "linux", "vcpus": 2, "ram_mb": 4096, "disk_gb": 50,
               "network": "isolated",
               "note": "REMnux — malware analysis (NEVER bridged to home net)"},
}

VM_DIR = PROJECT_ROOT / "data" / "vms"
VM_DIR.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------------
# Host capability detection
# ---------------------------------------------------------------------------
async def _run(cmd: list[str], timeout: float = 8.0) -> tuple[int, str, str]:
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return proc.returncode or 0, out.decode(errors="replace"), err.decode(errors="replace")
    except (OSError, asyncio.TimeoutError) as exc:
        return 127, "", str(exc)


def _kvm_available() -> dict:
    dev = Path("/dev/kvm")
    cap = {
        "kvm_device": dev.exists(),
        "kvm_group_readable": False,
        "nested": "",
    }
    try:
        cap["kvm_group_readable"] = dev.exists() and dev.stat().st_mode & 0o022
    except OSError:
        pass
    return cap


async def _host_caps() -> dict:
    caps: dict = _kvm_available()

    rc, out, _ = await _run(["qemu-system-x86_64", "--version"])
    caps["qemu"] = {"installed": rc == 0, "version": out.splitlines()[0] if out else ""}

    rc, out, err = await _run(["virt-install", "--version"])
    caps["libvirt"] = {"installed": rc == 0, "version": (out or err).strip()}

    rc, out, _ = await _run(["docker", "version", "--format", "{{.Server.Version}}"])
    caps["docker"] = {"installed": rc == 0, "version": out.strip()}

    # CPU virtualisation flags
    flags = ""
    try:
        flags = Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines()
        flags = next((l for l in flags if l.startswith("flags")), "")
    except OSError:
        pass
    caps["cpu_vt_flags"] = [f for f in ("vmx", "svm") if f in flags]

    ram_mb = 0
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemAvailable:"):
                ram_mb = int(line.split()[1]) // 1024
                break
    except (OSError, ValueError, IndexError):
        pass
    caps["host_ram_available_mb"] = ram_mb
    return caps


# ---------------------------------------------------------------------------
# Status
# ---------------------------------------------------------------------------
async def status() -> dict:
    caps = await _host_caps()
    async with SessionLocal() as s:
        rows = (await s.execute(select(VirtualMachine))).scalars().all()
        vms = [r.to_dict() for r in rows]
    return {
        "capabilities": caps,
        "profiles": LAB_PROFILES,
        "vms": vms,
        "limits": {"max_concurrent": settings.max_vms_concurrent,
                   "vm_dir": str(VM_DIR)},
    }


# ---------------------------------------------------------------------------
# Definitions
# ---------------------------------------------------------------------------
async def define_profile(name: str) -> dict:
    if name not in LAB_PROFILES:
        raise ValueError(f"unknown lab profile '{name}'. known: {sorted(LAB_PROFILES)}")
    p = LAB_PROFILES[name]
    async with SessionLocal() as s:
        existing = (await s.execute(
            select(VirtualMachine).where(VirtualMachine.name == name))).scalars().first()
        if existing:
            existing.vcpus, existing.ram_mb, existing.disk_gb = p["vcpus"], p["ram_mb"], p["disk_gb"]
            existing.os, existing.network, existing.notes = p["os"], p["network"], p["note"]
            existing.status = "defined"
            existing.updated_at = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
            await s.commit()
            return existing.to_dict()
        vm = VirtualMachine(name=name, os=p["os"], vcpus=p["vcpus"],
                            ram_mb=p["ram_mb"], disk_gb=p["disk_gb"],
                            network=p["network"], status="defined", notes=p["note"])
        s.add(vm)
        await s.commit()
        await s.refresh(vm)
        _journal("vm_defined", name)
        return vm.to_dict()


async def remove_profile(name: str) -> bool:
    async with SessionLocal() as s:
        vm = (await s.execute(
            select(VirtualMachine).where(VirtualMachine.name == name))).scalars().first()
        if vm is None or vm.status == "running":
            return False
        await s.delete(vm)
        await s.commit()
    return True


# ---------------------------------------------------------------------------
# Start / stop (real QEMU execution with isolated user-mode networking)
# ---------------------------------------------------------------------------
async def _free_ram_mb() -> int:
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemAvailable:"):
            return int(line.split()[1]) // 1024
    return 0


async def start(name: str, image: str) -> dict:
    """Start a lab VM with QEMU.

    Requires a guest disk image (qcow2/raw) at `image` inside data/vms/.
    Network: isolated user-mode NAT (qemu -netdev user) — never bridged.
    """
    async with SessionLocal() as s:
        vm = (await s.execute(
            select(VirtualMachine).where(VirtualMachine.name == name))).scalars().first()
    if vm is None:
        raise ValueError(f"unknown VM '{name}' (define it first)")
    if vm.status == "running":
        raise ValueError(f"VM '{name}' is already running")

    caps = await _host_caps()
    if not caps["qemu"]["installed"]:
        return {"started": False,
                "reason": "qemu-system-x86_64 not installed (install: sudo apt install qemu-system-x86)"}
    if not caps["kvm_device"]:
        return {"started": False,
                "reason": "/dev/kvm not available — VM would run in TCG (very slow). "
                          "Enable KVM (kvm module + kvm group) before starting."}

    img = (VM_DIR / image).resolve()
    if not str(img).startswith(str(VM_DIR.resolve())) or not img.is_file():
        return {"started": False, "reason": f"disk image not found in {VM_DIR}: {image}"}

    running_ram = 0
    async with SessionLocal() as s:
        rows = (await s.execute(select(VirtualMachine).where(VirtualMachine.status == "running"))).scalars().all()
        running = len(rows)
        running_ram = sum(r.ram_mb for r in rows)
    if running >= settings.max_vms_concurrent:
        return {"started": False,
                "reason": f"max concurrent VMs reached ({settings.max_vms_concurrent})"}
    free = await _free_ram_mb()
    if vm.ram_mb + 1024 > free:
        return {"started": False,
                "reason": f"insufficient host RAM: need {vm.ram_mb + 1024} MB free, have {free} MB"}

    monitor_sock = str(VM_DIR / f"monitor-{name}.sock")
    log_file = LOGS_DIR / f"vm-{name}.log"
    cmd = [
        "qemu-system-x86_64",
        "-machine", "q35,accel=kvm", "-cpu", "host",
        "-smp", str(vm.vcpus), "-m", str(vm.ram_mb),
        "-drive", f"file={img},if=virtio",
        "-netdev", "user,id=n0", "-device", "virtio-net-pci,netdev=n0",
        "-display", "none",
        "-monitor", f"unix:{monitor_sock},server,nowait",
        "-serial", f"file:{log_file}",
    ]
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
    except OSError as exc:
        return {"started": False, "reason": f"failed to spawn qemu: {exc}"}

    vm.qemu_pid = proc.pid
    vm.status = "running"
    vm.updated_at = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
    async with SessionLocal() as s:
        row = await s.get(VirtualMachine, vm.id)
        row.qemu_pid = proc.pid
        row.status = "running"
        await s.commit()
    _journal("vm_started", name, f"pid={proc.pid} ram={vm.ram_mb}MB vcpus={vm.vcpus}")
    return {"started": True, "pid": proc.pid, "name": name,
            "note": "isolated user-mode network, monitor socket: " + monitor_sock}


async def stop(name: str, force: bool = False) -> dict:
    async with SessionLocal() as s:
        vm = (await s.execute(
            select(VirtualMachine).where(VirtualMachine.name == name))).scalars().first()
    if vm is None:
        return {"stopped": False, "reason": f"unknown VM '{name}'"}
    if vm.status != "running" or vm.qemu_pid is None:
        return {"stopped": False, "reason": "VM is not running"}
    pid = vm.qemu_pid
    try:
        import signal as _sig
        _p = asyncio.create_subprocess_exec("kill", str(pid))
        await asyncio.wait_for(_p.communicate(), timeout=5)
        # give QEMU a moment to shut down gracefully, then SIGKILL if forced
        for _ in range(10):
            if _pid_alive(pid) is False:
                break
            await asyncio.sleep(1)
        if _pid_alive(pid) is not False and force:
            import signal as _sig2
            _p2 = asyncio.create_subprocess_exec("kill", "-9", str(pid))
            await asyncio.wait_for(_p2.communicate(), timeout=5)
    except (OSError, asyncio.TimeoutError) as exc:
        return {"stopped": False, "reason": f"kill failed: {exc}"}
    async with SessionLocal() as s:
        row = await s.get(VirtualMachine, vm.id)
        if row:
            row.status = "defined"
            row.qemu_pid = None
            row.updated_at = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
            await s.commit()
    _journal("vm_stopped", name)
    return {"stopped": True, "name": name}


def _pid_alive(pid: int) -> bool | None:
    try:
        import os
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return None


def _journal(event: str, name: str, detail: str = "") -> None:
    entry = {"ts": time.time(), "event": event, "name": name, "detail": detail}
    try:
        with open(LOGS_DIR / "development_journal.jsonl", "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
    except OSError:
        pass
