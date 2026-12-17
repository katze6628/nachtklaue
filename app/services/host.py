"""Host monitoring: CPU, RAM, GPU (ROCm), storage, processes.

Pure read-only probing. GPU data comes from /sys + rocm-smi when available.
All functions are safe to call frequently (dashboard polls every few seconds).
"""
from __future__ import annotations

import asyncio
import os
import re
import shutil
import time
from pathlib import Path
from dataclasses import dataclass

from app.config import settings

_proc_stat_prev: tuple[float, float] | None = None
_prev_ts: float | None = None


def _read_sys(path: str) -> str | None:
    try:
        return Path(path).read_text().strip()
    except OSError:
        return None


def _cpus():
    text = _read_sys("/proc/cpuinfo") or ""
    model = ""
    cores = set()
    for line in text.splitlines():
        if line.startswith("model name"):
            model = line.split(":", 1)[1].strip()
        if line.startswith("processor"):
            cores.add(line.split(":", 1)[1].strip())
    return model, len(cores) or 1


@dataclass
class GpuState:
    name: str
    available: bool
    temp_c: float | None = None
    use_pct: float | None = None
    vram_used_mb: int | None = None
    vram_total_mb: int | None = None
    error: str = ""
    source: str = "none"  # "rocm-smi" | "sysfs" | "none"

    def to_dict(self) -> dict:
        return {
            "name": self.name, "available": self.available,
            "temp_c": self.temp_c, "use_pct": self.use_pct,
            "vram_used_mb": self.vram_used_mb,
            "vram_total_mb": self.vram_total_mb,
            "error": self.error,
            "source": self.source,
        }


async def _run(cmd: list[str], timeout: float = 10.0) -> tuple[int, str, str]:
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, err = await asyncio.wait_for(proc.communicate(), timeout)
        return proc.returncode or 0, out.decode(errors="replace"), err.decode(errors="replace")
    except (asyncio.TimeoutError, OSError) as exc:
        return 124, "", str(exc)


def _probe_gpu() -> GpuState:
    """GPU state: prefer rocm-smi (richest data); if the ROCm userspace is
    absent, fall back to a pure sysfs read so monitoring still works on a
    stock Debian driver (amdgpu) with no extra packages.

    Returns a GpuState whose ``available`` is True whenever at least the
    device is detected, and whose ``source`` records how we got the data
    so the UI can show an honest 'rocm-smi' vs 'sysfs (fallback)' badge.
    """
    rocm_smi = shutil.which("rocm-smi")
    if rocm_smi:
        try:
            rc, out, err = _run_sync_fallback([
                rocm_smi, "--showproductname", "--showuse", "--showmemuse", "--showtemp"])
            text = out + "\n" + err
            name = "unknown"
            m = re.search(r"Card Series:\s*(.+)", text)
            if m:
                name = m.group(1).strip()
            temp = use = None
            m = re.search(r"Temperature \(Sensor edge\) \(C\):\s*([\d.]+)", text)
            if m:
                temp = float(m.group(1))
            m = re.search(r"GPU use \(%\):\s*(\d+)", text)
            if m:
                use = float(m.group(1))
            vram_total, vram_used = _sysfs_vram_mb()
            # rocm-smi sometimes reports a multi-model series string; if the
            # PCI id is a known SKU, prefer the concrete model name.
            name = _refine_name(name)
            if name != "unknown" or temp is not None or use is not None:
                return GpuState(name=name, available=True, temp_c=temp, use_pct=use,
                                vram_used_mb=vram_used, vram_total_mb=vram_total,
                                error="", source="rocm-smi")
            # rocm-smi present but returned nothing useful -> fall through to sysfs
        except Exception:  # noqa: BLE001
            pass  # fall through to sysfs

    return _probe_gpu_sysfs()


def _refine_name(name: str) -> str:
    """If a probe returned a generic/multi-model string, map the concrete SKU
    from the amdgpu sysfs label or PCI device id."""
    if name and name != "unknown":
        label = _read_sys("/sys/class/drm/card0/label") or ""
        if label and label not in ("card0", "amdgpu"):
            return label
        dev_id = _pci_device_id()
        if dev_id and dev_id in _AMD_PCI_NAMES:
            return _AMD_PCI_NAMES[dev_id]
    return name


def _pci_device_id() -> str:
    uevent = _read_sys("/sys/class/drm/card0/device/uevent") or ""
    for line in uevent.splitlines():
        if line.startswith("PCI_ID="):
            return line.split("=", 1)[1].split(" ")[0].lower().rsplit(":", 1)[-1]
    return ""


def _sysfs_vram_mb() -> tuple[int | None, int | None]:
    total = _read_sys("/sys/class/drm/card0/device/mem_info_vram_total")
    used = _read_sys("/sys/class/drm/card0/device/mem_info_vram_used")
    try:
        t = int(total) // (1024 * 1024) if total else None
        u = int(used) // (1024 * 1024) if used else None
        return t, u
    except ValueError:
        return None, None


# PCI device IDs for common AMD Radeon GPUs (vendor 1002). Fallback name table
# for hosts without a rocm-smi product-name string.
_AMD_PCI_NAMES = {
    "744c": "Radeon RX 7900 XTX",
    "744d": "Radeon RX 7900 XT",
    "73bf": "Radeon RX 7800 XT",
    "73c0": "Radeon RX 7800 XT",
    "74a0": "Radeon RX 7600",
    "73ef": "Radeon RX 7700 XT",
}


def _list_dir(path: str) -> list[str]:
    """Sorted entry names of a directory, or [] if missing/unreadable.
    Isolated so tests can stub directory listing without touching the disk."""
    try:
        return sorted(p.name for p in Path(path).iterdir())
    except OSError:
        return []


def _probe_gpu_sysfs() -> GpuState:
    base = "/sys/class/drm/card0/device"
    if _read_sys(f"{base}/mem_info_vram_total") is None and not _list_dir(f"{base}/hwmon"):
        # No amdgpu card0 at all.
        return GpuState(name="unknown", available=False,
                        error="no amdgpu sysfs (card0) found and rocm-smi absent",
                        source="sysfs")

    # Name: prefer amdgpu's label, else map the PCI device id.
    label = _read_sys("/sys/class/drm/card0/label") or ""
    dev_id = _pci_device_id()
    if label and label not in ("card0", "amdgpu"):
        name = label
    elif dev_id in _AMD_PCI_NAMES:
        name = _AMD_PCI_NAMES[dev_id]
    else:
        name = f"AMD GPU ({dev_id})" if dev_id else "AMD GPU"

    # Temperature: hwmon temp1_input is in millidegrees C.
    temp = None
    hwmon_dir = f"{base}/hwmon"
    for hm in _list_dir(hwmon_dir):
        t = _read_sys(f"{hwmon_dir}/{hm}/temp1_input")
        if t:
            try:
                temp = round(int(t) / 1000.0, 1)
                break
            except ValueError:
                continue

    # Utilisation: amdgpu exposes gpu_busy_percent.
    use = None
    b = _read_sys(f"{base}/gpu_busy_percent")
    if b:
        try:
            use = float(b)
        except ValueError:
            pass

    vram_total, vram_used = _sysfs_vram_mb()
    available = bool(name) or temp is not None or use is not None or vram_total is not None
    err = "" if available else "amdgpu detected but exposed no readable sensors"
    return GpuState(name=name, available=available, temp_c=temp, use_pct=use,
                    vram_used_mb=vram_used, vram_total_mb=vram_total, error=err,
                    source="sysfs")


def _run_sync_fallback(cmd: list[str], timeout: float = 10.0) -> tuple[int, str, str]:
    import subprocess
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout)
        return p.returncode, p.stdout.decode(errors="replace"), p.stderr.decode(errors="replace")
    except (subprocess.TimeoutExpired, OSError) as exc:
        return 124, "", str(exc)


def _cpu_load() -> tuple[float, float, float]:
    try:
        a, b, c = os.getloadavg()
        return a, b, c
    except OSError:
        return 0.0, 0.0, 0.0


def _cpu_util_percent() -> float | None:
    """Instantaneous CPU utilisation from /proc/stat deltas."""
    global _proc_stat_prev, _prev_ts
    text = _read_sys("/proc/stat")
    if not text:
        return None
    line = text.splitlines()[0]  # cpu  user nice system idle iowait irq softirq steal ...
    fields = [int(x) for x in line.split()[1:]]
    idle = fields[3] + (fields[4] if len(fields) > 4 else 0)
    total = sum(fields)
    now = time.monotonic()
    util = None
    if _proc_stat_prev is not None and _prev_ts is not None:
        d_total = total - _proc_stat_prev[0]
        d_idle = idle - _proc_stat_prev[1]
        dt = max(now - _prev_ts, 1e-9)
        if d_total > 0:
            util = max(0.0, min(100.0, 100.0 * (1.0 - d_idle / d_total)))
    _proc_stat_prev = (total, idle)
    _prev_ts = now
    return util


def _mem_info() -> dict:
    info = {}
    text = _read_sys("/proc/meminfo") or ""
    for line in text.splitlines():
        key, _, rest = line.partition(":")
        info[key.strip()] = int(rest.strip().split()[0])  # kB
    total = info.get("MemTotal", 0)
    avail = info.get("MemAvailable", info.get("MemFree", 0))
    return {
        "total_mb": total // 1024,
        "available_mb": avail // 1024,
        "used_mb": (total - avail) // 1024,
        "used_pct": round(100.0 * (total - avail) / total, 1) if total else 0.0,
        "swap_total_mb": info.get("SwapTotal", 0) // 1024,
        "swap_used_mb": (info.get("SwapTotal", 0) - info.get("SwapFree", 0)) // 1024,
    }


def _disk_info() -> dict:
    st = shutil.disk_usage("/")
    return {
        "total_gb": round(st.total / 1e9, 1),
        "used_gb": round(st.used / 1e9, 1),
        "free_gb": round(st.free / 1e9, 1),
        "used_pct": round(100.0 * st.used / st.total, 1) if st.total else 0.0,
    }


def _top_processes(limit: int = 8) -> list[dict]:
    procs = []
    for pid_dir in Path("/proc").iterdir():
        if not pid_dir.name.isdigit():
            continue
        try:
            stat = (pid_dir / "stat").read_text()
            comm = (pid_dir / "comm").read_text().strip()
            body = stat.split(") ", 1)[1].split()
            # fields after comm: state(0) ppid(1) ... utime(11) stime(12) ... rss(21)
            utime = int(body[11]); stime = int(body[12])
            rss = int(body[21]) * 4096
            procs.append({"pid": int(pid_dir.name), "name": comm,
                          "cpu_ticks": utime + stime, "mem_mb": round(rss / 1e6, 1)})
        except (OSError, IndexError, ValueError):
            continue
    procs.sort(key=lambda p: p["cpu_ticks"], reverse=True)
    return procs[:limit]


async def full_snapshot() -> dict:
    cpu_model, cpu_count = _cpus()
    load1, load5, load15 = _cpu_load()
    mem = _mem_info()
    disk = _disk_info()
    util = _cpu_util_percent()
    gpu = await asyncio.to_thread(_probe_gpu)
    top = await asyncio.to_thread(_top_processes)
    return {
        "timestamp": time.time(),
        "cpu": {
            "model": cpu_model, "cores": cpu_count,
            "load1": load1, "load5": load5, "load15": load15,
            "utilization_pct": util,
        },
        "memory": mem,
        "disk": disk,
        "gpu": gpu.to_dict(),
        "top_processes": top,
        "limits": {
            "worker_cpu_percent_max": settings.worker_cpu_percent_max,
            "worker_ram_mb_max": settings.worker_ram_mb_max,
        },
    }
