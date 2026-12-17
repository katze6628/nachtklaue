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

    def to_dict(self) -> dict:
        return {
            "name": self.name, "available": self.available,
            "temp_c": self.temp_c, "use_pct": self.use_pct,
            "vram_used_mb": self.vram_used_mb,
            "vram_total_mb": self.vram_total_mb,
            "error": self.error,
        }


async def _run(cmd: list[str], timeout: float = 10.0) -> tuple[int, str, str]:
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, err = await asyncio.wait_for(proc.communicate(), timeout)
        return proc.returncode or 0, out.decode(errors="replace"), err.decode(errors="replace")
    except (asyncio.TimeoutError, OSError) as exc:
        return 124, "", str(exc)


def _probe_rocm() -> GpuState:
    rocm_smi = shutil.which("rocm-smi")
    if not rocm_smi:
        return GpuState(name="unknown", available=False, error="rocm-smi not found")
    try:
        rc, out, err = _run_sync_fallback([
            rocm_smi, "--showproductname", "--showuse", "--showmemuse", "--showtemp"])
        text = out + "\n" + err
    except Exception as exc:  # noqa: BLE001
        return GpuState(name="unknown", available=False, error=str(exc))

    name = "unknown"
    m = re.search(r"Card Series:\s*(.+)", text)
    if m:
        name = m.group(1).strip()
    temp = use = None
    vram_used = vram_total = None
    m = re.search(r"Temperature \(Sensor edge\) \(C\):\s*([\d.]+)", text)
    if m:
        temp = float(m.group(1))
    m = re.search(r"GPU use \(%\):\s*(\d+)", text)
    if m:
        use = float(m.group(1))
    # VRAM: sysfs reports absolute bytes
    mem_total = _read_sys("/sys/class/drm/card0/device/mem_info_vram_total")
    mem_used = _read_sys("/sys/class/drm/card0/device/mem_info_vram_used")
    if mem_total:
        try:
            vram_total = int(mem_total) // (1024 * 1024)
            if mem_used:
                vram_used = int(mem_used) // (1024 * 1024)
        except ValueError:
            pass
    return GpuState(name=name, available=True, temp_c=temp, use_pct=use,
                    vram_used_mb=vram_used, vram_total_mb=vram_total)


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
    gpu = await asyncio.to_thread(_probe_rocm)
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
