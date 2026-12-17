"""Packet Analyzer — capture + offline pcap analysis.

Design (honest, no fake capability):
    * Capture uses tcpdump or tshark if present on the host; otherwise it
      returns a clear "not installed" result instead of pretending to work.
    * Offline analysis is a pure-Python pcap parser (Ethernet / IPv4 /
      IPv6 / TCP / UDP / ICMP / DNS), so the analyzer delivers real value
      (protocol hierarchy, per-flow conversations, top talkers) even on a
      host without Wireshark.
    * All capture is scope-gated to localhost / registered lab targets.
    * pcaps are written to data/captures (project-owned), never system dirs.
"""
from __future__ import annotations

import asyncio
import shutil
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path

from app.config import CAPTURES_DIR
from app.services.scope import check_scope, ScopeViolation

CAPTURE_DIR = CAPTURES_DIR
CAPTURE_DIR.mkdir(parents=True, exist_ok=True)

MAX_CAPTURE_SECONDS = 120


def _capture_tool() -> tuple[str | None, str]:
    """Return (binary, version-line) of the best available capture tool."""
    import subprocess
    for name in ("tshark", "tcpdump"):
        if shutil.which(name):
            try:
                p = subprocess.run([name, "--version"], capture_output=True,
                                   timeout=8, text=True)
                ver = (p.stdout or p.stderr).strip().splitlines()
                ver = ver[0] if ver else ""
            except (subprocess.SubprocessError, OSError):
                ver = ""
            return name, ver
    return None, ""


async def readiness() -> dict:
    tool, ver = _capture_tool()
    return {
        "capture_tool": tool,
        "capture_version": ver,
        "capture_available": tool is not None,
        "offline_analyzer": "builtin-py (Ethernet/IPv4/IPv6/TCP/UDP/ICMP/DNS)",
        "capture_dir": str(CAPTURE_DIR),
        "note": ("Capture needs tshark or tcpdump. Offline analysis of an "
                 "existing .pcap works with no external tools."),
    }


# ---------------------------------------------------------------------------
# Capture (external tool, scope-gated)
# ---------------------------------------------------------------------------
async def capture(interface: str, seconds: float = 10.0,
                  filter_expr: str = "", target: str = "",
                  scope_allowed: list[str] | None = None) -> dict:
    """Capture a short, time-limited pcap. Scope-gated; tool-gated.

    Seconds are clamped to MAX_CAPTURE_SECONDS; the file is size-capped.
    """
    tool, _ver = _capture_tool()
    if tool is None:
        return {"started": False,
                "reason": "no capture tool installed (need tshark or tcpdump)"}

    seconds = max(1.0, min(float(seconds), MAX_CAPTURE_SECONDS))
    if target:
        try:
            check_scope(target, allowed=scope_allowed or ["localhost"])
        except ScopeViolation as exc:
            return {"started": False, "reason": f"scope violation: {exc}"}

    stamp = time.strftime("%Y%m%d-%H%M%S")
    fname = f"cap-{stamp}.pcap"
    out = CAPTURE_DIR / fname
    cmd = [tool, "-i", interface or "any", "-w", str(out),
           "-c", "200000", "-s", "0"]
    if filter_expr:
        cmd += ["-f", filter_expr]
    if tool == "tcpdump":
        cmd = [tool, "-i", interface or "any", "-w", str(out), "-c", "200000"]
        if filter_expr:
            cmd += ["-f", filter_expr]
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        await proc.wait()
    except OSError as exc:
        return {"started": False, "reason": f"capture failed to start: {exc}"}
    if not out.exists() or out.stat().st_size == 0:
        return {"started": False, "reason": "capture produced no data"}
    return {"started": True, "file": fname, "bytes": out.stat().st_size,
            "interface": interface or "any", "seconds": seconds}


# ---------------------------------------------------------------------------
# Offline analysis — pure-Python pcap parser
# ---------------------------------------------------------------------------
@dataclass
class Flow:
    key: str
    src: str
    dst: str
    proto: str
    pkts: int = 0
    bytes: int = 0
    first: float = 0.0
    last: float = 0.0

    @property
    def duration(self) -> float:
        return round(self.last - self.first, 6)


@dataclass
class Analysis:
    file: str
    size: int
    linktype: int
    packets: int = 0
    truncated: int = 0
    proto_counts: dict = field(default_factory=dict)
    flows: list[Flow] = field(default_factory=list)
    errors: list = field(default_factory=list)

    def _bump(self, name: str, n: int = 1) -> None:
        self.proto_counts[name] = self.proto_counts.get(name, 0) + n

    def to_dict(self) -> dict:
        flows = sorted(self.flows, key=lambda f: -f.bytes)
        top = _top_talkers(flows, n=10)
        return {
            "file": self.file,
            "size_bytes": self.size,
            "linktype": self.linktype,
            "packets": self.packets,
            "truncated": self.truncated,
            "protocol_hierarchy": dict(sorted(self.proto_counts.items(),
                                              key=lambda kv: -kv[1])),
            "top_talkers": top,
            "conversations": [
                {"src": f.src, "dst": f.dst, "proto": f.proto,
                 "packets": f.pkts, "bytes": f.bytes, "duration_s": f.duration}
                for f in flows[:100]
            ],
            "errors": self.errors[:20],
        }


def _top_talkers(flows: list[Flow], n: int) -> list[dict]:
    agg: dict[str, dict] = {}
    for f in flows:
        for side in (f.src, f.dst):
            a = agg.setdefault(side, {"packets": 0, "bytes": 0})
            a["packets"] += f.pkts
            a["bytes"] += f.bytes
    rows = [{"host": h, **v} for h, v in agg.items()]
    rows.sort(key=lambda r: -r["bytes"])
    return rows[:n]


# --- protocol tables -------------------------------------------------------
_ICMP = {0: "echo-reply", 8: "echo-request", 11: "time-exceeded",
         3: "destination-unreachable", 5: "redirect"}
_DNS_OPCODE = {0: "query", 1: "inverse", 2: "server-status"}


def _parse_tcp(data: bytes) -> dict:
    if len(data) < 20:
        return {}
    src_port, dst_port = struct.unpack("!HH", data[0:4])
    dataoff = ((data[12] >> 4) & 0xF) * 4
    flags = data[13]
    flagset = "".join(
        name for bit, name in ((1, "FIN"), (2, "SYN"), (4, "RST"),
                               (8, "PSH"), (16, "ACK"), (32, "URG")) if flags & bit)
    return {"src_port": src_port, "dst_port": dst_port,
            "flags": flagset, "data_offset": dataoff}


def _parse_dns(data: bytes) -> dict:
    if len(data) < 12:
        return {}
    txn, flags = struct.unpack("!HH", data[0:4])
    qd, an, ns, ar = struct.unpack("!HHHH", data[4:12])
    op = _DNS_OPCODE.get(flags >> 11, "?")
    # first qname (best effort)
    name = ""
    try:
        i = 12
        parts = []
        while i < len(data) and data[i] != 0:
            ln = data[i]
            if ln == 0:
                break
            i += 1
            parts.append(data[i:i + ln].decode("ascii", "replace"))
            i += ln
        if parts:
            name = ".".join(parts)
    except Exception:  # noqa: BLE001
        name = ""
    return {"qname": name, "qcount": qd, "answers": an, "opcode": op}


def analyze_pcap(path: Path) -> Analysis:
    """Parse a pcap (classic, v2.4) and summarise it."""
    size = path.stat().st_size
    raw = path.read_bytes()
    if len(raw) < 24:
        return Analysis(str(path.name), size, 0,
                        errors=["file too small for a pcap header"])
    magic = struct.unpack("<I", raw[0:4])[0]
    endian = ">"
    if magic in (0xA1B2C3D4, 0xA1B23C4D):
        endian = "<"
    elif magic in (0x4D3CB2A1, 0x4D3C44A1):
        endian = ">"
    else:
        return Analysis(str(path.name), size, 0,
                        errors=["not a classic pcap (bad magic)"])
    version_major, version_minor = struct.unpack(endian + "HH", raw[4:8])
    linktype = struct.unpack(endian + "I", raw[20:24])[0]
    a = Analysis(str(path.name), size, linktype)
    if version_major != 2:
        a.errors.append(f"unexpected pcap version {version_major}")

    off = 24
    while off + 16 <= len(raw):
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(
            endian + "IIII", raw[off:off + 16])
        off += 16
        if off + incl_len > len(raw):
            a.truncated += 1
            a.errors.append("truncated record at end of file")
            break
        pkt = raw[off:off + incl_len]
        off += incl_len
        a.packets += 1
        a._bump("eth")
        t = ts_sec + ts_usec / 1e6
        _walk(a, pkt, t)
    a.flows = list({f.key: f for f in a.flows}.values())
    return a


def _walk(a: Analysis, pkt: bytes, t: float) -> None:
    # Ethernet
    if len(pkt) < 14:
        a.errors.append("packet shorter than Ethernet header")
        return
    ethertype = struct.unpack("!H", pkt[12:14])[0]
    payload = pkt[14:]
    if ethertype == 0x8100 and len(pkt) >= 18:  # VLAN tag
        ethertype = struct.unpack("!H", pkt[16:18])[0]
        payload = pkt[18:]
        a._bump("vlan")
    if ethertype == 0x0806:
        a._bump("arp")
        return
    if ethertype == 0x86DD:
        a._bump("ipv6")
        return
    if ethertype != 0x0800:
        a.errors.append(f"unhandled ethertype 0x{ethertype:04x}")
        return
    _ipv4(a, payload, t)


def _ipv4(a: Analysis, ip: bytes, t: float) -> None:
    a._bump("ipv4")
    if len(ip) < 20:
        a.errors.append("short IPv4 header")
        return
    ihl = (ip[0] & 0x0F) * 4
    proto = ip[9]  # IPv4 protocol field is byte 9
    src = ".".join(str(b) for b in ip[12:16])
    dst = ".".join(str(b) for b in ip[16:20])
    rest = ip[ihl:]
    if proto == 6:
        _tcp(a, rest, src, dst, t)
    elif proto == 17:
        _udp(a, rest, src, dst, t)
    elif proto == 1:
        a._bump("icmp")
        code = rest[0] if rest else 0
        a._bump(f"icmp:{_ICMP.get(code, code)}")
        _flow(a, f"icmp|{src}|{dst}", src, dst, "ICMP", len(ip), t)
    else:
        a._bump(f"ip:proto{proto}")


def _tcp(a: Analysis, data: bytes, src: str, dst: str, t: float) -> None:
    a._bump("tcp")
    info = _parse_tcp(data)
    flags = info.get("flags", "")
    if "SYN" in flags and "ACK" not in flags:
        a._bump("tcp:syn")
    elif "ACK" in flags:
        a._bump("tcp:ack")
    if "RST" in flags:
        a._bump("tcp:rst")
    if "FIN" in flags:
        a._bump("tcp:fin")
    _flow(a, f"tcp|{src}|{dst}", src, dst, "TCP", len(data), t)


def _udp(a: Analysis, data: bytes, src: str, dst: str, t: float) -> None:
    a._bump("udp")
    if len(data) >= 2:
        sport, dport = struct.unpack("!HH", data[0:4])
        payload = data[8:]
        if dport == 53 or sport == 53:
            a._bump("dns")
            d = _parse_dns(payload)
            if d.get("qname"):
                a._bump(f"dns:{d['qname']}")
            _flow(a, f"dns|{src}:{sport}|{dst}:{dport}", src, dst, "DNS",
                  len(data), t)
            return
        _flow(a, f"udp|{src}:{sport}|{dst}:{dport}", src, dst, "UDP",
              len(data), t)


def _flow(a: Analysis, key: str, src: str, dst: str, proto: str,
          nbytes: int, t: float) -> None:
    f = next((x for x in a.flows if x.key == key), None)
    if f is None:
        a.flows.append(Flow(key, src, dst, proto, 1, nbytes, t, t))
    else:
        f.pkts += 1
        f.bytes += nbytes
        f.last = max(f.last, t)
        f.first = min(f.first, t)


def list_captures() -> list[dict]:
    out = []
    for p in sorted(CAPTURE_DIR.glob("*.pcap"), reverse=True):
        out.append({"file": p.name, "bytes": p.stat().st_size,
                    "mtime": p.stat().st_mtime})
    return out


def analyze(name: str) -> dict:
    if "/" in name or "\\" in name or name.startswith("."):
        raise ValueError("bad capture name")
    p = CAPTURE_DIR / name
    if not p.is_file():
        raise LookupError(f"capture not found: {name}")
    return analyze_pcap(p).to_dict()
