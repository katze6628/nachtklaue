"""A. Network reconnaissance module.

Implemented:
- Host discovery via ICMP ping (no root required) and ARP table inspection
- TCP connect port inventory (async, scope-checked)
- Service name inference from common ports
- Scan persistence + JSON report export
- Scan comparison (diff between two scan results)

Requires root (not available in this sandbox): raw nmap, arp-scan,
tshark/tcpdump capture — detected via tool inventory and reported honestly.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import time
from datetime import datetime

from app.database import SessionLocal, ScanResult, utcnow
from app.services.scope import check_scope

MODULE = "network"

COMMON_PORTS = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    53: "dns", 80: "http", 110: "pop3", 135: "msrpc", 139: "netbios-ssn",
    143: "imap", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
    587: "submission", 636: "ldaps", 993: "imaps", 995: "pop3s",
    1433: "mssql", 1521: "oracle", 1723: "pptp", 3306: "mysql",
    3389: "rdp", 5432: "postgresql", 5900: "vnc", 6379: "redis",
    8080: "http-proxy", 8443: "https-alt", 9200: "elasticsearch",
    27017: "mongodb", 50070: "hdfs-namenode",
}

DEFAULT_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 389, 443,
                 445, 465, 587, 636, 993, 995, 1433, 1521, 3306, 3389,
                 5432, 5900, 6379, 8080, 8443, 9200, 27017]


async def _tcp_probe(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except (ConnectionError, OSError):
            pass
        return True
    except (OSError, asyncio.TimeoutError):
        return False


async def _banner_probe(host: str, port: int, timeout: float = 2.0) -> str:
    """Open a TCP connection and read the server's greeting (no bytes sent).

    Best-effort service identification for 'full' depth scans. Returns "" on
    any timeout/error. Purely passive — never sends data.
    """
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout)
    except (OSError, asyncio.TimeoutError):
        return ""
    try:
        data = await asyncio.wait_for(reader.read(120), timeout=timeout)
        return data.decode("utf-8", "replace").strip()
    except (asyncio.TimeoutError, OSError):
        return ""
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (ConnectionError, OSError):
            pass


async def _ping(host: str, count: int = 2, timeout: float = 1.0) -> dict:
    cmd = ["ping", "-c", str(count), "-W", str(int(timeout)), host]
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        await asyncio.wait_for(proc.communicate(), timeout=count * timeout + 2)
        return {"alive": proc.returncode == 0}
    except (OSError, asyncio.TimeoutError):
        return {"alive": False, "error": "ping failed"}


def _arp_table() -> list[dict]:
    try:
        text = open("/proc/net/arp").read()
    except OSError:
        return []
    entries = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 4:
            entries.append({"ip": parts[0], "mac": parts[3],
                            "hw_type": parts[1], "state": parts[4]})
    return entries


async def scan(target: str, ports: list[int] | None = None,
               ping: bool = True, depth: str = "quick") -> dict:
    """Scan a scope-checked host: ICMP + TCP connect inventory.

    depth: "quick"  -> fast connect probe, 1.0 s per port, no banner.
           "full"   -> longer 3.0 s timeout + passive banner read on open ports.
    """
    check_scope(target)
    host = (ipaddress.ip_network(target, strict=False).network_address
            if "/" in target else target)
    ports = ports or DEFAULT_PORTS
    full = depth == "full"
    probe_timeout = 3.0 if full else 1.0

    result: dict = {
        "target": target, "host": str(host), "depth": depth,
        "started_at": datetime.now().isoformat(),
        "method": ("icmp-ping + async tcp-connect" + (" + passive banner"
                     if full else "")),
        "icmp": {}, "ports": [], "summary": {},
    }
    if ping:
        result["icmp"] = await _ping(str(host))

    t0 = time.monotonic()
    checks = [asyncio.create_task(_tcp_probe(str(host), p,
                                             timeout=probe_timeout))
              for p in ports]
    for port, coro in zip(ports, checks):
        try:
            open_now = await asyncio.wait_for(coro, timeout=probe_timeout + 4)
        except asyncio.TimeoutError:
            open_now = False
        if open_now:
            entry = {"port": port, "state": "open",
                     "service": COMMON_PORTS.get(port, "unknown")}
            if full:
                entry["banner"] = await _banner_probe(str(host), port)
            result["ports"].append(entry)
    result["scan_duration_s"] = round(time.monotonic() - t0, 2)
    result["summary"] = {
        "hosts_up": int(result.get("icmp", {}).get("alive", False)),
        "ports_open": len(result["ports"]),
        "ports_checked": len(ports),
        "services": sorted({p["service"] for p in result["ports"]}),
    }

    async with SessionLocal() as s:
        rec = ScanResult(kind="network", target=target,
                         started_at=utcnow(), finished_at=utcnow(),
                         status="done", data=json.dumps(result))
        s.add(rec)
        await s.commit()
        result["scan_id"] = rec.id
    return result


async def discover_subnet(cidr: str, ports: list[int] | None = None,
                          max_hosts: int = 32) -> dict:
    """Sweep a private CIDR: ping each host, port-scan the survivors."""
    net = ipaddress.ip_network(check_scope(cidr), strict=False)
    hosts = [str(ip) for ip in net.hosts()][:max_hosts]
    report: dict = {
        "target": cidr, "hosts_checked": len(hosts), "hosts_up": [],
        "down": [], "scans": {}, "started_at": datetime.now().isoformat(),
    }
    # parallel ping sweep (concurrency-limited)
    sem = asyncio.Semaphore(16)

    async def probe(ip: str) -> str:
        async with sem:
            r = await _ping(ip, count=1, timeout=0.6)
            return ip if r.get("alive") else ""

    results = await asyncio.gather(*(probe(ip) for ip in hosts))
    for ip, alive in zip(hosts, results):
        (report["hosts_up"] if alive else report["down"]).append(ip)

    # port inventory of live hosts
    for ip in report["hosts_up"]:
        try:
            r = await scan(ip, ports=ports, ping=False)
            report["scans"][ip] = r
        except Exception as exc:  # noqa: BLE001
            report["scans"][ip] = {"error": str(exc)}
    report["finished_at"] = datetime.now().isoformat()
    async with SessionLocal() as s:
        rec = ScanResult(kind="network-sweep", target=cidr,
                         started_at=utcnow(), finished_at=utcnow(),
                         status="done", data=json.dumps(report, default=str))
        s.add(rec)
        await s.commit()
        report["scan_id"] = rec.id
    return report


async def compare(scan_a: int, scan_b: int) -> dict:
    """Diff two persisted network scans."""
    async with SessionLocal() as s:
        a = await s.get(ScanResult, scan_a)
        b = await s.get(ScanResult, scan_b)
        if a is None or b is None:
            raise ValueError("scan not found")
        da, db = json.loads(a.data), json.loads(b.data)
    pa = {p["port"] for p in da.get("ports", [])}
    pb = {p["port"] for p in db.get("ports", [])}
    return {
        "scan_a": {"id": scan_a, "target": da.get("target")},
        "scan_b": {"id": scan_b, "target": db.get("target")},
        "newly_open": sorted(pb - pa),
        "closed": sorted(pa - pb),
        "unchanged": sorted(pa & pb),
    }


def _handler(task_id: int, payload: dict):
    """Task-engine entry: payload = {mode: scan|sweep|compare, ...}"""
    mode = payload.get("mode", "scan")
    if mode == "scan":
        return scan(payload["target"], ports=payload.get("ports"))
    if mode == "sweep":
        return discover_subnet(payload["target"],
                               ports=payload.get("ports"),
                               max_hosts=payload.get("max_hosts", 32))
    if mode == "compare":
        return compare(payload["scan_a"], payload["scan_b"])
    raise ValueError(f"unknown network mode: {mode}")


async def list_scans(kind: str = "network", limit: int = 25) -> list[dict]:
    from sqlalchemy import select
    async with SessionLocal() as s:
        res = await s.execute(
            select(ScanResult).where(ScanResult.kind.like(kind + "%"))
            .order_by(ScanResult.id.desc()).limit(limit))
        return [r.to_dict() for r in res.scalars().all()]
