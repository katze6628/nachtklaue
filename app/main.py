"""NACHTKLAUE — FastAPI application entry point.

Wires together:
- the autonomous task engine (with all security-module handlers),
- system / AI / task routers (pre-existing),
- per-module API routers (network, vuln, web, windows, linux, malware,
  exploit, password, forensics, adversary, virtualization, reports),
- WebSocket hub for live dashboard updates,
- static frontend (React build) when present.

Default binding: 127.0.0.1:8080 (localhost only, by design).
"""
from __future__ import annotations

import asyncio
import json
import logging
from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.config import settings, PROJECT_ROOT, REPORTS_DIR, LOGS_DIR
from app.database import Base, engine as db_engine, SessionLocal, ScanResult, Vulnerability
from app.agent.engine import engine
from app.ws import hub
from app.routers import ai as ai_router
from app.routers import system as system_router
from app.routers import tasks as tasks_router
from app.services.scope import check_scope, ScopeViolation
from app.modules import (
    adversary, combo_checker, exploit, forensics, google_dorks, linuxsec,
    malware, malware_lab, network, packets, password, traceless, vuln,
    websec, webcam, windows,
)
from app.modules import database_scanner
from app import vm

def _setup_logging() -> None:
    """Root logging with a rotating file handler (T-305).

    Captures app loggers and uvicorn's loggers (they propagate to root)
    into data/logs/nachtklaue.log, rotated at settings.log_max_bytes,
    keeping settings.log_backup_count backups. Console output is kept.
    """
    from logging.handlers import RotatingFileHandler
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(name)s %(levelname)s %(message)s")
    stream = logging.StreamHandler()
    stream.setFormatter(fmt)
    root.addHandler(stream)
    try:
        fh = RotatingFileHandler(
            LOGS_DIR / "nachtklaue.log",
            maxBytes=settings.log_max_bytes,
            backupCount=settings.log_backup_count,
            encoding="utf-8")
        fh.setFormatter(fmt)
        root.addHandler(fh)
    except OSError:
        pass  # read-only logs dir: console still works
    # uvicorn configures its own loggers with propagate=False; capture them
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        logging.getLogger(name).propagate = True


_setup_logging()
log = logging.getLogger("nkt.main")


# ---------------------------------------------------------------------------
# Lifespan
# ---------------------------------------------------------------------------
@asynccontextmanager
async def lifespan(_: FastAPI):
    async with db_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    await engine.start()
    # initial tool inventory scan (non-blocking)
    asyncio.create_task(_initial_tool_scan())
    # periodic hardware broadcast so the dashboard stays live
    bcast_task = asyncio.create_task(_hardware_broadcast())
    log.info("NACHTKLAUE backend ready on %s:%d", settings.host, settings.port)
    yield
    bcast_task.cancel()
    try:
        await bcast_task
    except asyncio.CancelledError:
        pass
    await engine.shutdown()
    await db_engine.dispose()


async def _initial_tool_scan() -> None:
    from app.services import tools
    try:
        results = await tools.rescan()
        log.info("tool rescan complete: %d scanned", len(results))
    except Exception:  # noqa: BLE001
        log.exception("initial tool rescan failed")


async def _hardware_broadcast() -> None:
    from app.services import host
    while True:
        try:
            snap = await host.full_snapshot()
            await hub.broadcast("hardware", snap)
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(10)


app = FastAPI(title="NACHTKLAUE", version="1.0.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[f"http://{settings.host}:{settings.port}"],
    allow_methods=["*"], allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Register all security-module handlers with the task engine
# ---------------------------------------------------------------------------
for _mod in (network, vuln, websec, windows, linuxsec, malware,
             malware_lab, exploit, password, forensics, adversary, traceless,
             combo_checker, google_dorks, webcam):
    engine.register_handler(_mod.MODULE, _mod._handler)


async def _vm_handler(task_id: int, payload: dict):
    mode = payload.get("mode", "status")
    if mode == "status":
        return await vm.status()
    if mode == "define":
        return await vm.define_profile(payload["name"])
    raise ValueError(f"unknown vm mode: {mode}")


engine.register_handler("vm", _vm_handler)


# ---------------------------------------------------------------------------
# Pre-existing routers
# ---------------------------------------------------------------------------
app.include_router(ai_router.router)
app.include_router(system_router.router)
app.include_router(tasks_router.router)

# ---------------------------------------------------------------------------
# Traceless operations (identity concealment, traffic obfuscation, etc.)
# ---------------------------------------------------------------------------
traceless_router = APIRouter(prefix="/api/traceless", tags=["traceless"])


@traceless_router.get("/readiness")
async def traceless_readiness():
    """Check traceless module readiness."""
    return traceless.readiness()


@traceless_router.get("/capabilities")
async def traceless_capabilities():
    """List available traceless capabilities."""
    return {"capabilities": traceless.list_capabilities(), "safety": traceless.SAFETY}


class TracelessRunBody(BaseModel):
    kind: str = Field(default="vpn_chain", min_length=2, max_length=30)
    # VPN chain parameters
    hops: int | None = Field(default=None, ge=1, le=10)
    payload_size: int | None = Field(default=None, ge=64, le=65536)
    # Proxy chain parameters
    target_url: str | None = Field(default=None, max_length=500)
    proxy_count: int | None = Field(default=None, ge=1, le=10)
    user_agent: str | None = Field(default=None, max_length=500)
    # Traffic shaping parameters
    packet_count: int | None = Field(default=None, ge=1, le=1000)
    avg_packet_size: int | None = Field(default=None, ge=64, le=65536)
    bandwidth_limit_kbps: int | None = Field(default=None, ge=1, le=1000000)
    latency_ms: int | None = Field(default=None, ge=0, le=10000)
    # Identity obfuscation parameters
    base_identity: dict | None = Field(default=None)
    obfuscation_level: str | None = Field(default=None, max_length=20)
    # Fingerprint parameters
    count: int | None = Field(default=None, ge=1, le=100)
    template: str | None = Field(default=None, max_length=30)
    # Path diversion parameters
    target: str | None = Field(default=None, max_length=500)
    diversion_points: int | None = Field(default=None, ge=1, le=10)
    jitter_ms: int | None = Field(default=None, ge=0, le=1000)
    # Connection churn parameters
    connections: int | None = Field(default=None, ge=1, le=1000)
    duration_seconds: float | None = Field(default=None, ge=0.1, le=3600)
    churn_rate: float | None = Field(default=None, ge=0.0, le=1.0)
    # Circuit relay parameters
    relay_count: int | None = Field(default=None, ge=1, le=10)


@traceless_router.post("/run")
async def traceless_run(body: TracelessRunBody):
    """Run a traceless capability."""
    kwargs = {k: getattr(body, k) for k in
              ("hops", "payload_size", "target_url", "proxy_count", 
               "user_agent", "packet_count", "avg_packet_size",
               "bandwidth_limit_kbps", "latency_ms", "base_identity",
               "obfuscation_level", "count", "template", "target",
               "diversion_points", "jitter_ms", "connections",
               "duration_seconds", "churn_rate", "relay_count")
              if getattr(body, k) is not None}
    
    try:
        return await traceless.run_async(body.kind.lower(), **kwargs)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@traceless_router.get("/runs")
async def traceless_runs(limit: int = 25):
    """List recorded traceless simulation runs (all kinds)."""
    from sqlalchemy import select
    async with SessionLocal() as s:
        res = await s.execute(
            select(ScanResult).where(ScanResult.kind.like("traceless_%"))
            .order_by(ScanResult.id.desc()).limit(limit))
        return {"runs": [r.to_dict() for r in res.scalars().all()]}


app.include_router(traceless_router)


# ---------------------------------------------------------------------------
# WebSocket
# ---------------------------------------------------------------------------
@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    await hub.connect(ws)
    try:
        while True:
            await ws.receive_text()  # keep-alive / future control messages
    except WebSocketDisconnect:
        await hub.disconnect(ws)


# ---------------------------------------------------------------------------
# Network reconnaissance
# ---------------------------------------------------------------------------
net_router = APIRouter(prefix="/api/network", tags=["network"])


class ScanBody(BaseModel):
    target: str = Field(min_length=1, max_length=255)
    ports: list[int] = Field(default_factory=lambda: [22, 80, 443, 3389])
    depth: str = "quick"


@net_router.get("/scans")
async def net_scans(limit: int = 25):
    return {"scans": await network.list_scans(limit=limit)}


@net_router.get("/scans/{scan_id}")
async def net_scan_detail(scan_id: int):
    async with SessionLocal() as s:
        rec = await s.get(ScanResult, scan_id)
        if rec is None:
            raise HTTPException(404, "scan not found")
        return rec.to_dict()


@net_router.post("/scan")
async def net_scan(body: ScanBody):
    try:
        target = check_scope(body.target)
    except ScopeViolation as exc:
        raise HTTPException(403, f"outside authorised scope: {exc}")
    return await network.scan(target, ports=body.ports, depth=body.depth)


@net_router.post("/discover")
async def net_discover(cidr: str = Query(...), ports: list[int] = [22, 80, 443]):
    import ipaddress
    try:
        ipaddress.ip_network(cidr, strict=False)
        for net in cidr.split(","):
            ip = ipaddress.ip_address(net.strip().split("/")[0])
            check_scope(str(ip))
    except (ValueError, ScopeViolation) as exc:
        raise HTTPException(403, f"outside authorised scope: {exc}")
    return await network.discover_subnet(cidr, ports=ports)


@net_router.post("/compare")
async def net_compare(a: int, b: int):
    return await network.compare(a, b)


app.include_router(net_router)


# ---------------------------------------------------------------------------
# Vulnerability management
# ---------------------------------------------------------------------------
vuln_router = APIRouter(prefix="/api/vuln", tags=["vuln"])


class CveBody(BaseModel):
    cve: str = Field(min_length=4, max_length=20)
    title: str = ""
    description: str = ""
    cvss_score: float | None = None
    cvss_vector: str = ""
    cwe: str = ""
    affected: str = ""
    remediation: str = ""


@vuln_router.get("/inventory")
async def vuln_inventory(limit: int = 50):
    return {"vulnerabilities": await vuln.inventory(limit=limit)}


@vuln_router.get("/lookup/{cve}")
async def vuln_lookup(cve: str):
    try:
        return await vuln.lookup_cve(cve.upper())
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    except LookupError as exc:
        # "not found in NVD" vs. network failure — both map to a non-5xx.
        msg = str(exc)
        if msg.startswith(f"CVE {cve.upper()} not found"):
            raise HTTPException(404, msg)
        raise HTTPException(502, msg)


@vuln_router.post("")
async def vuln_add(body: CveBody):
    return await vuln.add_manual(
        body.cve.upper(), body.title, body.description,
        body.cvss_score, body.cvss_vector, body.cwe,
        body.affected, body.remediation)


@vuln_router.put("/{cve}/status")
async def vuln_status(cve: str, status: str, note: str = ""):
    if status not in ("open", "in-progress", "fixed", "accepted"):
        raise HTTPException(400, "invalid status")
    return await vuln.set_status(cve.upper(), status, note)


@vuln_router.get("/audit-requirements")
async def vuln_audit_requirements(path: str = Query(..., description="path to requirements.txt inside the project")):
    return await vuln.audit_requirements(path)


app.include_router(vuln_router)


# ---------------------------------------------------------------------------
# Web security
# ---------------------------------------------------------------------------
web_router = APIRouter(prefix="/api/web", tags=["web"])


class WebBody(BaseModel):
    target: str = Field(min_length=1, max_length=500)


@web_router.get("/scans")
async def web_scans(limit: int = 25):
    return {"scans": await network.list_scans(kind="web", limit=limit)}


@web_router.get("/scans/{scan_id}")
async def web_scan_detail(scan_id: int):
    async with SessionLocal() as s:
        rec = await s.get(ScanResult, scan_id)
        if rec is None or rec.kind != "web":
            raise HTTPException(404, "scan not found")
        return rec.to_dict()


@web_router.post("/scan")
async def web_scan(body: WebBody):
    try:
        target = check_scope(body.target)
    except ScopeViolation as exc:
        raise HTTPException(403, f"outside authorised scope: {exc}")
    return await websec.scan_web(target)


app.include_router(web_router)


# ---------------------------------------------------------------------------
# Windows / Active Directory
# ---------------------------------------------------------------------------
win_router = APIRouter(prefix="/api/windows", tags=["windows"])


@win_router.get("/readiness")
async def win_readiness():
    return await windows.readiness()


@win_router.get("/plan")
async def win_plan():
    return await windows.assessment_plan()


app.include_router(win_router)


# ---------------------------------------------------------------------------
# Linux security
# ---------------------------------------------------------------------------
linux_router = APIRouter(prefix="/api/linux", tags=["linux"])


@linux_router.post("/scan")
async def linux_scan():
    return await linuxsec.scan_linux()


@linux_router.get("/scans")
async def linux_scans(limit: int = 25):
    return {"scans": await network.list_scans(kind="linux", limit=limit)}


@linux_router.get("/scans/{scan_id}")
async def linux_scan_detail(scan_id: int):
    async with SessionLocal() as s:
        rec = await s.get(ScanResult, scan_id)
        if rec is None or rec.kind != "linux":
            raise HTTPException(404, "scan not found")
        return rec.to_dict()


app.include_router(linux_router)


# ---------------------------------------------------------------------------
# Malware research
# ---------------------------------------------------------------------------
mw_router = APIRouter(prefix="/api/malware", tags=["malware"])


class MwBody(BaseModel):
    path: str = Field(min_length=2, max_length=500)
    run_yara: bool = True


@mw_router.post("/analyze")
async def mw_analyze(body: MwBody):
    from pathlib import Path
    p = Path(body.path)
    if not p.is_file():
        raise HTTPException(404, f"file not found: {p}")
    # containment rule: samples must live inside the project or the
    # designated evidence area — never personal home directories.
    allowed_roots = (PROJECT_ROOT, )
    if not any(str(p.resolve()).startswith(str(r)) for r in allowed_roots):
        raise HTTPException(403, "samples must be placed inside the project directory")
    return await malware.analyze(str(p), run_yara=body.run_yara)


@mw_router.get("/analyses")
async def mw_analyses(limit: int = 25):
    return {"analyses": await malware.list_analyses(limit=limit)}


app.include_router(mw_router)


# ---------------------------------------------------------------------------
# Malware lab — confined, offline malware functionality (synthetic)
# ---------------------------------------------------------------------------
mlab_router = APIRouter(prefix="/api/malware-lab", tags=["malware-lab"])


class MlabRunBody(BaseModel):
    kind: str = Field(default="all", min_length=2, max_length=20)
    n_hosts: int | None = Field(default=None, ge=1, le=32)
    n_nodes: int | None = Field(default=None, ge=2, le=64)
    n_files: int | None = Field(default=None, ge=1, le=64)
    n_bots: int | None = Field(default=None, ge=1, le=32)
    max_generations: int | None = Field(default=None, ge=1, le=16)
    decrypt_after: bool = True
    use_loopback: bool = True
    seed: int | None = None


@mlab_router.get("/readiness")
async def mlab_readiness():
    return malware_lab.readiness()


@mlab_router.get("/capabilities")
async def mlab_capabilities():
    return {"capabilities": malware_lab.list_capabilities(), "safety": malware_lab.SAFETY}


@mlab_router.post("/run")
async def mlab_run(body: MlabRunBody):
    """Execute one capability (or 'all') — fully confined to the sandbox.

    These are genuinely functional malware behaviours operating on synthetic
    data only. Nothing touches the host or a third-party system; the botnet
    C2 binds to loopback. See each result's `safety` block for the invariants.
    """
    kwargs = {k: getattr(body, k) for k in
              ("n_hosts", "n_nodes", "n_files", "n_bots", "max_generations",
               "decrypt_after", "use_loopback", "seed")
              if getattr(body, k) is not None}
    try:
        return await malware_lab.run_async(body.kind.lower(), **kwargs)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@mlab_router.get("/runs")
async def mlab_runs(kind: str = "all", limit: int = 25):
    """List recorded lab runs (all malware-lab kinds, synthetic + real-world)."""
    from sqlalchemy import select
    kinds = ("malware_lab_worm", "malware_lab_ransomware", "malware_lab_credsteal",
             "malware_lab_spyware", "malware_lab_botnet",
             "rw_worm", "rw_ransomware", "rw_credsteal", "rw_spyware", "rw_botnet")
    async with SessionLocal() as s:
        res = await s.execute(
            select(ScanResult).where(ScanResult.kind.in_(kinds))
            .order_by(ScanResult.id.desc()).limit(limit))
        return {"runs": [r.to_dict() for r in res.scalars().all()]}


# ---------------------------------------------------------------------------
# Malware lab — REAL-WORLD mode (own-risk, local + offline, project-confined)
#
# Distinct from the confined synthetic runs: this operates on REAL local data.
# Consent is enforced SERVER-SIDE, not just in the UI:
#   GET  /real-world/disclaimer  -> exact text + version to read
#   POST /real-world/arm         -> attest the phrase -> one-shot token
#   POST /real-world/run         -> needs the token AND the 10s countdown to
#                                   have elapsed; token is then consumed.
# A forged/replayed request that skips the attestation or the wait is 403.
# ---------------------------------------------------------------------------
class RealWorldArmBody(BaseModel):
    phrase: str = Field(min_length=2, max_length=120)
    disclaimer_version: int = Field(default=1, ge=1)


class RealWorldRunBody(BaseModel):
    kind: str = Field(default="all", min_length=2, max_length=20)
    token: str = Field(min_length=8, max_length=64)
    # optional, project-confined target (for credsteal/spyware read-only scans)
    target_dir: str | None = Field(default=None, min_length=2, max_length=500)
    # per-capability sizing knobs (forwarded only if each runner accepts them)
    n_files: int | None = Field(default=None, ge=1, le=64)
    n_bots: int | None = Field(default=None, ge=1, le=32)
    max_files: int | None = Field(default=None, ge=1, le=256)


@mlab_router.get("/real-world/disclaimer")
async def mlab_rw_disclaimer():
    """The exact disclaimer text + version + attestation phrase + countdown."""
    return malware_lab.real_world_disclaimer()


@mlab_router.get("/real-world/capabilities")
async def mlab_rw_capabilities():
    """Menu of real-world (own-risk) capabilities available in this mode."""
    return {"capabilities": malware_lab.real_world_capabilities(),
            "safety": malware_lab._real_world_safety_block()}


@mlab_router.post("/real-world/arm")
async def mlab_rw_arm(body: RealWorldArmBody):
    """Arm real-world mode after attestation (server-side gate, step 2)."""
    res = malware_lab.real_world_arm(body.phrase, body.disclaimer_version)
    if not res.get("ok"):
        raise HTTPException(400, res.get("error", "arming failed"))
    return res


@mlab_router.post("/real-world/run")
async def mlab_rw_run(body: RealWorldRunBody):
    """Execute one real-world capability under the server-side consent gate.

    Requires the valid one-shot arm token AND that >= 10 s have elapsed since
    arming (a real countdown); the token is then consumed. Operates on real
    local data but is hard-confined to the project directory and offline.
    """
    kwargs = {k: getattr(body, k) for k in
              ("target_dir", "n_files", "n_bots", "max_files")
              if getattr(body, k) is not None}
    try:
        return await malware_lab.real_world_run(body.kind.lower(), body.token,
                                                **kwargs)
    except PermissionError as exc:
        raise HTTPException(403, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))


app.include_router(mlab_router)


# ---------------------------------------------------------------------------
# Malicious code — genuinely offensive behaviours (own risk)
#
# Real, functional implementations (real AES-256-GCM encryption, real file
# replication, real PE surgery, real loopback C2 / phishing, real in-process
# exploitation, …). Default scope is local / in-process / loopback. Public
# (internet-facing) capabilities exist but are DOUBLE-gated: the consent gate
# below PLUS the platform PUBLIC HACKING MODE (scope gate). Public targets
# otherwise raise ScopeViolation -> 403. Consent is enforced SERVER-SIDE:
#   GET  /malicious-code/disclaimer  -> exact text + version + phrase + wait
#   POST /malicious-code/arm         -> attest the phrase -> one-shot token
#   POST /malicious-code/run         -> needs the token AND the cooldown to
#                                   have elapsed; token is then consumed.
# A forged/replayed request that skips the attestation or the wait is 403.
# ---------------------------------------------------------------------------
import importlib as _importlib
_mc = _importlib.import_module("app.modules.malicious_code")
mcode_router = APIRouter(prefix="/api/malicious-code", tags=["malicious-code"])


class McDisclaimerBody(BaseModel):
    pass


class McArmBody(BaseModel):
    phrase: str = Field(min_length=2, max_length=200)
    disclaimer_version: int = Field(default=1, ge=1)


class McRunBody(BaseModel):
    capability: str = Field(min_length=2, max_length=40)
    token: str = Field(min_length=8, max_length=64)
    # generic knobs — forwarded only when each runner accepts them
    target: str | None = Field(default=None, min_length=2, max_length=300)
    target_dir: str | None = Field(default=None, min_length=2, max_length=500)
    target_file: str | None = Field(default=None, min_length=2, max_length=500)
    exploit: str | None = Field(default=None, min_length=2, max_length=40)
    service: str | None = Field(default=None, min_length=2, max_length=40)
    port: int | None = Field(default=None, ge=1, le=65535)
    n_files: int | None = Field(default=None, ge=1, le=64)
    n_nodes: int | None = Field(default=None, ge=2, le=32)
    n_bots: int | None = Field(default=None, ge=1, le=16)
    n_cycles: int | None = Field(default=None, ge=1, le=16)
    n_extra: int | None = Field(default=None, ge=0, le=16)
    n_messages: int | None = Field(default=None, ge=1, le=32)
    max_generations: int | None = Field(default=None, ge=1, le=16)
    duration_s: float | None = Field(default=None, ge=0.1, le=30.0)
    rps: int | None = Field(default=None, ge=1, le=200000)
    restore: bool | None = None
    dry_run: bool | None = None
    create_disk: bool | None = None
    payload_b64: str | None = Field(default=None, max_length=2000)
    # post-exploitation / offensive-knob fields (forwarded only when accepted)
    command: str | None = Field(default=None, min_length=2, max_length=2000)
    message: str | None = Field(default=None, min_length=2, max_length=4000)
    secret: str | None = Field(default=None, min_length=2, max_length=2000)
    usernames: list[str] | None = Field(default=None, min_length=1, max_length=64)
    passwords: list[str] | None = Field(default=None, min_length=1, max_length=64)
    timeout_s: float | None = Field(default=None, ge=0.5, le=30.0)


@mcode_router.get("/disclaimer")
async def mc_disclaimer():
    """Exact consent text + version + attestation phrase + cooldown (step 1)."""
    return _mc.malicious_disclaimer()


@mcode_router.get("/capabilities")
async def mc_capabilities():
    """Menu of offensive capabilities (local + public) and their scopes."""
    return {"capabilities": _mc.list_capabilities(),
            "readiness": _mc.readiness()}


@mcode_router.post("/arm")
async def mc_arm(body: McArmBody):
    """Arm the offensive module after attestation (server-side gate, step 2)."""
    res = _mc.malicious_arm(body.phrase, body.disclaimer_version)
    if not res.get("ok"):
        raise HTTPException(400, res.get("error", "arming failed"))
    return res


@mcode_router.post("/run")
async def mc_run(body: McRunBody):
    """Execute one offensive capability under the server-side consent gate.

    Requires the valid one-shot arm token AND that the cooldown has elapsed
    (a real countdown); the token is then consumed. Public capabilities
    additionally require the platform PUBLIC HACKING MODE (scope gate); public
    targets otherwise raise ScopeViolation -> 403.
    """
    kw = {k: getattr(body, k) for k in
          ("target", "target_dir", "target_file", "exploit", "service", "port",
           "n_files", "n_nodes", "n_bots", "n_cycles", "n_extra", "n_messages",
           "max_generations", "duration_s", "rps", "restore", "dry_run",
           "create_disk", "payload_b64", "command", "message", "secret",
           "usernames", "passwords", "timeout_s")
          if getattr(body, k) is not None}
    try:
        # SERVER-SIDE consent gate: verify the one-shot arm token, enforce the
        # cooldown, and consume the token (cannot be replayed). Without a valid
        # token the run is rejected before any capability code runs.
        _mc.malicious_gate_enforce(body.token)
        return await _mc.run_async(body.capability.lower(), **kw)
    except PermissionError as exc:
        raise HTTPException(403, str(exc))
    except ScopeViolation as exc:
        raise HTTPException(403, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@mcode_router.get("/runs")
async def mc_runs(limit: int = 25):
    """List recorded offensive runs (all malicious-code kinds)."""
    from sqlalchemy import select
    kinds = tuple("mc_" + c["key"] for c in _mc.list_capabilities())
    async with SessionLocal() as s:
        res = await s.execute(
            select(ScanResult).where(ScanResult.kind.in_(kinds))
            .order_by(ScanResult.id.desc()).limit(limit))
        return {"runs": [r.to_dict() for r in res.scalars().all()]}


app.include_router(mcode_router)


# ---------------------------------------------------------------------------
# WINDOWJUMPER — most destructive / most automated, Windows-specific module.
#
# Same SERVER-SIDE consent contract as malicious-code, with its own WJ
# attestation phrase / one-shot token / real cooldown (NKT_WJ_COOLDOWN_S).
# Scope is local / synthetic / loopback by construction; the three PUBLIC
# variants (os-probe / password-spray / smb-scan) are DOUBLE-gated by this
# consent gate PLUS the platform PUBLIC HACKING MODE (scope gate) — a public
# target with public mode OFF raises ScopeViolation -> 403 before any byte.
#   GET  /windowjumper/disclaimer  -> exact text + version + phrase + wait
#   POST /windowjumper/arm         -> attest the phrase -> one-shot token
#   POST /windowjumper/run         -> needs the token AND the cooldown to
#                                   have elapsed; token is then consumed.
# A forged/replayed request that skips the attestation or the wait is 403.
# ---------------------------------------------------------------------------
_wj = _importlib.import_module("app.modules.windowjumper")
wj_router = APIRouter(prefix="/api/windowjumper", tags=["windowjumper"])


class WjArmBody(BaseModel):
    phrase: str = Field(min_length=2, max_length=200)
    disclaimer_version: int = Field(default=1, ge=1)


class WjRunBody(BaseModel):
    capability: str = Field(min_length=2, max_length=40)
    token: str = Field(min_length=8, max_length=64)
    # generic knobs — forwarded only when each runner accepts them
    target: str | None = Field(default=None, min_length=2, max_length=300)
    target_file: str | None = Field(default=None, min_length=2, max_length=500)
    share: str | None = Field(default=None, min_length=1, max_length=64)
    note: str | None = Field(default=None, max_length=4000)
    ext: str | None = Field(default=None, min_length=1, max_length=16)
    port: int | None = Field(default=None, ge=1, le=65535)
    n_files: int | None = Field(default=None, ge=1, le=64)
    n_binaries: int | None = Field(default=None, ge=1, le=8)
    n_tickets: int | None = Field(default=None, ge=1, le=32)
    n_keys: int | None = Field(default=None, ge=1, le=64)
    n_events: int | None = Field(default=None, ge=1, le=128)
    n_sectors: int | None = Field(default=None, ge=1, le=16)
    sector_size: int | None = Field(default=None, ge=512, le=131072)
    attempts: int | None = Field(default=None, ge=1, le=16)
    limit: int | None = Field(default=None, ge=1, le=16)
    restore: bool | None = None
    usernames: list[str] | None = Field(default=None, min_length=1, max_length=64)
    passwords: list[str] | None = Field(default=None, min_length=1, max_length=64)


@wj_router.get("/disclaimer")
async def wj_disclaimer():
    """Exact consent text + version + attestation phrase + cooldown (step 1)."""
    return _wj.wj_disclaimer()


@wj_router.get("/capabilities")
async def wj_capabilities():
    """Menu of destructive/attack capabilities (local + public) and scopes."""
    return {"capabilities": _wj.list_capabilities(),
            "readiness": _wj.readiness()}


@wj_router.post("/arm")
async def wj_arm(body: WjArmBody):
    """Arm the destructive module after attestation (server-side gate)."""
    res = _wj.wj_arm(body.phrase, body.disclaimer_version)
    if not res.get("ok"):
        raise HTTPException(400, res.get("error", "arming failed"))
    return res


@wj_router.post("/run")
async def wj_run(body: WjRunBody):
    """Execute one destructive capability under the server-side consent gate.

    Requires the valid one-shot arm token AND that the cooldown has elapsed
    (a real countdown); the token is then consumed. The three PUBLIC variants
    additionally require the platform PUBLIC HACKING MODE (scope gate); a
    public target with public mode OFF raises ScopeViolation -> 403 before
    any network I/O.
    """
    kw = {k: getattr(body, k) for k in
          ("target", "target_file", "share", "note", "ext", "port",
           "n_files", "n_binaries", "n_tickets", "n_keys", "n_events",
           "n_sectors", "sector_size", "attempts", "limit", "restore",
           "usernames", "passwords")
          if getattr(body, k) is not None}
    try:
        # SERVER-SIDE consent gate: verify the one-shot arm token, enforce the
        # cooldown, and consume the token (cannot be replayed). Without a valid
        # token the run is rejected before any capability code runs.
        _wj.wj_gate_enforce(body.token)
        return await _wj.run_async(body.capability.lower(), **kw)
    except PermissionError as exc:
        raise HTTPException(403, str(exc))
    except ScopeViolation as exc:
        raise HTTPException(403, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@wj_router.get("/runs")
async def wj_runs(limit: int = 25):
    """List recorded destructive/attack runs (all windowjumper kinds)."""
    from sqlalchemy import select
    kinds = tuple("wj_" + c["key"] for c in _wj.list_capabilities())
    async with SessionLocal() as s:
        res = await s.execute(
            select(ScanResult).where(ScanResult.kind.in_(kinds))
            .order_by(ScanResult.id.desc()).limit(limit))
        return {"runs": [r.to_dict() for r in res.scalars().all()]}


app.include_router(wj_router)


# ---------------------------------------------------------------------------
# GOOGLE DORKS — search-engine abuse / passive exposure (own risk)
#
# Passive OSINT technique: well-formed search-engine operators surface hidden
# admin panels, exposed databases, API keys, upload dirs and backup files on a
# target already on the open internet. The LOCAL family (curated dork library,
# ready-to-paste set generation, and a deterministic exposure simulation on
# operator-supplied data) is offline and needs no consent. The PUBLIC
# capability (gd_public_exposure) performs REAL bounded read-only search-engine
# queries and is DOUBLE-gated: it requires the platform PUBLIC HACKING MODE
# (scope gate) AND the module PUBLIC-family gate; with it OFF it raises
# ScopeViolation -> 403 before a single byte is sent.
# ---------------------------------------------------------------------------
gd_router = APIRouter(prefix="/api/google-dorks", tags=["google-dorks"])


class GdRunBody(BaseModel):
    capability: str = Field(min_length=2, max_length=40)
    target: str | None = Field(default=None, min_length=2, max_length=300)
    category: str | None = Field(default=None, min_length=2, max_length=40)
    paths: list[str] | None = Field(default=None, max_length=500)
    dorks: list[str] | None = Field(default=None, max_length=64)
    search_url: str | None = Field(default=None, min_length=8, max_length=500)
    max_results: int | None = Field(default=None, ge=1, le=12)


@gd_router.get("/readiness")
async def gd_readiness():
    """Check Google Dorks module readiness (capabilities, public-mode state)."""
    return google_dorks.readiness()


@gd_router.get("/capabilities")
async def gd_capabilities():
    """Menu of dork capabilities (local + public) and their scopes."""
    return {"capabilities": google_dorks.list_capabilities()}


@gd_router.post("/run")
async def gd_run(body: GdRunBody):
    """Run a dork capability.

    Local capabilities run offline. The public capability additionally
    requires the platform PUBLIC HACKING MODE (scope gate); a public target
    with public mode OFF raises ScopeViolation -> 403 before any network I/O.
    """
    kw = {k: getattr(body, k) for k in
          ("target", "category", "paths", "dorks", "search_url", "max_results")
          if getattr(body, k) is not None}
    try:
        return await google_dorks.run_async(body.capability.lower(), **kw)
    except ScopeViolation as exc:
        raise HTTPException(403, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@gd_router.get("/runs")
async def gd_runs(limit: int = 25):
    """List recorded dork runs (all kinds)."""
    from sqlalchemy import select
    kinds = tuple("gd_" + c["key"] for c in google_dorks.list_capabilities())
    async with SessionLocal() as s:
        res = await s.execute(
            select(ScanResult).where(ScanResult.kind.in_(kinds))
            .order_by(ScanResult.id.desc()).limit(limit))
        return {"runs": [r.to_dict() for r in res.scalars().all()]}


app.include_router(gd_router)


# ---------------------------------------------------------------------------
# COMBO LIST CHECKER — credential-list analysis (LAB-ONLY, OFFLINE)
#
# This module answers "which of these credentials are real / valid / risky?"
# ENTIRELY in the lab, with no network and no consent gate: it performs real
# per-combo hash computation (MD5 / SHA-1 / SHA-256 / NTLM), real entropy +
# policy checks, and REAL offline validation against the operator's
# project-confined lab credential registry (data/combo_checker/, hashes only).
# It also mines a local wordlist for candidate combos. There is nothing to arm
# because nothing is sent and nothing is destructive.
# ---------------------------------------------------------------------------
cc_router = APIRouter(prefix="/api/combo-checker", tags=["combo-checker"])


class CcAnalyzeBody(BaseModel):
    text: str | None = Field(default=None, max_length=200000)
    path: str | None = Field(default=None, min_length=2, max_length=500)
    verify_hashes: bool = True


class CcRegistryBody(BaseModel):
    action: str = Field(default="list", min_length=2, max_length=12)
    username: str | None = Field(default=None, min_length=1, max_length=120)
    password: str | None = Field(default=None, min_length=1, max_length=200)
    hash_algo: str = "sha256"
    domain: str | None = Field(default=None, max_length=120)
    notes: str = ""


class CcMineBody(BaseModel):
    text: str | None = Field(default=None, max_length=200000)
    path: str | None = Field(default=None, min_length=2, max_length=500)
    usernames: list[str] | None = Field(default=None, max_length=64)
    max_combos: int = Field(default=12, ge=1, le=50)


@cc_router.get("/readiness")
async def cc_readiness():
    """Check combo-checker readiness (lab registry, no network)."""
    return combo_checker.readiness()


@cc_router.get("/capabilities")
async def cc_capabilities():
    """Menu of combo-checker capabilities (all local/offline)."""
    return {"capabilities": combo_checker.list_capabilities()}


@cc_router.post("/analyze")
async def cc_analyze(body: CcAnalyzeBody):
    """REAL offline combo-list analysis (hashes, entropy, policy, registry)."""
    try:
        return await combo_checker.run_async(
            "cc_analyze", text=body.text, path=body.path,
            verify_hashes=body.verify_hashes)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@cc_router.post("/registry")
async def cc_registry(body: CcRegistryBody):
    """Manage the operator's local lab credential registry (hash-only)."""
    try:
        return await combo_checker.run_async(
            "cc_registry", action=body.action, username=body.username,
            password=body.password, hash_algo=body.hash_algo,
            domain=body.domain, notes=body.notes)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@cc_router.post("/wordlist-mine")
async def cc_mine(body: CcMineBody):
    """Mine a local wordlist for candidate combos (offline, no network)."""
    try:
        return await combo_checker.run_async(
            "cc_wordlist_mine", text=body.text, path=body.path,
            usernames=body.usernames, max_combos=body.max_combos)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@cc_router.get("/runs")
async def cc_runs(limit: int = 25):
    """List recorded combo-checker runs (all kinds)."""
    from sqlalchemy import select
    kinds = tuple("cc_" + c["key"] for c in combo_checker.list_capabilities())
    async with SessionLocal() as s:
        res = await s.execute(
            select(ScanResult).where(ScanResult.kind.in_(kinds))
            .order_by(ScanResult.id.desc()).limit(limit))
        return {"runs": [r.to_dict() for r in res.scalars().all()]}


app.include_router(cc_router)


# ---------------------------------------------------------------------------
# WEBCAM FINDER — public-webcam OSINT discovery (own risk)
#
# Location-driven passive OSINT: search-engine operators enumerate the public
# live-webcam pages a city, hotel, mall, beach or attraction already exposes.
# The LOCAL family (curated pattern library, ready-to-paste query generation,
# and a deterministic exposure simulation on operator-supplied data) is
# offline and needs no consent. The PUBLIC capability (wc_public_discovery)
# performs REAL bounded read-only search queries and requires the platform
# PUBLIC HACKING MODE; with it OFF it raises ScopeViolation -> 403 before a
# single byte is sent. Every finding is annotated with the location / privacy
# exposure the feed implies.
# ---------------------------------------------------------------------------
wc_router = APIRouter(prefix="/api/webcam", tags=["webcam"])


class WcRunBody(BaseModel):
    capability: str = Field(min_length=2, max_length=40)
    target: str | None = Field(default=None, min_length=2, max_length=300)
    category: str | None = Field(default=None, min_length=2, max_length=40)
    pages: list[str] | None = Field(default=None, max_length=500)
    patterns: list[str] | None = Field(default=None, max_length=64)
    search_url: str | None = Field(default=None, min_length=8, max_length=500)
    max_results: int | None = Field(default=None, ge=1, le=12)


@wc_router.get("/readiness")
async def wc_readiness():
    """Check webcam-finder readiness (capabilities, public-mode state)."""
    return webcam.readiness()


@wc_router.get("/capabilities")
async def wc_capabilities():
    """Menu of webcam-discovery capabilities (local + public) and scopes."""
    return {"capabilities": webcam.list_capabilities()}


@wc_router.post("/run")
async def wc_run(body: WcRunBody):
    """Run a webcam-discovery capability.

    Local capabilities run offline. The public capability additionally
    requires the platform PUBLIC HACKING MODE; with it OFF it raises
    ScopeViolation -> 403 before any network I/O.
    """
    kw = {k: getattr(body, k) for k in
          ("target", "category", "pages", "patterns", "search_url", "max_results")
          if getattr(body, k) is not None}
    try:
        return await webcam.run_async(body.capability.lower(), **kw)
    except ScopeViolation as exc:
        raise HTTPException(403, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@wc_router.get("/runs")
async def wc_runs(limit: int = 25):
    """List recorded webcam-discovery runs (all kinds)."""
    from sqlalchemy import select
    kinds = tuple("wc_" + c["key"] for c in webcam.list_capabilities())
    async with SessionLocal() as s:
        res = await s.execute(
            select(ScanResult).where(ScanResult.kind.in_(kinds))
            .order_by(ScanResult.id.desc()).limit(limit))
        return {"runs": [r.to_dict() for r in res.scalars().all()]}


app.include_router(wc_router)


# ---------------------------------------------------------------------------
# Exploit research
# ---------------------------------------------------------------------------
ex_router = APIRouter(prefix="/api/exploit", tags=["exploit"])


class CveLookBody(BaseModel):
    cve: str = Field(min_length=4, max_length=20)


class FuzzBody(BaseModel):
    binary: str = Field(min_length=2, max_length=500)
    mode: str = "mixed"
    iterations: int = Field(default=200, ge=10, le=100000)
    timeout_s: float = Field(default=5, ge=0.1, le=60)


@ex_router.get("/readiness")
async def ex_readiness():
    return exploit.gdb_readiness()


@ex_router.post("/cve")
async def ex_cve(body: CveLookBody):
    return await exploit.nvd_cve(body.cve.upper())


@ex_router.post("/fuzz")
async def ex_fuzz(body: FuzzBody):
    return await exploit.fuzz_target(
        binary=body.binary, mode=body.mode, iterations=body.iterations,
        timeout_s=body.timeout_s)


app.include_router(ex_router)


# ---------------------------------------------------------------------------
# Password auditing
# ---------------------------------------------------------------------------
pw_router = APIRouter(prefix="/api/password", tags=["password"])


class CrackBody(BaseModel):
    hash: str = Field(min_length=4, max_length=300)
    extra_words: list[str] = Field(default_factory=list, max_length=500)


class StrengthBody(BaseModel):
    password: str = Field(min_length=1, max_length=200)


@pw_router.post("/identify")
async def pw_identify(body: CrackBody):
    return password.identify(body.hash)


@pw_router.post("/crack")
async def pw_crack(body: CrackBody):
    return password.crack_offline(body.hash, extra_words=body.extra_words or None)


@pw_router.post("/strength")
async def pw_strength(body: StrengthBody):
    return password.strength(body.password)


@pw_router.get("/hashcat-readiness")
async def pw_hashcat():
    return password.hashcat_readiness()


app.include_router(pw_router)


# ---------------------------------------------------------------------------
# Digital forensics
# ---------------------------------------------------------------------------
fo_router = APIRouter(prefix="/api/forensics", tags=["forensics"])


class FoBody(BaseModel):
    path: str = Field(min_length=2, max_length=500)


@fo_router.get("/readiness")
async def fo_readiness():
    return forensics.readiness()


@fo_router.post("/examine")
async def fo_examine(body: FoBody):
    from pathlib import Path
    p = Path(body.path)
    if not any(str(p.resolve()).startswith(str(PROJECT_ROOT))):
        raise HTTPException(403, "evidence must live inside the project directory")
    return await forensics.examine_file(str(p))


@fo_router.post("/timeline")
async def fo_timeline(root: str = Query(...)):
    from pathlib import Path
    if not str(Path(root).resolve()).startswith(str(PROJECT_ROOT)):
        raise HTTPException(403, "timeline roots must live inside the project directory")
    return await forensics.timeline(root)


app.include_router(fo_router)


# ---------------------------------------------------------------------------
# Adversary emulation
# ---------------------------------------------------------------------------
adv_router = APIRouter(prefix="/api/adversary", tags=["adversary"])


class AdvBody(BaseModel):
    scenario: str = Field(min_length=2, max_length=60)


@adv_router.get("/scenarios")
async def adv_scenarios():
    return {"scenarios": adversary.list_scenarios()}


@adv_router.post("/run")
async def adv_run(body: AdvBody):
    result = adversary.run_scenario(body.scenario)
    if "error" in result:
        raise HTTPException(400, result["error"])
    return result


@adv_router.get("/runs")
async def adv_runs(limit: int = 25):
    return {"runs": await network.list_scans(kind="adversary", limit=limit)}


app.include_router(adv_router)


# ---------------------------------------------------------------------------
# Virtual machines / lab
# ---------------------------------------------------------------------------
vm_router = APIRouter(prefix="/api/vm", tags=["vm"])


@vm_router.get("/status")
async def vm_status():
    return await vm.status()


@vm_router.get("/profiles")
async def vm_profiles():
    return {"profiles": vm.LAB_PROFILES}


@vm_router.post("/define")
async def vm_define(name: str = Query(..., min_length=2, max_length=100)):
    return await vm.define_profile(name)


class VmStartBody(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    image: str = Field(min_length=3, max_length=200)


@vm_router.post("/start")
async def vm_start(body: VmStartBody):
    try:
        return await vm.start(body.name, body.image)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@vm_router.post("/stop")
async def vm_stop(name: str = Query(...), force: bool = False):
    return await vm.stop(name, force=force)


app.include_router(vm_router)


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------
reports_router = APIRouter(prefix="/api/reports", tags=["reports"])


@reports_router.get("")
async def list_reports():
    files = sorted(REPORTS_DIR.glob("*.html"), reverse=True)
    return {"reports": [
        {"file": f.name, "size": f.stat().st_size,
         "mtime": f.stat().st_mtime} for f in files
    ]}


@reports_router.get("/{filename}")
async def get_report(filename: str):
    f = REPORTS_DIR / filename
    if ".." in filename or not f.is_file() or f.suffix != ".html":
        raise HTTPException(404, "report not found")
    from fastapi.responses import FileResponse
    return FileResponse(f, media_type="text/html")


@reports_router.post("/generate")
async def generate_report(kind: str = Query(default="system")):
    """Render a static HTML report for the latest data of a module kind."""
    import time
    data: dict = {"kind": kind, "generated_at": time.strftime("%Y-%m-%d %H:%M:%S")}
    try:
        if kind == "network":
            data["scans"] = await network.list_scans(limit=10)
        elif kind == "web":
            data["scans"] = await network.list_scans(kind="web", limit=10)
        elif kind == "linux":
            data["scans"] = await network.list_scans(kind="linux", limit=10)
        elif kind == "adversary":
            data["runs"] = await network.list_scans(kind="adversary", limit=10)
        elif kind == "vuln":
            data["vulnerabilities"] = await vuln.inventory(limit=50)
        elif kind == "tools":
            from app.services import tools
            data["tools"] = tools.snapshot()
        elif kind == "system":
            from app.services import host
            data["hardware"] = await host.full_snapshot()
        else:
            raise HTTPException(400, f"unknown report kind: {kind}")
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        data["error"] = str(exc)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    fname = f"report-{kind}-{stamp}.html"
    html = _render_report_html(fname, data)
    (REPORTS_DIR / fname).write_text(html, encoding="utf-8")
    return {"file": fname}


def _render_report_html(title: str, data: dict) -> str:
    def fmt(v):
        if isinstance(v, (dict, list)):
            return "<pre>" + json.dumps(v, indent=2, default=str, ensure_ascii=False)[:40000] + "</pre>"
        return str(v)

    body = "\n".join(
        f"<h2>{k}</h2>{fmt(v)}" for k, v in data.items()
        if k not in ("generated_at",))
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>NACHTKLAUE — {title}</title>
<style>
 body{{background:#141618;color:#d8d8d2;font-family:'DejaVu Sans Mono',monospace;margin:2rem}}
 h1{{color:#c8452c;border-bottom:2px solid #c8452c;padding-bottom:.4rem}}
 h2{{color:#e0a83c;margin-top:2rem}}
 pre{{background:#1d2023;padding:1rem;border-left:3px solid #e0a83c;overflow-x:auto;font-size:12px}}
</style></head><body>
<h1>NACHTKLAUE Report — {title}</h1>
{body}
</body></html>"""


app.include_router(reports_router)


# ---------------------------------------------------------------------------
# Packet Analyzer
# ---------------------------------------------------------------------------
pk_router = APIRouter(prefix="/api/packets", tags=["packets"])


class CaptureBody(BaseModel):
    interface: str = "any"
    seconds: float = 10.0
    filter_expr: str = ""
    target: str = ""


@pk_router.get("/readiness")
async def pk_readiness():
    return await packets.readiness()


@pk_router.get("/captures")
async def pk_captures():
    return {"captures": packets.list_captures()}


@pk_router.post("/capture")
async def pk_capture(body: CaptureBody):
    return await packets.capture(
        body.interface, seconds=body.seconds,
        filter_expr=body.filter_expr, target=body.target)


@pk_router.post("/analyze/{name}")
async def pk_analyze(name: str):
    try:
        return packets.analyze(name)
    except (LookupError, ValueError) as exc:
        raise HTTPException(404, str(exc))


app.include_router(pk_router)
app.include_router(database_scanner.create_router())


# ---------------------------------------------------------------------------
# Static frontend
# ---------------------------------------------------------------------------
_dist = PROJECT_ROOT / "frontend" / "dist"
if _dist.exists():
    app.mount("/", StaticFiles(directory=_dist, html=True), name="ui")
