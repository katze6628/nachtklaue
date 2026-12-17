"""System, hardware and tool-inventory endpoints."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException

from app import config
from app.database import SessionLocal, SecurityTool
from app.services import host, tools
from app.services.scope import describe_scope
from sqlalchemy import select

router = APIRouter(prefix="/api/system", tags=["system"])


@router.get("/health")
async def health():
    # Dashboard-critical: use the fast, cached Ollama probe so a missing or
    # wedged Ollama can never stall the first page load. The AI Command
    # Center calls /api/ai/health for the detailed picture instead.
    from app.services import ollama
    o = await ollama.probe()
    return {
        "status": "ok",
        "version": "1.0.0",
        "ollama": {"running": o["running"], "model_count": o["model_count"],
                   "loaded": o["loaded"]},
    }


@router.get("/hardware")
async def hardware():
    return await host.full_snapshot()


@router.get("/scope")
async def scope():
    return describe_scope()


# ---------------------------------------------------------------------------
# PUBLIC HACKING MODE — risky option, server-side consent gate
# ---------------------------------------------------------------------------
# Enabling "public hacking mode" lifts the scope gate so every tool may target
# public IPs / hostnames on the open internet (own risk). Activation is
# gated: attest the disclaimer phrase, then wait one minute (enforced in the
# backend), then activate with the one-shot token. See app/services/public_mode.py.
from app.services import public_mode  # noqa: E402
from pydantic import BaseModel  # noqa: E402


class _PublicModeArmBody(BaseModel):
    phrase: str
    disclaimer_version: int


class _PublicModeActivateBody(BaseModel):
    token: str


@router.get("/public-mode/status")
async def public_mode_status():
    return public_mode.public_mode_status()


@router.get("/public-mode/disclaimer")
async def public_mode_disclaimer():
    return public_mode.public_mode_disclaimer()


@router.post("/public-mode/arm")
async def public_mode_arm(body: _PublicModeArmBody):
    return public_mode.public_mode_arm(body.phrase, body.disclaimer_version)


@router.post("/public-mode/activate")
async def public_mode_activate(body: _PublicModeActivateBody):
    from fastapi import Request
    try:
        result = public_mode.public_mode_activate(body.token)
    except PermissionError as exc:
        raise HTTPException(403, str(exc))
    # broadcast a live event so the dashboard badge flips without a reload
    try:
        from app.ws import hub
        await hub.broadcast("public_mode", result)
    except Exception:  # noqa: BLE001
        pass
    return result


@router.post("/public-mode/deactivate")
async def public_mode_deactivate():
    result = public_mode.public_mode_deactivate()
    try:
        from app.ws import hub
        await hub.broadcast("public_mode", result)
    except Exception:  # noqa: BLE001
        pass
    return result


@router.get("/tools")
async def list_tools():
    async with SessionLocal() as s:
        rows = (await s.execute(select(SecurityTool))).scalars().all()
        by_cat: dict[str, list[dict]] = {}
        for r in rows:
            by_cat.setdefault(r.category, []).append(r.to_dict())
        for cat in by_cat:
            by_cat[cat].sort(key=lambda x: x["name"])
        return {
            "total": len(CATALOG := tools.CATALOG),
            "installed": sum(1 for r in rows if r.installed),
            "by_category": by_cat,
        }


@router.post("/tools/rescan")
async def rescan_tools():
    results = await tools.rescan()
    return {"scanned": len(results), "installed": sum(1 for r in results if r["installed"])}


@router.get("/settings")
async def get_settings():
    return config.settings.to_dict()


@router.put("/settings")
async def put_settings(body: dict):
    allowed = set(config.settings.to_dict().keys())
    for key, value in body.items():
        if key not in allowed:
            raise HTTPException(400, f"unknown setting: {key}")
        if key == "public_mode":
            # The risky option is only ever flipped through the server-side
            # consent gate (attest -> 1-minute wait -> activate), never by a
            # plain settings PUT.
            raise HTTPException(
                400, "public_mode is a risky option and can only be changed "
                     "through /api/system/public-mode/* (attest + 1-minute wait)")
        setattr(config.settings, key, value)
    config.settings.save()
    return config.settings.to_dict()
