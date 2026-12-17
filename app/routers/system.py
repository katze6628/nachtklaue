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
        setattr(config.settings, key, value)
    config.settings.save()
    return config.settings.to_dict()
