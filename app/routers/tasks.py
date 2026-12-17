"""Autonomous task engine API: queue management + control state machine."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from sqlalchemy import select
from app.agent.engine import engine
from app.database import SessionLocal, Task

router = APIRouter(prefix="/api/tasks", tags=["tasks"])


class NewTask(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    module: str = Field(min_length=1)
    description: str = ""
    priority: int = Field(default=5, ge=0, le=10)
    depends_on: list[int] = Field(default_factory=list)
    payload: dict = Field(default_factory=dict)
    max_retries: int = Field(default=3, ge=0, le=10)


@router.get("")
async def list_tasks(status: str | None = None):
    async with SessionLocal() as s:
        stmt = select(Task).order_by(Task.priority.desc(), Task.id.desc())
        if status:
            stmt = stmt.where(Task.status == status)
        rows = (await s.execute(stmt)).scalars().all()
        counts: dict[str, int] = {}
        for r in rows:
            counts[r.status] = counts.get(r.status, 0) + 1
        return {"tasks": [r.to_dict() for r in rows], "counts": counts}


@router.post("")
async def create_task(body: NewTask):
    known = set(engine.handlers.keys())
    if body.module not in known:
        raise HTTPException(400, f"unknown module '{body.module}'. known: {sorted(known)}")
    task_id = await engine.enqueue(
        name=body.name, module=body.module, description=body.description,
        priority=body.priority, depends_on=body.depends_on,
        payload=body.payload, max_retries=body.max_retries)
    return {"id": task_id}


@router.get("/status")
async def engine_status():
    return engine.status()


@router.post("/control/{mode}")
async def control(mode: str):
    if mode not in ("pause", "resume", "stop", "emergency"):
        raise HTTPException(400, "mode must be pause|resume|stop|emergency")
    result = await getattr(engine, mode)()
    from app.ws import hub
    await hub.broadcast("task:control", result)
    return result


@router.post("/{task_id}/cancel")
async def cancel(task_id: int):
    ok = await engine.cancel_task(task_id)
    if not ok:
        raise HTTPException(404, "task not found or not cancellable")
    return {"cancelled": task_id}


@router.get("/modules")
async def modules():
    return {"modules": sorted(engine.handlers.keys())}
