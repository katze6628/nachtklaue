"""AI Command Center: Ollama health, model control, agent chat (roles)."""
from __future__ import annotations

import asyncio

from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from app.agent import roles as agent_roles
from app.services import ollama
from app.services.ollama import OllamaError

router = APIRouter(prefix="/api/ai", tags=["ai"])


class ChatBody(BaseModel):
    message: str = Field(min_length=1)
    role: str = "orchestrator"
    model: str = ""
    temperature: float | None = None


class RoleBody(BaseModel):
    role: str


@router.get("/health")
async def ai_health():
    # Time-bounded so a wedged Ollama can never hang this view; any
    # failure degrades to an offline status instead of blocking the page.
    try:
        return await asyncio.wait_for(ollama.health(), timeout=10.0)
    except asyncio.TimeoutError:
        return {"running": False, "url": None, "version": None,
                "models": [], "loaded": [], "default_model": "", "gpu": None,
                "error": "Ollama health check timed out (10 s)"}


@router.get("/models")
async def models():
    return await ollama.list_models()


@router.post("/detect")
async def detect():
    from app import config
    return {"model": await ollama.detect_model(config.settings.ai_default_model)}


@router.get("/roles")
async def list_roles():
    return {"roles": await agent_roles.roles(),
            "note": "Logical roles sharing one sequential local model process."}


@router.post("/chat")
async def chat(body: ChatBody):
    if body.role not in agent_roles.ROLES:
        raise HTTPException(400, f"unknown role {body.role}")
    try:
        return await agent_roles.ask(body.role, body.message, model=body.model,
                                     history_turns=4)
    except OllamaError as exc:
        raise HTTPException(502, str(exc))


@router.post("/chat/stream")
async def chat_stream(body: ChatBody):
    if body.role not in agent_roles.ROLES:
        raise HTTPException(400, f"unknown role {body.role}")

    async def gen():
        import json as _json
        yield f"event: meta\ndata: {_json.dumps(body.role)}\n\n"
        async for delta in ollama.chat_stream(
                [{"role": "user", "content": body.message}],
                model=body.model, system=agent_roles.ROLES[body.role],
                temperature=body.temperature):
            yield f"event: delta\ndata: {delta}\n\n"
        yield "event: done\ndata: {}\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream")


@router.get("/history/{role}")
async def history(role: str, limit: int = 30):
    if role not in agent_roles.ROLES:
        raise HTTPException(404, "unknown role")
    return await agent_roles.history(role, limit=limit)


@router.get("/usage")
async def usage():
    return await agent_roles.usage_summary()
