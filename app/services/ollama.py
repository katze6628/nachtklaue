"""Ollama integration: dynamic model detection, chat, streaming.

No model identifier is ever hardcoded: the platform queries /api/tags at
runtime and lets the operator (or auto-detect logic) choose. Falls back
gracefully when Ollama is down or the GPU is busy.
"""
from __future__ import annotations

import asyncio
import json
import time
from typing import AsyncIterator

import httpx

from app.config import settings

DEFAULT_HEADERS = {}


class OllamaError(RuntimeError):
    pass


def get_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(base_url=settings.ollama_url,
                             timeout=httpx.Timeout(settings.ollama_timeout, connect=5.0))


async def is_running() -> bool:
    try:
        async with get_client() as client:
            r = await client.get("/api/version")
            return r.status_code == 200
    except (httpx.HTTPError, OSError):
        return False


async def list_models() -> list[dict]:
    try:
        async with get_client() as client:
            r = await client.get("/api/tags")
            r.raise_for_status()
            data = r.json()
    except (httpx.HTTPError, OSError):
        return []
    models = []
    for m in data.get("models", []):
        d = m.get("details", {})
        models.append({
            "name": m.get("name", ""),
            "size": m.get("size", 0),
            "family": d.get("family", ""),
            "parameter_size": d.get("parameter_size", ""),
            "quantization": d.get("quantization_level", ""),
            "context_length": d.get("context_length", 0),
            "capabilities": m.get("capabilities", []),
        })
    return models


async def ps_running() -> list[str]:
    """Models currently loaded into memory (runner processes)."""
    try:
        async with get_client() as client:
            r = await client.get("/api/ps")
            r.raise_for_status()
            data = r.json()
    except (httpx.HTTPError, OSError):
        return []
    out = []
    for item in data.get("models", []):
        out.append(item.get("name", ""))
    return out


async def detect_model(preferred: str = "") -> str:
    """Resolve the active model dynamically (never hardcoded).

    1. Explicit preferred (settings.ai_default_model or operator pick)
    2. A Qwen family model (the documented runtime model)
    3. First available model
    """
    models = await list_models()
    if not models:
        return preferred or ""
    async def _order(ms: list[dict]) -> str:
        if preferred:
            for m in ms:
                if m["name"] == preferred or m["name"].startswith(preferred):
                    return m["name"]
        for m in ms:
            if m["family"] == "qwen3" and "14b" in m["name"]:
                return m["name"]
        for m in ms:
            if m["family"] in ("qwen3", "qwen2.5"):
                return m["name"]
        return ms[0]["name"]
    return await _order(models)


async def chat(messages: list[dict], model: str = "", system: str = "",
               temperature: float | None = None,
               stream: bool = False) -> dict:
    """Non-streaming chat. Returns {content, model, duration_s, tokens, ...}."""
    model = model or await detect_model(settings.ai_default_model)
    if not model:
        raise OllamaError("No Ollama model available")
    payload = {
        "model": model,
        "messages": messages,
        "stream": False,
        "options": {
            "temperature": settings.ai_temperature if temperature is None else temperature,
            "num_ctx": settings.ai_context,
        },
    }
    if system:
        payload["system"] = system
    t0 = time.monotonic()
    try:
        async with get_client() as client:
            r = await client.post("/api/chat", json=payload)
            r.raise_for_status()
            data = r.json()
    except httpx.HTTPStatusError as exc:
        raise OllamaError(f"Ollama HTTP {exc.response.status_code}: {exc.response.text[:200]}")
    except (httpx.HTTPError, OSError) as exc:
        raise OllamaError(f"Ollama unreachable: {exc}")
    duration = time.monotonic() - t0
    return {
        "content": data.get("message", {}).get("content", ""),
        "model": model,
        "duration_s": round(duration, 2),
        "prompt_eval_count": data.get("prompt_eval_count", 0),
        "eval_count": data.get("eval_count", 0),
        "done_reason": data.get("done_reason", ""),
    }


async def chat_stream(messages: list[dict], model: str = "", system: str = "",
                      temperature: float | None = None) -> AsyncIterator[str]:
    """Streaming chat: yields content deltas."""
    model = model or await detect_model(settings.ai_default_model)
    if not model:
        yield "ERROR: no Ollama model available"
        return
    payload = {
        "model": model,
        "messages": messages,
        "stream": True,
        "options": {
            "temperature": settings.ai_temperature if temperature is None else temperature,
            "num_ctx": settings.ai_context,
        },
    }
    if system:
        payload["system"] = system
    try:
        async with get_client() as client:
            async with client.stream("POST", "/api/chat", json=payload) as resp:
                resp.raise_for_status()
                async for line in resp.aiter_lines():
                    if not line:
                        continue
                    try:
                        chunk = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    delta = chunk.get("message", {}).get("content", "")
                    if delta:
                        yield delta
    except (httpx.HTTPError, OSError) as exc:
        yield f"\n[stream error: {exc}]"


async def health() -> dict:
    """Full Ollama health picture for the AI Command Center.

    This is the *uncached*, detailed probe. Dashboard-wide endpoints
    (e.g. /api/system/health) must use :func:`probe` instead so a missing
    or wedged Ollama can never stall the initial page load.
    """
    running = await is_running()
    result: dict = {
        "running": running,
        "url": settings.ollama_url,
        "version": None,
        "models": [],
        "loaded": [],
        "default_model": "",
        "gpu": None,
    }
    if running:
        try:
            async with get_client() as client:
                r = await client.get("/api/version")
                result["version"] = r.json().get("version")
        except (httpx.HTTPError, OSError):
            pass
        result["models"] = await list_models()
        result["loaded"] = await ps_running()
        result["default_model"] = await detect_model(settings.ai_default_model)
        try:
            async with get_client() as client:
                r = await client.get("/api/ps")
                r.raise_for_status()
                for item in r.json().get("models", []):
                    dec = item.get("details", {})
                    result["gpu"] = {
                        "name": dec.get("name", ""),
                        "size_vram": item.get("size_vram", 0),
                        "processor": dec.get("processor", ""),
                    }
        except (httpx.HTTPError, OSError):
            pass
    return result


async def summarize(text: str, max_chars: int = 1500, model: str = "") -> str:
    """Context-window recovery helper: compress a long task transcript."""
    system = ("You are a context compressor. Summarize the given engineering "
              "transcript into at most 12 bullet points, preserving: decisions "
              "made, files changed, errors found, next actions. Be terse.")
    try:
        out = await chat([{"role": "user", "content": text[:24000]}],
                         model=model, system=system, temperature=0.1)
        return out["content"][:max_chars * 3]
    except OllamaError as exc:
        return f"[summarize failed: {exc}]"


# ---------------------------------------------------------------------------
# Fast, cached availability probe (dashboard-critical path)
# ---------------------------------------------------------------------------
_PROBE_TTL_S = 15.0          # refresh the probe at most every 15 s
_PROBE_CAP_S = 3.0           # hard cap on the reachability check itself
_ENRICH_CAP_S = 5.0          # hard cap on model/ps enrichment
_probe_lock = asyncio.Lock()
_probe_cache: dict = {"at": 0.0, "data": None}


def _down_probe() -> dict:
    return {"running": False, "version": None, "model_count": 0, "loaded": []}


async def probe(force: bool = False) -> dict:
    """Cached Ollama availability probe for dashboard endpoints.

    Guarantees a response in well under a second when Ollama is up
    (TTL cache) or a few seconds worst case when it is missing/wedged.
    Never raises: any failure is reported as ``running: False`` so the
    dashboard can show a useful "AI offline" status instead of hanging.
    """
    global _probe_cache
    now = time.monotonic()
    async with _probe_lock:
        if (not force and _probe_cache["data"] is not None
                and now - _probe_cache["at"] < _PROBE_TTL_S):
            return _probe_cache["data"]
        out = _down_probe()
        try:
            running = await asyncio.wait_for(is_running(), timeout=_PROBE_CAP_S)
            if running:
                out["running"] = True
                try:
                    models, loaded = await asyncio.wait_for(
                        asyncio.gather(list_models(), ps_running()),
                        timeout=_ENRICH_CAP_S)
                    out["model_count"] = len(models)
                    out["loaded"] = loaded
                except (asyncio.TimeoutError, Exception):  # noqa: BLE001
                    pass  # reachability is known; enrichment is best-effort
        except (asyncio.TimeoutError, httpx.HTTPError, OSError, Exception):  # noqa: BLE001
            pass
        _probe_cache = {"at": time.monotonic(), "data": out}
        return out
