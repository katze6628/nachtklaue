"""Ollama probe regression tests (dashboard-init repair, 2026-12-17).

The dashboard used to freeze on "Initialising command centre…" and the
/api/system/health endpoint had to synchronously complete the full Ollama
health picture. These tests pin the new contract:

1. /api/system/health answers 200 quickly and never raises, whether
   Ollama is up or down (missing service must not block the dashboard).
2. ollama.probe() is a time-bounded, cached availability probe:
   - down Ollama  -> running: False within a few seconds
   - up Ollama    -> running: True with a real model count
3. The probe caches results within its TTL (no repeated network traffic).
"""
from __future__ import annotations

import asyncio
import socket
import time

import pytest


@pytest.fixture()
def client():
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as c:
        yield c


def _free_port() -> int:
    """A port that (almost certainly) has no listener bound."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _ollama_up(port: int = 11434) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1.0):
            return True
    except OSError:
        return False


def test_health_endpoint_survives_missing_ollama(client, monkeypatch):
    """A missing Ollama must NOT block /api/system/health.

    This is the exact user-facing failure mode: the health endpoint must
    return a fast, honest 'ai down' status instead of stalling the page.
    """
    from app.config import settings
    from app.services import ollama

    monkeypatch.setattr(settings, "ollama_url", f"http://127.0.0.1:{_free_port()}")
    ollama._probe_cache = {"at": 0.0, "data": None}  # force a fresh probe

    t0 = time.monotonic()
    r = client.get("/api/system/health")
    elapsed = time.monotonic() - t0

    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["ollama"]["running"] is False
    assert body["ollama"]["model_count"] == 0
    # connection-refused is instant; the probe caps out at ~3 s worst case
    assert elapsed < 5.0, f"health endpoint blocked for {elapsed:.1f}s"


def test_health_endpoint_reports_live_ollama(client, monkeypatch):
    """With Ollama running locally, /api/system/health reports it online."""
    from app.config import settings
    from app.services import ollama

    if not _ollama_up():
        pytest.skip("local Ollama not running")
    monkeypatch.setattr(settings, "ollama_url", "http://127.0.0.1:11434")
    ollama._probe_cache = {"at": 0.0, "data": None}

    r = client.get("/api/system/health")
    assert r.status_code == 200
    body = r.json()
    assert body["ollama"]["running"] is True
    assert body["ollama"]["model_count"] >= 1


def test_probe_is_cached_within_ttl(client, monkeypatch):
    """Repeated probe calls within the TTL must not re-hit the network."""
    from app.config import settings
    from app.services import ollama

    monkeypatch.setattr(settings, "ollama_url", f"http://127.0.0.1:{_free_port()}")
    ollama._probe_cache = {"at": 0.0, "data": None}

    first = asyncio.run(ollama.probe())
    assert first["running"] is False
    cached_at = ollama._probe_cache["at"]

    hits = {"n": 0}
    orig = ollama.is_running

    async def counting():
        hits["n"] += 1
        return await orig()

    monkeypatch.setattr(ollama, "is_running", counting)
    second = asyncio.run(ollama.probe())
    assert second == first
    assert hits["n"] == 0, "probe re-queried Ollama inside its TTL window"
    assert ollama._probe_cache["at"] == cached_at


def test_probe_force_bypasses_cache(client, monkeypatch):
    from app.config import settings
    from app.services import ollama

    monkeypatch.setattr(settings, "ollama_url", f"http://127.0.0.1:{_free_port()}")
    ollama._probe_cache = {"at": 0.0, "data": None}
    asyncio.run(ollama.probe())

    hits = {"n": 0}
    orig = ollama.is_running

    async def counting():
        hits["n"] += 1
        return await orig()

    monkeypatch.setattr(ollama, "is_running", counting)
    asyncio.run(ollama.probe(force=True))
    assert hits["n"] == 1, "force=True must bypass the cache"


def test_ai_health_endpoint_timebounded(client, monkeypatch):
    """/api/ai/health (detailed) must also degrade, not hang, when Ollama
    is unreachable."""
    from app.config import settings

    monkeypatch.setattr(settings, "ollama_url", f"http://127.0.0.1:{_free_port()}")
    t0 = time.monotonic()
    r = client.get("/api/ai/health")
    elapsed = time.monotonic() - t0
    assert r.status_code == 200
    assert r.json()["running"] is False
    assert elapsed < 8.0
