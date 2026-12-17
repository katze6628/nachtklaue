"""API integration tests: exercise the FastAPI app with a fresh temp DB.

These cover routing, the settings round-trip, task creation/queue, engine
control state transitions, and the graceful-degradation paths (Ollama
offline, missing tools) that the dashboard relies on.

The whole test session runs against an isolated SQLite file so the dev DB is
never touched.
"""
from __future__ import annotations

import os
import tempfile

import pytest

# Point the app at a throwaway DB *before* importing any app module.
_TMP = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_TMP.close()
os.environ["NK_DB_PATH"] = _TMP.name


@pytest.fixture()
def client():
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as c:
        yield c


def test_health(client):
    r = client.get("/api/system/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert "ollama" in body
    assert isinstance(body["ollama"]["running"], bool)


def test_hardware(client):
    r = client.get("/api/system/hardware")
    assert r.status_code == 200
    body = r.json()
    assert "cpu" in body and "memory" in body and "disk" in body
    assert body["cpu"]["cores"] >= 2
    assert body["memory"]["total_mb"] > 0
    assert body["disk"]["total_gb"] > 0


def test_scope_readonly(client):
    r = client.get("/api/system/scope")
    assert r.status_code == 200
    body = r.json()
    assert "allowed_cidrs" in body and "allowed_hosts" in body
    assert body["note"]


def test_tools_list(client):
    r = client.get("/api/system/tools")
    assert r.status_code == 200
    body = r.json()
    assert "by_category" in body
    assert body["total"] >= 10  # the full catalog is known


def test_tools_rescan(client):
    r = client.post("/api/system/tools/rescan")
    assert r.status_code == 200
    body = r.json()
    assert body["scanned"] >= 10


def test_settings_roundtrip(client):
    r0 = client.get("/api/system/settings")
    assert r0.status_code == 200
    original_port = r0.json()["port"]

    r = client.put("/api/system/settings", json={"port": 8099})
    assert r.status_code == 200
    assert r.json()["port"] == 8099

    # restore
    r2 = client.put("/api/system/settings", json={"port": original_port})
    assert r2.status_code == 200
    assert r2.json()["port"] == original_port


def test_settings_rejects_unknown_key(client):
    r = client.put("/api/system/settings", json={"bogus_key": 1})
    assert r.status_code == 400


def test_engine_status_and_control(client):
    """Run before any task is enqueued so the engine stays idle.

    Control transitions are pure state changes; the engine stays paused at the
    end so nothing created later is auto-executed during the test session.
    """
    st = client.get("/api/tasks/status")
    assert st.status_code == 200
    assert st.json()["control"]["mode"] in ("paused", "running", "stopped", "emergency")

    for mode in ("pause", "resume", "stop", "pause"):
        r = client.post(f"/api/tasks/control/{mode}")
        assert r.status_code == 200
        assert r.json()["mode"] in ("paused", "running", "stopped", "emergency")

    # invalid mode -> 400
    assert client.post("/api/tasks/control/teleport").status_code == 400
    # left in 'paused' for the rest of the session


def test_tasks_list(client):
    r = client.get("/api/tasks")
    assert r.status_code == 200
    body = r.json()
    assert "tasks" in body and "counts" in body


def test_task_create_and_reject(client):
    # a valid registered module enqueues fine
    r = client.post("/api/tasks", json={
        "name": "api test task", "module": "network",
        "description": "created by API test", "priority": 7,
    })
    assert r.status_code == 200
    assert r.json()["id"] > 0

    # unknown module -> 400
    bad = client.post("/api/tasks", json={"name": "bad", "module": "nonexistent"})
    assert bad.status_code == 400

    # validation: too-short name -> 422
    short = client.post("/api/tasks", json={"name": "x", "module": "network"})
    assert short.status_code == 422


def test_modules_listing(client):
    r = client.get("/api/tasks/modules")
    assert r.status_code == 200
    mods = r.json()["modules"]
    assert "network" in mods and "password" in mods and "system" not in mods


def test_unknown_route_404(client):
    assert client.get("/api/nope/nope").status_code == 404


def test_websocket_live_channel(client):
    """/ws pushes live dashboard events; the lifespan task broadcasts
    'hardware' every 10 s. Connect and wait for the first event.

    Starlette's test client uses anyio's blocking portal, so a receive here
    simply blocks until the next event arrives — no timeout argument needed.
    """
    with client.websocket_connect("/ws") as ws:
        msg = ws.receive_json()
        assert isinstance(msg, dict)
        assert "event" in msg and "data" in msg
        assert msg["event"] in ("hardware", "task:control")


def test_network_scan_accepts_depth_param(client):
    """Regression: POST /api/network/scan used to 500 with 'unexpected
    keyword argument depth' — the route passes depth to the module, so the
    module must honour it. Quick depth against in-scope loopback must be 200
    and record the requested depth."""
    r = client.post("/api/network/scan", json={
        "target": "127.0.0.1", "ports": [22, 80], "depth": "quick"})
    assert r.status_code == 200
    body = r.json()
    assert body["depth"] == "quick"
    assert "summary" in body and "scan_id" in body


def test_network_scan_out_of_scope_403(client):
    """The scope gate must refuse a non-lab target with 403, never 500."""
    r = client.post("/api/network/scan", json={
        "target": "8.8.8.8", "ports": [80], "depth": "quick"})
    assert r.status_code == 403


def test_vuln_lookup_malformed_400(client):
    """A malformed CVE id must be rejected with 400 (validation), not 500."""
    r = client.get("/api/vuln/lookup/not-a-cve")
    assert r.status_code == 400

