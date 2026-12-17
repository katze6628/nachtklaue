"""Test fixtures: isolated temp data dir + fresh database per test.

NKT_DATA_DIR must be set *before* any app module is imported (config reads it
at import time). We point it at a per-session temp directory so the real
project database (data/nachtklaue.db) is never touched by the suite.
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

import pytest

_TMP = tempfile.mkdtemp(prefix="nkt-test-")
Path(_TMP).joinpath("logs").mkdir(parents=True, exist_ok=True)
sys.modules.pop("app.config", None)
import os  # noqa: E402

os.environ["NKT_DATA_DIR"] = _TMP
# make sure a stale settings file does not leak into the test environment
for mod in list(sys.modules):
    if mod == "app" or mod.startswith("app."):
        del sys.modules[mod]

import asyncio  # noqa: E402

# Now safe to import the app package (paths already redirected to temp dir).
from app.database import Base, engine, SessionLocal  # noqa: E402


@pytest.fixture(autouse=True)
async def _fresh_db():
    """Create all tables before the test, wipe rows after it."""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield
    async with engine.begin() as conn:
        for table in reversed(Base.metadata.sorted_tables):
            await conn.execute(table.delete())
    # drop leftover async engines/connections so the suite stays clean
    await engine.dispose()


@pytest.fixture
def make_engine():
    """Build a TaskEngine with a fast tick interval for tests."""
    from app.agent.engine import TaskEngine
    return TaskEngine(tick_interval=0.05)
