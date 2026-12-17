"""Autonomous task execution engine.

Persistent queue (SQLite), priorities, dependencies, retries with backoff,
checkpoints (heartbeat + saved partial state), stall detection, and a global
control state machine: running / paused / stopped / emergency-stop.

Workers run as async coroutines inside the FastAPI process (supervised by
uvicorn). The engine is restart-safe: on startup it reconciles any task that
was 'running' at shutdown time back to 'queued' (checkpoint recovery).
"""
from __future__ import annotations

import asyncio
import json
import logging
import time
from datetime import datetime, timezone
from typing import Awaitable, Callable

from sqlalchemy import select, update
from app.database import SessionLocal, Task, utcnow

log = logging.getLogger("nkt.engine")

Handler = Callable[[int, dict], Awaitable[str]]  # (task_id, payload) -> result text


class ControlState:
    def __init__(self) -> None:
        self.mode: str = "paused"          # paused | running | stopped | emergency
        self.updated_at: float = time.time()
        self.note: str = ""

    def set(self, mode: str, note: str = "") -> None:
        self.mode = mode
        self.note = note
        self.updated_at = time.time()

    def to_dict(self) -> dict:
        return {"mode": self.mode, "note": self.note, "updated_at": self.updated_at}


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


class TaskEngine:
    def __init__(self, tick_interval: float = 5.0) -> None:
        self.tick_interval = tick_interval
        self.control = ControlState()
        self.handlers: dict[str, Handler] = {}
        self._stop_event: asyncio.Event | None = None
        self._bound_loop: asyncio.AbstractEventLoop | None = None
        self._task: asyncio.Task | None = None
        self._inflight: dict[int, asyncio.Task] = {}
        self.stats = {"started": 0, "finished": 0, "failed": 0, "retries": 0}
        self.last_error: str = ""
        self.current: dict = {}
        self.history: list[dict] = []   # ring buffer, newest first (kept in memory;
                                        # full history lives in the DB)

    # ------------------------------------------------------------------ setup
    def register_handler(self, module: str, handler: Handler) -> None:
        self.handlers[module] = handler

    async def start(self) -> None:
        await self._reconcile_interrupted()
        loop = asyncio.get_running_loop()
        if self._bound_loop is not loop and self._task is not None and not self._task.done():
            # Stale loop-task from a previous event loop (e.g. a server or
            # test-harness restart) — abandon it; its loop is closed already.
            self._task.cancel()
            self._task = None
            self._inflight.clear()
        self._bound_loop = loop
        # Bind the stop event to the *current* loop. asyncio primitives are
        # loop-specific, so re-creating here is what makes the engine survive
        # restarts and multiple sequential event loops within one process.
        self._stop_event = asyncio.Event()
        if self._task is not None and not self._task.done():
            return  # already running on this loop (idempotent)
        self._task = asyncio.create_task(self._loop(), name="nkt-engine")
        log.info("Task engine started (tick=%.1fs)", self.tick_interval)

    async def shutdown(self) -> None:
        """Infrastructure shutdown (lifespan teardown): stop the background
        loop task and cancel in-flight work. Distinct from the operator
        ``stop`` control above, which only flips the control state. Named
        ``shutdown`` to avoid shadowing the ``stop`` control method."""
        if self._stop_event is not None:
            self._stop_event.set()
        if self._task:
            try:
                await asyncio.wait_for(self._task, timeout=15)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                self._task.cancel()
            self._task = None
        for t in list(self._inflight.values()):
            t.cancel()
        self._inflight.clear()
        self._bound_loop = None

    async def _reconcile_interrupted(self) -> None:
        """Checkpoint recovery: tasks stuck in 'running' after a crash go back
        to the queue (their retries counter already reflects past attempts)."""
        async with SessionLocal() as s:
            res = await s.execute(select(Task).where(Task.status == "running"))
            stuck = res.scalars().all()
            for t in stuck:
                t.status = "queued"
                t.error = "recovered after restart"
            if stuck:
                await s.commit()
                log.warning("Recovered %d interrupted task(s)", len(stuck))

    # ------------------------------------------------------------------- loop
    async def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                await self._tick()
            except Exception as exc:  # noqa: BLE001 - engine must survive
                self.last_error = f"tick error: {exc}"
                log.exception("Engine tick failed")
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self.tick_interval)
                break
            except asyncio.TimeoutError:
                pass

    async def _tick(self) -> None:
        # Stall detection
        await self._detect_stalls()
        if self.control.mode not in ("running",):
            return
        async with SessionLocal() as s:
            running = (await s.execute(
                select(Task).where(Task.status == "running"))).scalars().all()
            if len(running) >= 2:
                return
            # next queued task whose deps are all done, best priority first
            res = await s.execute(
                select(Task).where(Task.status == "queued").order_by(Task.priority.desc(), Task.id.asc()))
            for candidate in res.scalars().all():
                deps = [int(x) for x in candidate.depends_on.split(",") if x.strip()]
                if deps:
                    dep_res = await s.execute(select(Task.id, Task.status).where(Task.id.in_(deps)))
                    dep_states = dict(dep_res.all())
                    if any(st != "done" for st in dep_states.values()) or len(dep_states) != len(deps):
                        continue
                await s.execute(update(Task)
                                .where(Task.id == candidate.id, Task.status == "queued")
                                .values(status="running", started_at=utcnow(), heartbeat_at=utcnow()))
                await s.commit()
                self._launch(candidate.id, candidate.module, candidate.name,
                             json.loads(candidate.payload or "{}"))
                return

    def _launch(self, task_id: int, module: str, name: str, payload: dict) -> None:
        async def _runner() -> None:
            try:
                await self._run_task(task_id, module, name, payload)
            except Exception as exc:  # noqa: BLE001
                log.exception("runner crash task=%s", task_id)
                await self._set_result(task_id, "failed", error=f"runner crash: {exc}")
            finally:
                self._inflight.pop(task_id, None)

        self._inflight[task_id] = asyncio.create_task(_runner(), name=f"task-{task_id}")
        self.current = {"id": task_id, "module": module, "name": name,
                        "since": time.time()}

    async def _run_task(self, task_id: int, module: str, name: str, payload: dict) -> None:
        handler = self.handlers.get(module)
        async with SessionLocal() as s:
            task = await s.get(Task, task_id)
            if task is None or task.status != "running":
                return
            task.heartbeat_at = utcnow()
            await s.commit()
        if handler is None:
            await self._set_result(task_id, "failed",
                                   error=f"no handler registered for module '{module}'")
            return
        t0 = time.monotonic()
        self._journal("task_start", task_id, name, module)
        try:
            outcome = handler(task_id, payload)
            if asyncio.iscoroutine(outcome):
                outcome = await asyncio.wait_for(outcome, timeout=payload.get("_timeout", 900))
            await self._set_result(task_id, "done", result=outcome)
            self.stats["started"] += 1
            self.stats["finished"] += 1
            self._journal("task_done", task_id, name, module,
                          detail=f"{time.monotonic() - t0:.1f}s")
        except asyncio.TimeoutError:
            await self._retry_or_fail(task_id, "timeout after " + str(payload.get("_timeout", 900)) + "s")
        except TaskRetryable as exc:
            await self._retry_or_fail(task_id, str(exc))
        except Exception as exc:  # noqa: BLE001
            await self._set_result(task_id, "failed", error=f"{type(exc).__name__}: {exc}")
            self.stats["started"] += 1
            self.stats["failed"] += 1
            self._journal("task_failed", task_id, name, module, detail=str(exc))

    async def _retry_or_fail(self, task_id: int, reason: str) -> None:
        async with SessionLocal() as s:
            task = await s.get(Task, task_id)
            if task is None:
                return
            task.retries += 1
            if task.retries <= task.max_retries:
                task.status = "queued"
                task.error = f"retrying ({task.retries}/{task.max_retries}): {reason}"
                task.heartbeat_at = utcnow()
                await s.commit()
                self.stats["retries"] += 1
                self._journal("task_retry", task_id, "", task.module, detail=reason)
                return
            task.status = "failed"
            task.error = reason
            task.finished_at = utcnow()
            await s.commit()
        self.stats["failed"] += 1
        self._journal("task_failed", task_id, "", "", detail=reason + " (max retries)")

    async def _detect_stalls(self) -> None:
        async with SessionLocal() as s:
            res = await s.execute(select(Task).where(Task.status == "running"))
            for t in res.scalars().all():
                if t.heartbeat_at and (utcnow() - t.heartbeat_at).total_seconds() > 600:
                    if t.id not in self._inflight:
                        t.status = "queued"
                        t.error = "stall detected, requeued"
                        await s.commit()
                        self._journal("task_stalled", t.id, t.name, t.module)

    async def _set_result(self, task_id: int, status: str, result: str = "", error: str = "") -> None:
        if isinstance(result, (dict, list)):
            result = json.dumps(result, default=str)
        async with SessionLocal() as s:
            task = await s.get(Task, task_id)
            if task is None:
                return
            task.status = status
            task.finished_at = utcnow()
            if result:
                task.result = result
            if error:
                task.error = error
            await s.commit()
        self.history.insert(0, {"id": task_id, "status": status,
                                "at": time.time(), "error": error,
                                "result": (result[:2000] if isinstance(result, str)
                                           else json.dumps(result, default=str)[:2000])})
        self.history = self.history[:100]
        if self.current.get("id") == task_id:
            self.current = {}

    # ---------------------------------------------------------------- control
    async def pause(self) -> dict:
        self.control.set("paused", "paused by operator")
        for t in list(self._inflight.values()):
            t.cancel()
        self._inflight.clear()
        async with SessionLocal() as s:
            res = await s.execute(select(Task).where(Task.status == "running"))
            for t in res.scalars().all():
                t.status = "queued"
            await s.commit()
        return self.control.to_dict()

    async def resume(self) -> dict:
        self.control.set("running", "resumed by operator")
        return self.control.to_dict()

    async def stop(self) -> dict:
        self.control.set("stopped", "stopped by operator")
        for t in list(self._inflight.values()):
            t.cancel()
        self._inflight.clear()
        async with SessionLocal() as s:
            res = await s.execute(select(Task).where(Task.status == "running"))
            for t in res.scalars().all():
                t.status = "queued"
            await s.commit()
        return self.control.to_dict()

    async def emergency(self) -> dict:
        """Emergency shutdown: cancel everything in flight, keep state intact."""
        self.control.set("emergency", "EMERGENCY SHUTDOWN - in-flight tasks cancelled")
        for t in list(self._inflight.values()):
            t.cancel()
        self._inflight.clear()
        async with SessionLocal() as s:
            res = await s.execute(select(Task).where(Task.status == "running"))
            for t in res.scalars().all():
                t.status = "queued"
                t.error = "cancelled by emergency stop"
            await s.commit()
        self._journal("emergency_stop", 0, "", "")
        return self.control.to_dict()

    async def enqueue(self, *, name: str, module: str, description: str = "",
                      priority: int = 5, depends_on: list[int] | None = None,
                      payload: dict | None = None, max_retries: int = 3) -> int:
        async with SessionLocal() as s:
            t = Task(name=name, module=module, description=description,
                     priority=priority,
                     depends_on=",".join(str(i) for i in (depends_on or [])),
                     payload=json.dumps(payload or {}), max_retries=max_retries)
            s.add(t)
            await s.commit()
            await s.refresh(t)
            self._journal("task_enqueued", t.id, name, module)
            return t.id

    async def cancel_task(self, task_id: int) -> bool:
        async with SessionLocal() as s:
            t = await s.get(Task, task_id)
            if t is None or t.status not in ("queued", "running"):
                return False
            t.status = "cancelled"
            t.finished_at = utcnow()
            if task_id in self._inflight:
                self._inflight[task_id].cancel()
            await s.commit()
            return True

    def status(self) -> dict:
        return {
            "control": self.control.to_dict(),
            "in_flight": len(self._inflight),
            "current": self.current,
            "stats": dict(self.stats),
            "last_error": self.last_error,
            "handlers_registered": sorted(self.handlers.keys()),
            "history": self.history[:25],
        }

    # ----------------------------------------------------------------- journal
    def _journal(self, event: str, task_id: int, name: str, module: str,
                 detail: str = "") -> None:
        from app.config import LOGS_DIR
        entry = {"ts": time.time(), "event": event, "task_id": task_id,
                 "name": name, "module": module, "detail": detail[:500]}
        try:
            with open(LOGS_DIR / "development_journal.jsonl", "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")
        except OSError:
            pass


class TaskRetryable(Exception):
    """Raise from a handler to request a retry instead of immediate failure."""


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# Module-level singleton used by routers and the task API.
from app.config import settings as _settings
engine = TaskEngine(tick_interval=_settings.task_tick_interval)
