"""SQLAlchemy 2.x async database layer for NACHTKLAUE (SQLite first)."""
from __future__ import annotations

from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy import (
    String, Integer, Float, Text, DateTime, Boolean, ForeignKey,
)
from datetime import datetime, timezone
from app.config import DB_PATH

DATABASE_URL = f"sqlite+aiosqlite:///{DB_PATH}"

engine = create_async_engine(DATABASE_URL, echo=False, future=True)
SessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


# ---------------------------------------------------------------------------
# Task queue
# ---------------------------------------------------------------------------
class Task(Base):
    __tablename__ = "tasks"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200), index=True)
    module: Mapped[str] = mapped_column(String(80), index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    priority: Mapped[int] = mapped_column(Integer, default=5, index=True)
    # queued | running | paused | done | failed | cancelled
    status: Mapped[str] = mapped_column(String(20), default="queued", index=True)
    depends_on: Mapped[str] = mapped_column(String(500), default="")   # comma ids
    retries: Mapped[int] = mapped_column(Integer, default=0)
    max_retries: Mapped[int] = mapped_column(Integer, default=3)
    result: Mapped[str] = mapped_column(Text, default="")
    error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    payload: Mapped[str] = mapped_column(Text, default="{}")  # JSON

    def to_dict(self) -> dict:
        return {
            "id": self.id, "name": self.name, "module": self.module,
            "description": self.description, "priority": self.priority,
            "status": self.status, "depends_on": [
                int(x) for x in self.depends_on.split(",") if x.strip()],
            "retries": self.retries, "max_retries": self.max_retries,
            "result": self.result, "error": self.error,
            "created_at": _iso(self.created_at), "started_at": _iso(self.started_at),
            "finished_at": _iso(self.finished_at),
            "heartbeat_at": _iso(self.heartbeat_at),
        }


# ---------------------------------------------------------------------------
# Scan results
# ---------------------------------------------------------------------------
class ScanResult(Base):
    __tablename__ = "scan_results"

    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(40), index=True)  # nmap, arp, web, vuln, ...
    target: Mapped[str] = mapped_column(String(255), index=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="done")
    data: Mapped[str] = mapped_column(Text, default="{}")  # JSON payload

    def to_dict(self) -> dict:
        import json
        return {
            "id": self.id, "kind": self.kind, "target": self.target,
            "started_at": _iso(self.started_at),
            "finished_at": _iso(self.finished_at),
            "status": self.status,
            "data": json.loads(self.data) if self.data else {},
        }


# ---------------------------------------------------------------------------
# Vulnerabilities / CVEs
# ---------------------------------------------------------------------------
class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id: Mapped[int] = mapped_column(primary_key=True)
    cve: Mapped[str] = mapped_column(String(20), unique=True, index=True)
    title: Mapped[str] = mapped_column(String(500), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    cvss_score: Mapped[float] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str] = mapped_column(String(255), default="")
    cwe: Mapped[str] = mapped_column(String(40), default="")
    affected: Mapped[str] = mapped_column(String(500), default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(20), default="open")  # open|in-progress|fixed|accepted
    added_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    def to_dict(self) -> dict:
        return {
            "id": self.id, "cve": self.cve, "title": self.title,
            "description": self.description, "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector, "cwe": self.cwe,
            "affected": self.affected, "remediation": self.remediation,
            "status": self.status, "added_at": _iso(self.added_at),
        }


# ---------------------------------------------------------------------------
# Lab VMs
# ---------------------------------------------------------------------------
class VirtualMachine(Base):
    __tablename__ = "virtual_machines"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True, index=True)
    os: Mapped[str] = mapped_column(String(60), default="linux")
    vcpus: Mapped[int] = mapped_column(Integer, default=2)
    ram_mb: Mapped[int] = mapped_column(Integer, default=4096)
    disk_gb: Mapped[int] = mapped_column(Integer, default=50)
    network: Mapped[str] = mapped_column(String(40), default="isolated")
    status: Mapped[str] = mapped_column(String(20), default="defined")
    qemu_pid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    notes: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    def to_dict(self) -> dict:
        return {
            "id": self.id, "name": self.name, "os": self.os,
            "vcpus": self.vcpus, "ram_mb": self.ram_mb, "disk_gb": self.disk_gb,
            "network": self.network, "status": self.status,
            "qemu_pid": self.qemu_pid, "notes": self.notes,
            "updated_at": _iso(self.updated_at),
        }


# ---------------------------------------------------------------------------
# Tool inventory
# ---------------------------------------------------------------------------
class SecurityTool(Base):
    __tablename__ = "security_tools"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True, index=True)
    category: Mapped[str] = mapped_column(String(40), index=True)
    description: Mapped[str] = mapped_column(String(500), default="")
    binary: Mapped[str] = mapped_column(String(255), default="")
    version: Mapped[str] = mapped_column(String(60), default="")
    installed: Mapped[bool] = mapped_column(Boolean, default=False)
    gpu_accel: Mapped[bool] = mapped_column(Boolean, default=False)
    checked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id, "name": self.name, "category": self.category,
            "description": self.description, "binary": self.binary,
            "version": self.version, "installed": self.installed,
            "gpu_accel": self.gpu_accel, "checked_at": _iso(self.checked_at),
        }


# ---------------------------------------------------------------------------
# AI conversation memory
# ---------------------------------------------------------------------------
class AIMessage(Base):
    __tablename__ = "ai_messages"

    id: Mapped[int] = mapped_column(primary_key=True)
    role: Mapped[str] = mapped_column(String(20))  # user|assistant|system
    agent: Mapped[str] = mapped_column(String(60), default="orchestrator", index=True)
    content: Mapped[str] = mapped_column(Text, default="")
    model: Mapped[str] = mapped_column(String(120), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id, "role": self.role, "agent": self.agent,
            "content": self.content, "model": self.model,
            "created_at": _iso(self.created_at),
        }


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


async def init_db() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def get_session() -> AsyncSession:
    async with SessionLocal() as session:
        yield session
