"""Shared helpers for security modules: tool gating + lab target registry."""
from __future__ import annotations

import shutil
from dataclasses import dataclass


class ToolMissing(Exception):
    def __init__(self, name: str, hint: str = ""):
        self.name = name
        self.hint = hint
        super().__init__(f"required tool not installed: {name}"
                         + (f" — {hint}" if hint else ""))


def require_tool(*names: str, hint: str = "") -> str:
    """Return the path of the first available tool, else raise ToolMissing."""
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    raise ToolMissing(names[0], hint)


def tool_available(*names: str) -> bool:
    return any(shutil.which(n) for n in names)


@dataclass
class LabTarget:
    id: str
    name: str
    ip: str
    os: str
    notes: str = ""


# Registry of authorised lab targets (kept in memory; extended via API).
# Only these may be actively tested. Edit/extend in scripts or Settings.
LAB_TARGETS: list[LabTarget] = [
    LabTarget(id="lab1", name="Local test host", ip="127.0.0.1", os="linux",
              notes="Loopback — safe default target for web/network self-tests"),
]


def register_target(t: LabTarget) -> None:
    for existing in LAB_TARGETS:
        if existing.id == t.id:
            existing.ip = t.ip
            existing.os = t.os
            existing.notes = t.notes
            return
    LAB_TARGETS.append(t)


def targets() -> list[dict]:
    return [t.__dict__ for t in LAB_TARGETS]
