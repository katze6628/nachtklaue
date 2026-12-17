"""NACHTKLAUE global configuration.

All settings are overridable via NKT_ environment variables or
data/settings.json so the platform can be tuned without code changes.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

# --- Paths -----------------------------------------------------------------
PROJECT_ROOT = Path(__file__).resolve().parent.parent
# NKT_DATA_DIR lets tests / alternate deployments point the whole data store
# at a different location without touching the real project data.
_DATA_DIR_ENV = os.environ.get("NKT_DATA_DIR")
DATA_DIR = Path(_DATA_DIR_ENV).resolve() if _DATA_DIR_ENV else PROJECT_ROOT / "data"
REPORTS_DIR = PROJECT_ROOT / "reports"
EVIDENCE_DIR = PROJECT_ROOT / "evidence"
LOGS_DIR = DATA_DIR / "logs"
CAPTURES_DIR = DATA_DIR / "captures"
DB_PATH = DATA_DIR / "nachtklaue.db"
SETTINGS_PATH = DATA_DIR / "settings.json"

for _d in (DATA_DIR, REPORTS_DIR, EVIDENCE_DIR, LOGS_DIR, CAPTURES_DIR):
    _d.mkdir(parents=True, exist_ok=True)


def _load_file_settings() -> dict:
    if SETTINGS_PATH.exists():
        try:
            return json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return {}
    return {}


def _save_file_settings(settings: dict) -> None:
    SETTINGS_PATH.write_text(json.dumps(settings, indent=2), encoding="utf-8")


# --- Environment overrides -------------------------------------------------
_environ = os.environ


def _env(key: str, default):
    raw = _environ.get(f"NKT_{key.upper()}")
    if raw is None or raw == "":
        return default
    if isinstance(default, bool):
        return raw.lower() in ("1", "true", "yes", "on")
    if isinstance(default, int):
        try:
            return int(raw)
        except ValueError:
            return default
    if isinstance(default, float):
        try:
            return float(raw)
        except ValueError:
            return default
    return raw


class Settings:
    """Typed runtime settings with env + file overrides."""

    def __init__(self) -> None:
        self.file = _load_file_settings()

        self.host = _env("host", "127.0.0.1")
        self.port = _env("port", 8080)
        self.ollama_url = _env("ollama_url", "http://127.0.0.1:11434")
        self.ollama_timeout = _env("ollama_timeout", 120.0)

        # Autonomous task engine
        self.task_tick_interval = _env("task_tick_interval", 5.0)
        self.task_timeout = _env("task_timeout", 900)        # seconds per task
        self.max_retries = _env("max_retries", 3)
        self.stalled_task_seconds = _env("stalled_task_seconds", 600)

        # Resource limits for workers / VMs
        self.worker_cpu_percent_max = _env("worker_cpu_percent_max", 80)
        self.worker_ram_mb_max = _env("worker_ram_mb_max", 8192)
        self.max_vms_concurrent = _env("max_vms_concurrent", 2)

        # Log rotation (T-305)
        self.log_max_bytes = _env("log_max_bytes", 5 * 1024 * 1024)   # 5 MB per file
        self.log_backup_count = _env("log_backup_count", 5)           # keep 5 rotated files

        # AI
        self.ai_temperature = _env("ai_temperature", 0.3)
        self.ai_context = _env("ai_context", 8192)
        self.ai_default_model = _env("ai_default_model", "")  # empty = auto-detect

        # Security boundaries
        self.allowed_scan_cidrs = _env(
            "allowed_scan_cidrs", "127.0.0.0/8,192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,169.254.0.0/16"
        )
        self.allowed_scan_hosts = _env("allowed_scan_hosts", "localhost")

        # Risky opt-in (off by default): lifts the scope gate so every tool may
        # target public IPs / resolvable hostnames on the open internet. Only
        # ever flipped by the server-side consent gate in app/services/public_mode.py
        # (attest phrase -> one-shot token -> one-minute wait -> activate), never
        # by a plain settings PUT. See that module for the contract.
        self.public_mode = _env("public_mode", False)

        # Merge file overrides (last wins)
        for key, value in self.file.items():
            if hasattr(self, key):
                setattr(self, key, value)

    def to_dict(self) -> dict:
        return {
            "host": self.host,
            "port": self.port,
            "ollama_url": self.ollama_url,
            "ollama_timeout": self.ollama_timeout,
            "task_tick_interval": self.task_tick_interval,
            "task_timeout": self.task_timeout,
            "max_retries": self.max_retries,
            "stalled_task_seconds": self.stalled_task_seconds,
            "worker_cpu_percent_max": self.worker_cpu_percent_max,
            "worker_ram_mb_max": self.worker_ram_mb_max,
            "max_vms_concurrent": self.max_vms_concurrent,
            "log_max_bytes": self.log_max_bytes,
            "log_backup_count": self.log_backup_count,
            "ai_temperature": self.ai_temperature,
            "ai_context": self.ai_context,
            "ai_default_model": self.ai_default_model,
            "allowed_scan_cidrs": self.allowed_scan_cidrs,
            "allowed_scan_hosts": self.allowed_scan_hosts,
            "public_mode": self.public_mode,
        }

    def save(self) -> None:
        _save_file_settings(self.to_dict())


settings = Settings()
