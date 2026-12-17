"""NACHTKLAUE service launcher.

Runs uvicorn programmatically with ``log_config=None`` so the app's own
logging setup (rotating file handler, see ``app.main._setup_logging``) is
the single source of truth for both app and uvicorn loggers.

Usage:
    venv/bin/python -m app.run
"""
from __future__ import annotations

import uvicorn

from app.config import settings


def main() -> None:
    uvicorn.run(
        "app.main:app",
        host=settings.host,
        port=settings.port,
        log_config=None,          # our handlers capture uvicorn loggers
        access_log=True,
    )


if __name__ == "__main__":
    main()
