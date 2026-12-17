#!/usr/bin/env bash
# NACHTKLAUE — start the backend on 127.0.0.1:8080 (foreground).
#
# Usage:
#   scripts/start.sh            # foreground (Ctrl-C to stop)
#   scripts/start.sh --daemon   # background, writes data/server.pid
#   scripts/start.sh --stop     # stop the daemon
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p data/logs

case "${1:-}" in
  --stop)
    if [[ -f data/server.pid ]] && kill -0 "$(cat data/server.pid)" 2>/dev/null; then
      pid="$(cat data/server.pid)"
      kill "$pid"
      rm -f data/server.pid
      echo "stopped (pid $pid)"
    else
      echo "not running"
    fi
    exit 0
    ;;
esac

LAUNCH="venv/bin/python -m app.run"

if [[ "${1:-}" == "--daemon" ]]; then
  if [[ -f data/server.pid ]] && kill -0 "$(cat data/server.pid)" 2>/dev/null; then
    echo "already running (pid $(cat data/server.pid))"
    exit 0
  fi
  nohup $LAUNCH >> data/logs/server.out 2>&1 &
  echo $! > data/server.pid
  echo "started in background (pid $(cat data/server.pid)); log: data/logs/nachtklaue.log"
else
  exec $LAUNCH
fi
