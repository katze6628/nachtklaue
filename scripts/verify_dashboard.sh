#!/bin/bash
# NACHTKLAUE dashboard-init verification (2026-12-17)
# Runs backend + headless Chromium in one session so nothing is reaped.
cd /home/user/Documents/game3/nachtklaue
DIR=data/logs
PASS=0; FAIL=0
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); }
check() { # $1=desc $2=cmd...
  if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi
}

run_case() { # $1=label  $2=env (NKT_OLLAMA_URL=...)
  local label="$1" envurl="$2"
  echo "=============================================================="
  echo "CASE: $label"
  echo "=============================================================="
  env $envurl venv/bin/python -m app.run > $DIR/verify_server_$label.out 2>&1 &
  local SRV=$!
  for i in $(seq 1 30); do
    curl -s -m 2 -o /dev/null http://127.0.0.1:8080/ && break
    sleep 1
  done

  # 1) timing of the dashboard-critical endpoints
  local t_health t_aihealth
  t_health=$(curl -s -m 20 -o $DIR/verify_health_$label.json -w "%{time_total}" http://127.0.0.1:8080/api/system/health)
  echo "  /api/system/health: HTTP $(curl -s -o /dev/null -w '%{http_code}' -m 20 http://127.0.0.1:8080/api/system/health) in ${t_health}s -> $(cat $DIR/verify_health_$label.json)"
  t_aihealth=$(curl -s -m 30 -o $DIR/verify_aihealth_$label.json -w "%{time_total}" http://127.0.0.1:8080/api/ai/health)
  echo "  /api/ai/health: HTTP $(curl -s -o /dev/null -w '%{http_code}' -m 30 http://127.0.0.1:8080/api/ai/health) in ${t_aihealth}s"

  # 2) full endpoint sweep on the changed routers
  for ep in /api/system/health /api/system/scope /api/system/tools \
            /api/tasks/status /api/tasks /api/network/scans /api/ai/models; do
    local code
    code=$(curl -s -o /dev/null -w '%{http_code}' -m 20 "http://127.0.0.1:8080$ep")
    if [ "$code" = "200" ]; then ok "GET $ep -> 200"; else bad "GET $ep -> $code"; fi
  done

  # 3) task engine alive?
  check "task engine tick present in logs" "grep -q 'Task engine started' $DIR/verify_server_$label.out"

  # 4) real browser render
  timeout 90 chromium --headless=new --no-sandbox --disable-gpu \
    --virtual-time-budget=20000 --enable-logging=stderr \
    http://127.0.0.1:8080/ 2>$DIR/verify_console_$label.log > $DIR/verify_dom_$label.html
  local cexit=$?
  [ $cexit -eq 0 ] && ok "chromium exited cleanly" || bad "chromium exit=$cexit"
  local dom=$DIR/verify_dom_$label.html console=$DIR/verify_console_$label.log
  echo "  DOM size: $(wc -c < $dom) bytes"
  echo "  -- JS console errors:"
  grep -E "CONSOLE" $console | grep -viE "dbus|dbind" | head -10
  check "no 'Initialising command centre…' left in DOM" "! grep -q 'Initialising command centre' $dom"
  check "no 'Uncaught' errors in console" "! grep -E 'CONSOLE' $console | grep -q 'Uncaught'"
  check "nav rendered (20 items)" "test \$(grep -c 'nav-item' $dom) -ge 20"
  check "overview stat cards rendered" "test \$(grep -c 'data-stat' $dom) -ge 6"
  check "topbar health pill populated" "! grep -o 'health-pill\"[^§]*' $dom | grep -q '>—</span' "
  echo "  health pill: $(grep -o 'id=\"health-pill\"[^§]\{0,120\}' $dom | head -1)"
  echo "  AI stat card: $(grep -o 'data-stat=\"ai\"[^§]\{0,160\}' $dom | head -1 | sed 's/<[^>]*>/ /g')"
  echo "  System stat card: $(grep -o 'data-stat=\"health\"[^§]\{0,160\}' $dom | head -1 | sed 's/<[^>]*>/ /g')"

  kill $SRV 2>/dev/null
  wait $SRV 2>/dev/null
}

# Case 1: Ollama running (default local service)
run_case "ollama-up" "NKT_OLLAMA_URL=http://127.0.0.1:11434"

# Case 2: Ollama "temporarily disabled" -> dead port (deterministic; does
# not touch the real service)
run_case "ollama-down" "NKT_OLLAMA_URL=http://127.0.0.1:11435"

echo "=============================================================="
echo "RESULT: $PASS passed, $FAIL failed"
exit $FAIL
