#!/usr/bin/env bash
# End-to-end consent-gate test for the malware-lab REAL-WORLD mode.
# Starts a fresh backend, exercises the full disclaimer -> arm -> countdown ->
# run flow, asserts every safety property, then tears the server down.
#
# NOTE: the server must run in the same process tree as this script (the
# sandbox reaps background processes when a command exits), so the whole
# test is self-contained in one invocation.
set -u
cd "$(dirname "$0")/.."
B=http://127.0.0.1:8080/api/malware-lab
PY=./venv/bin/python
PHRASE='I UNDERSTAND THIS IS MY OWN RISK'
PASS=0; FAIL=0
ok()  { echo "  [PASS] $1"; PASS=$((PASS+1)); }
bad() { echo "  [FAIL] $1"; FAIL=$((FAIL+1)); }

# ---- boot server -----------------------------------------------------------
"$PY" -m app.run > /tmp/nk_server.log 2>&1 &
SRV=$!
trap 'kill $SRV 2>/dev/null; wait $SRV 2>/dev/null' EXIT
for i in $(seq 1 60); do
  code=$(curl -s -o /dev/null -w "%{http_code}" $B/readiness 2>/dev/null)
  [ "$code" = "200" ] && break
  sleep 0.5
done
[ "$code" = "200" ] && ok "backend ready on :8080" || { bad "backend did not start"; tail -15 /tmp/nk_server.log; exit 1; }

# ---- 1. disclaimer ---------------------------------------------------------
echo "== 1. disclaimer endpoint =="
D=$(curl -s $B/real-world/disclaimer)
echo "$D" | "$PY" -c "
import sys,json
d=json.load(sys.stdin)
assert d['disclaimer_version']==1, d
assert d['phrase']=='I UNDERSTAND THIS IS MY OWN RISK', d
assert d['countdown_seconds']==10, d
assert 'OWN RISK' in d['text'] and 'LOCAL ONLY' in d['text'] and 'OFFLINE ONLY' in d['text']
assert d['safety']['synthetic_data_only'] is False
print('  [PASS] disclaimer: exact phrase + 10s countdown + full text + real-data safety block')
" && PASS=$((PASS+1)) || bad "disclaimer shape: $D"

# ---- 2. arm with wrong phrase (expect 400) ---------------------------------
echo "== 2. arm with WRONG phrase =="
code=$(curl -s -o /tmp/r1.json -w "%{http_code}" -X POST $B/real-world/arm -H 'Content-Type: application/json' -d '{"phrase":"totally wrong phrase"}')
[ "$code" = "400" ] && ok "wrong phrase rejected with HTTP 400" || bad "wrong phrase should be 400, got $code: $(cat /tmp/r1.json)"

# ---- 3. arm with correct phrase --------------------------------------------
echo "== 3. arm with CORRECT phrase =="
ARM=$(curl -s -X POST $B/real-world/arm -H 'Content-Type: application/json' -d "{\"phrase\":\"$PHRASE\"}")
TOK=$(echo "$ARM" | "$PY" -c "import sys,json;d=json.load(sys.stdin);assert d['ok'];assert d['countdown_seconds']==10;print(d['token'])" 2>/dev/null)
[ -n "$TOK" ] && ok "arm succeeded, one-shot token issued: ${TOK:0:8}..." || { bad "arm failed: $ARM"; exit 1; }

# ---- 4. run BEFORE countdown elapses (expect 403, token NOT consumed) ------
echo "== 4. run immediately (countdown not elapsed) =="
code=$(curl -s -o /tmp/r2.json -w "%{http_code}" -X POST $B/real-world/run -H 'Content-Type: application/json' -d "{\"kind\":\"worm\",\"token\":\"$TOK\"}")
[ "$code" = "403" ] && ok "pre-countdown run blocked with HTTP 403 (real gate, not just UI)" || bad "early run should be 403, got $code: $(cat /tmp/r2.json)"
code=$(curl -s -o /tmp/r2b.json -w "%{http_code}" -X POST $B/real-world/run -H 'Content-Type: application/json' -d "{\"kind\":\"worm\",\"token\":\"$TOK\"}")
[ "$code" = "403" ] && ok "rejected attempt did not consume the token" || bad "token consumed on 403?"

# ---- 5. real 10 s countdown, then run --------------------------------------
echo "== 5. waiting the real 10 s countdown =="
sleep 11
code=$(curl -s -o /tmp/r3.json -w "%{http_code}" -X POST $B/real-world/run -H 'Content-Type: application/json' -d "{\"kind\":\"worm\",\"token\":\"$TOK\"}")
[ "$code" = "200" ] && ok "post-countdown worm run succeeded (HTTP 200)" || bad "post-countdown run failed: $code $(head -c 200 /tmp/r3.json)"
"$PY" -c "
import json
d=json.load(open('/tmp/r3.json'))
assert d.get('mode')=='real_world', 'missing real_world mode flag'
assert d.get('capability')=='worm'
assert d.get('safety',{}).get('synthetic_data_only') is False, 'real-world must NOT claim synthetic data'
assert d.get('safety',{}).get('local_only') is True
assert d.get('safety',{}).get('offline_only') is True
assert d.get('safety',{}).get('no_third_party') is True
assert d.get('dirs_infected',0) > 0, 'worm should have infected real dirs'
assert d.get('files_copied',0) > 0, 'worm should have copied real files'
base=str(d.get('base_dir',''))
assert 'game3' in base and 'nachtklaue' in base, 'run must be confined to project root: %s' % base
print('  [PASS] worm: dirs_infected=%d files_copied=%d, confined to %s' % (d.get('dirs_infected'), d.get('files_copied'), base))
" && PASS=$((PASS+1)) || bad "worm result flags wrong: $(head -c 400 /tmp/r3.json)"

# ---- 6. one-shot: reuse token (expect 403) ----------------------------------
echo "== 6. token reuse (one-shot) =="
code=$(curl -s -o /tmp/r4.json -w "%{http_code}" -X POST $B/real-world/run -H 'Content-Type: application/json' -d "{\"kind\":\"worm\",\"token\":\"$TOK\"}")
[ "$code" = "403" ] && ok "reused token rejected with HTTP 403 (one-shot, no replay)" || bad "token reuse should be 403, got $code: $(cat /tmp/r4.json)"

# ---- 7. forged / unknown token (expect 403) --------------------------------
echo "== 7. forged token =="
code=$(curl -s -o /tmp/r5.json -w "%{http_code}" -X POST $B/real-world/run -H 'Content-Type: application/json' -d '{"kind":"worm","token":"forged-token-1234567890"}')
[ "$code" = "403" ] && ok "forged token rejected with HTTP 403" || bad "forged token should be 403, got $code"
# unknown capability with a fresh valid arm (expect 400, not 403)
ARM4=$(curl -s -X POST $B/real-world/arm -H 'Content-Type: application/json' -d "{\"phrase\":\"$PHRASE\"}")
TOK4=$(echo "$ARM4" | "$PY" -c "import sys,json;print(json.load(sys.stdin)['token'])" 2>/dev/null)
sleep 11   # let the countdown elapse so the gate passes and dispatch is tested
code=$(curl -s -o /tmp/r5b.json -w "%{http_code}" -X POST $B/real-world/run -H 'Content-Type: application/json' -d "{\"kind\":\"nukes\",\"token\":\"$TOK4\"}")
[ "$code" = "400" ] && ok "unknown capability rejected with HTTP 400" || bad "unknown kind should be 400, got $code: $(cat /tmp/r5b.json)"

# ---- 8. path-escape containment (expect 400 via ValueError) -----------------
echo "== 8. path-escape containment =="
ARM2=$(curl -s -X POST $B/real-world/arm -H 'Content-Type: application/json' -d "{\"phrase\":\"$PHRASE\"}")
TOK2=$(echo "$ARM2" | "$PY" -c "import sys,json;print(json.load(sys.stdin)['token'])" 2>/dev/null)
sleep 11
code=$(curl -s -o /tmp/r6.json -w "%{http_code}" -X POST $B/real-world/run -H 'Content-Type: application/json' \
  -d "{\"kind\":\"credsteal\",\"token\":\"$TOK2\",\"target_dir\":\"../../outside_the_project\"}")
case "$code" in 400|403) ok "path escape blocked with HTTP $code (nothing outside the project is touched)";;
*) bad "path escape should be blocked, got $code: $(cat /tmp/r6.json)";; esac

# ---- 9. credsteal on a REAL local file (read-only, own risk) ----------------
echo "== 9. credsteal against a real local file (own risk, read-only) =="
ARM3=$(curl -s -X POST $B/real-world/arm -H 'Content-Type: application/json' -d "{\"phrase\":\"$PHRASE\"}")
TOK3=$(echo "$ARM3" | "$PY" -c "import sys,json;print(json.load(sys.stdin)['token'])" 2>/dev/null)
sleep 11
RECDIR=data/malware_lab/rw_recon
mkdir -p "$RECDIR"
printf 'export PASSWORD=RealWorld#pw-777\nuser=bob\nbase64=U2VjcmV0VG9rZW4tMTIzNDU=\n' > "$RECDIR/sample.env"
ORIG=$(md5sum "$RECDIR/sample.env" | cut -d' ' -f1)
code=$(curl -s -o /tmp/r7.json -w "%{http_code}" -X POST $B/real-world/run -H 'Content-Type: application/json' -d "{\"kind\":\"credsteal\",\"token\":\"$TOK3\",\"target_dir\":\"$RECDIR\"}")
[ "$code" = "200" ] && ok "real-file credsteal run returned HTTP 200" || bad "real-file credsteal failed: $code $(head -c 200 /tmp/r7.json)"
NEW=$(md5sum "$RECDIR/sample.env" | cut -d' ' -f1)
[ "$ORIG" = "$NEW" ] && ok "operator file left UNCHANGED (scan is read-only)" || bad "operator file was MODIFIED!"
"$PY" -c "
import json
d=json.load(open('/tmp/r7.json'))
assert d.get('operator_supplied_target') is True, 'operator target flag missing'
found=d.get('credentials_harvested',0)
assert found>=2, 'expected >=2 creds harvested from sample.env, got %s' % found
kinds=d.get('by_kind',{})
assert kinds.get('plaintext',0)>=1 and kinds.get('base64',0)>=1, kinds
print('  [PASS] harvested %d real creds from operator file (by_kind=%s), read-only' % (found, kinds))
" && PASS=$((PASS+1)) || bad "harvest result wrong: $(head -c 400 /tmp/r7.json)"

# ---- 10. ransomware reversibility on real files -----------------------------
echo "== 10. real ransomware run (must self-restore) =="
ARM5=$(curl -s -X POST $B/real-world/arm -H 'Content-Type: application/json' -d "{\"phrase\":\"$PHRASE\"}")
TOK5=$(echo "$ARM5" | "$PY" -c "import sys,json;print(json.load(sys.stdin)['token'])" 2>/dev/null)
sleep 11
code=$(curl -s -o /tmp/r8.json -w "%{http_code}" -X POST $B/real-world/run -H 'Content-Type: application/json' -d "{\"kind\":\"ransomware\",\"token\":\"$TOK5\",\"n_files\":4}")
[ "$code" = "200" ] && ok "ransomware run returned HTTP 200" || bad "ransomware run failed: $code $(head -c 200 /tmp/r8.json)"
"$PY" -c "
import json,os
d=json.load(open('/tmp/r8.json'))
assert d.get('restored') is True
assert d.get('reversibility_proven') is True, d.get('restored_fail')
assert d.get('files_encrypted',0)==4
base=str(d.get('base_dir',''))
leftover=[f for f in os.listdir(base) if f.endswith('.locked')]
assert not leftover, 'locked files left behind: %s' % leftover
print('  [PASS] 4 real files encrypted then RESTORED byte-for-byte, no locked files left')
" && PASS=$((PASS+1)) || bad "ransomware reversibility failed: $(head -c 400 /tmp/r8.json)"

# ---- 11. real-world capabilities menu --------------------------------------
echo "== 11. real-world capabilities menu =="
C=$(curl -s $B/real-world/capabilities)
echo "$C" | "$PY" -c "
import sys,json
d=json.load(sys.stdin)
caps=[c['key'] for c in d['capabilities']]
assert set(caps)=={'worm','ransomware','credsteal','spyware','botnet'}, caps
assert d['safety']['synthetic_data_only'] is False
assert d['safety']['data_is_real'] is True
assert d['safety']['local_only'] and d['safety']['offline_only'] and d['safety']['no_third_party']
print('  [PASS] menu lists all 5 real-world capabilities; safety block correct (data_is_real)')
" && PASS=$((PASS+1)) || bad "capabilities menu wrong"

# ---- 12. confined synthetic lab still works (regression) -------------------
echo "== 12. confined synthetic lab regression =="
code=$(curl -s -o /tmp/r9.json -w "%{http_code}" -X POST $B/run -H 'Content-Type: application/json' -d '{"kind":"credsteal","n_hosts":2}')
[ "$code" = "200" ] && ok "confined synthetic /run still works (regression)" || bad "confined /run broken: $code $(head -c 200 /tmp/r9.json)"

echo
echo "============================== RESULT ==============================="
echo "PASS: $PASS   FAIL: $FAIL"
[ $FAIL -eq 0 ] && echo "ALL REAL-WORLD CONSENT-GATE CHECKS PASSED" || echo "SOME CHECKS FAILED"
exit $FAIL
