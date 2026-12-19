# NACHTKLAUE — ARCHITECTURE

> As-built. Updated 2026-12-17. If code and this file disagree, the code wins;
> fix this file in the same commit.

## 1. Design principles

1. **Honest capability reporting** — every module probes for its external tools
   (`app/modules/common.py: tool_available / require_tool`) and reports
   `installed: false` instead of faking results.
2. **Scope enforcement** — all network-affecting tasks pass through
   `app/services/scope.py: check_scope()`, which validates the target against
   the lab CIDR allowlist in `data/settings.json`. Violation ⇒ task fails with
   a `ScopeViolation`, never executes.
3. **One sequential AI model, many logical roles** — the six "agents"
   (orchestrator, research, developer, test, security, documentation) are
   role-prompted conversations over a single Ollama model
   (`app/agent/roles.py`). They are *not* concurrent inferences. This is
   documented, not hidden.
4. **Localhost-only** — backend binds `127.0.0.1:8080`; Ollama at
   `127.0.0.1:11434`. No external exposure by default.
5. **Read-only host audits** — Linux Security and Forensics modules only read
   `/proc`, `/etc`, and project-owned paths. No mutations on the host.
6. **Synthetic data only** — password cracking uses a bundled synthetic
   wordlist; adversary emulation creates only benign temp artifacts and
   cleans them up.

## 2. Process & runtime model

```
uvicorn (1 process, Python 3.13, venv/)
 ├─ FastAPI app (app/main.py)
 │   ├─ lifespan: create_all (SQLite), engine.start(), tool scan, hardware bcast
 │   ├─ 16 API routers (§4)
 │   ├─ WebSocket hub (app/ws.py) — broadcast hardware + task events
 │   └─ StaticFiles → frontend/dist
 ├─ TaskEngine (app/agent/engine.py)
 │   ├─ single asyncio background task, 5 s tick
 │   ├─ SQLite-backed queue: priority → created_at order
 │   ├─ per-task: handler dispatch, timeout, retry cap (3), checkpoint rows
 │   ├─ crash recovery: 'running' rows reset to 'queued' on startup
 │   ├─ stall detection: heartbeat column compared against tick interval
 │   └─ ControlState: paused | running | stopped | emergency (REST-controlled)
 └─ Services (stateless, imported by routers/engine)
     ├─ host.py   (CPU/RAM/disk from /proc; GPU via rocm-smi + sysfs VRAM, graceful fallback)
     ├─ ollama.py (model auto-detect, chat, stream, per-role history in DB)
     ├─ scope.py  (CIDR gate)
     └─ tools.py  (SecurityTool inventory: which(1) probes, version capture)
```

Ollama is a **separate** process on the host; the backend treats it as an
external dependency (health probed at `/api/system/health`). It is monitored
but not supervised by NACHTKLAUE.

## 3. Data layer (SQLite, `data/nachtklaue.db`)

| Table | Purpose |
|---|---|
| `tasks` | persistent queue + history (module, kind, target, payload JSON, status, priority, error, heartbeat, partial state JSON) |
| `scan_results` | network/web/other scan outputs with summary JSON |
| `vulnerabilities` | vuln inventory (CVE, CVSS vector/score, status, remediation) |
| `virtual_machines` | lab VM registry (profile, state, network, resources) |
| `security_tools` | tool inventory (name, path, version, installed, notes) |
| `ai_messages` | per-role conversation history |

Async SQLAlchemy 2.0 over aiosqlite. `NKT_DATA_DIR` env var relocates the
whole data store (tests use a temp dir).

## 4. API surface (23 prefixes)

| Prefix | Highlights |
|---|---|
| `/api/system` | `/health` `/hardware` `/scope` `/tools` `/tools/rescan` `/settings` (PUT) |
| `/api/tasks` | `/status` `/` (POST submit) `/{id}/cancel` `/control/{mode}` (pause/resume/stop/emergency) |
| `/api/ai` | `/models` `/roles` `/chat` `/chat/stream` (SSE) `/history/{role}` `/usage` |
| `/api/network` | scan submit/status/history, TShark capture (tool-gated) |
| `/api/vuln` | CVE lookup (NVD v2.0, dual-host DNS fallback), CVSS v3.1 calculator, inventory CRUD |
| `/api/web` | header audit, injection checks against lab targets |
| `/api/windows`, `/api/linux` | read-only audits, hardening checklists, EID reference |
| `/api/malware`, `/api/exploit` | static analysis (hash/strings/PE/ELF), CVE PoC framework |
| `/api/password` | hash identify, strength, crack (synthetic wordlist) |
| `/api/forensics` | evidence hash + chain-of-custody JSONL, fs timeline |
| `/api/adversary` | benign ATT&CK telemetry simulations |
| `/api/packets` | capture (tshark/tcpdump, tool- + scope-gated), capture listing, offline pcap analysis (pure-Python: protocol stack, conversations, top talkers) |
| `/api/vm` | profiles, readiness, registry (libvirt-gated create) |
| `/api/reports` | text/JSON report generation from tasks/scans |
| `/api/malware-lab` | confined synthetic malware behaviours + `/real-world/*` (server-side consent gate, project-confined, offline/loopback) |
| `/api/malicious-code` | OFFENSIVE module (own risk) — 31 caps; local/loopback run anywhere, PUBLIC-MODE caps scope-gated (`403` before I/O while off) + module consent gate |
| `/api/windowjumper` | Windows-specific DESTRUCTIVE module (own risk) — 15 caps; local/loopback run anywhere, PUBLIC-MODE caps scope-gated + module consent gate |
| `/api/traceless` | identity-hiding & traffic-obfuscation — 8 fully-offline, deterministic simulations on synthetic data (no I/O leaves the process → no consent/scope gate) |
| `/api/google-dorks` | passive-OSINT module (own risk) — 4 caps: 3 local/analytical (dork library, dork generator, exposure model) on operator text only; `gd_public_exposure` (real bounded read-only search) double-gated by PUBLIC-mode setting + `check_scope` on the domain → `403` before I/O while off |
| `/api/combo-checker` | lab-only credential-list analysis — 3 caps (`cc_analyze` real hash/entropy/policy + offline registry validation, `cc_registry` hash-only lab registry, `cc_wordlist_mine`), no network I/O → no consent/scope gate |
| `/api/webcam` | public-webcam OSINT module (own risk) — 4 caps: 3 local/analytical (pattern library, discovery-query generator, exposure model); `wc_public_discovery` (real bounded read-only search, keyword-targeted) gated by the PUBLIC-mode setting → `403` before I/O while off |
| `/api/database-scanner` | OFFENSIVE database module (own risk, double-gated) — 12 caps: 11 LOCAL runners against **real in-process DB protocol services on loopback** (real MySQL 4.1 handshake + real wrong-password ERR 1045, real PostgreSQL startup/SSLRequest, real TDS prelogin/LOGIN7→LOGINACK, real Mongo OP_MSG/BSON both ways, real Redis RESP, real SQLite forensics + controlled-corruption delta, real dump-file credential audit) + a **real SQLi lab on a real SQLite engine** (union/auth-bypass/blind/stacked) + automated local chain; 1 PUBLIC-MODE cap (`ds_public_db_exposure`) scope-gated → `403` before any byte leaves the process while off; **every** cap behind a server-side consent gate (attest phrase → one-shot token → 30 s cooldown) |

WebSocket: `ws://127.0.0.1:8080/ws` — events `hardware`, `task`, `ai`.

## 5. Frontend (`frontend/dist`, no build step)

- `index.html` + `css/app.css` (dark industrial theme, cyber-cat branding)
- `js/api.js` — fetch wrappers, WebSocket client, view registry (`registerView`)
- `js/app.js` — nav (28 items), routing, topbar engine controls,
  Overview + System Monitor views, hardware live-tail
- `js/modules.js` — all remaining 26 views (security modules, AI center,
  tasks, VMs, tools, reports, settings)

**All 28 nav entries are registered** (verified 2026-12-19; the count grew
with Malware Lab REAL-WORLD, Malicious Code OFFENSIVE, WINDOWJUMPER, Traceless
Operations, Google Dorks Abuse, Combo List Checker, Webcam Finder and Database
Scanner).

## 6. Security module capability matrix (as-built)

- Pure-Python (no external deps): CVSS v3.1, hash identification, PE/ELF
  header parse, sshd/SUID/kernel audit, fs timeline, entropy, scope gate,
  benign ATT&CK sims.
- Tool-gated (report `installed:false` until installed): nmap, arp-scan,
  tshark, tcpdump, ZAP, Impacket, BloodHound, Sysinternals, Ghidra, YARA,
  capa, FLOSS, Volatility, GDB, AFL++, Metasploit, hashcat, john, TSK,
  Autopsy, plaso.
- Integration contract: `app/modules/common.py` defines `Handler = (task_id,
  payload) -> dict`; `ToolMissing` is the standard "not installed" error;
  the engine records it as task `error` with status `failed` (retryable only
  when a dependency flag is set).

## 7. Resource limits & monitoring

- Worker limits in settings (`worker_cpu_percent_max`, `worker_ram_mb_max`),
  displayed on System Monitor; enforced at spawn for subprocess tasks.
- Hardware broadcast every 5 s over WebSocket; /proc readers are cheap.
- GPU: `rocm-smi` + sysfs `mem_info_vram_*` probe (verified working on this
  host); if the binary is missing, report `gpu.available=false` with a clear
  error — no silent failure.

## 8. Boundaries (what NACHTKLAUE will NOT do)

- No execution outside project paths except approved read-only host audits.
- No network targets outside the registered lab CIDRs.
- No root for ordinary work; root only for explicit system admin tasks
  (logged).
- No external transmission of credentials or private data.
- No unreviewed remote script execution as root.
