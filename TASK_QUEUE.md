# NACHTKLAUE — TASK QUEUE

> Persistent queue. Statuses: `DONE` · `IN PROGRESS` · `QUEUED` · `BLOCKED` · `DEFERRED`.
> Priority: `P0` critical · `P1` high · `P2` medium · `P3` low.
> Dependencies listed explicitly. Never start a task whose deps are not DONE.
>
> Last updated: 2026-12-18.

## IN PROGRESS

| ID | Priority | Task | Owner role | Deps | Notes |
|----|----------|------|-----------|------|-------|
| — | — | *(none — next up is T-317, which needs the user to unlock root)* | | | |

## QUEUED

| ID | Priority | Task | Owner role | Deps |
|----|----------|------|-----------|------|
| T-317 | P1 | **VM enablement (host-admin, needs root):** `sudo usermod -aG kvm user`, place lab ISOs in `data/vms/`, start first VM (Kali) via `/api/vm/start`, verify isolated lab NIC | Developer | user unlocks root | code is DONE (T-301); this is pure host config |
| T-306 | P2 | Tool Manager: install + verify nmap end-to-end scan → task → report | Security | apt access (root) |
| T-309 | P2 | Windows 11 lab VM + SMB/NTLM/Kerberos baseline audit via module D | Developer | T-317, Win11 ISO |
| T-310 | P3 | TypeScript conversion of frontend (optional, spec lists TS) | Developer | — |

## BLOCKED

| ID | Priority | Task | Blocked by |
|----|----------|------|-----------|
| T-311 | P2 | Real end-to-end network recon (nmap host discovery + port inventory) | nmap not installed (host) |
| T-312 | P3 | Malware dynamic analysis in REMnux VM | REMnux ISO + VM start (T-317) |
| T-313 | P3 | GPU-accelerated hashcat cracking | hashcat not installed; ROCm userspace check |

## DEFERRED

| ID | Priority | Task | Reason |
|----|----------|------|--------|
| T-314 | P3 | PostgreSQL optional backend | SQLite sufficient until scale needs arise (spec allows) |
| T-315 | P3 | Multiple concurrent Ollama models | Single sequential model is the honest design; document, don't fake |
| T-316 | P3 | Public-facing dashboard exposure | Spec mandates localhost-only by default |

## DONE (recent, 2026-12-17)

| ID | Task | Verified |
|----|------|----------|
| T-323 | **Database Scanner (module R):** OFFENSIVE database exposure/fingerprint/live-SQLi — 12 caps, no placeholders/fakes. 11 LOCAL runners against **real in-process DB protocol services on loopback** (real MySQL 4.1 handshake + **real wrong-password ERR 1045** with the genuine native-password algorithm recomputed both sides, real PostgreSQL startup/SSLRequest + `server_version`, real TDS prelogin/LOGIN7→LOGINACK, real Mongo OP_MSG/BSON encoded+decoded both ways, real Redis RESP, real SQLite forensics + a controlled bit-flip corruption delta + deleted-row recovery, real dump-file credential audit) + a **real SQLi lab on a real SQLite engine** (union/auth-bypass/blind/stacked) + automated local chain. 1 PUBLIC-MODE cap (`ds_public_db_exposure`) scope-gated → `403 ScopeViolation` before any byte leaves the process while off. Hard boundaries in code: loopback-only lab services the module itself starts, writes confined to `data/database_scanner/` (path-escape raises), and a **server-side consent gate** on every cap (attest phrase → one-shot token → 30 s cooldown → one-shot run; forged/replayed = 403). Frontend `viewDatabaseScanner` (nav id `databasescanner`). | 2026-12-19: 19 new tests (`tests/test_database_scanner.py`); sweep +3 endpoints (59/59); nav/views 27→28, prefixes 23→24; public mode verified 403-when-off only; suite **242 passed** |
| T-320 | **Google Dorks Abuse (module O):** passive OSINT — 3 local/analytical caps (curated dork library, ready-to-paste dork generator for a target domain, deterministic exposure model) on operator text only; 1 PUBLIC cap (`gd_public_exposure`, real bounded read-only search) double-gated by PUBLIC-mode setting + `check_scope` → `403 ScopeViolation` before any network I/O while off. Frontend `viewGoogleDorks` (nav id `googledorks`). | 2026-12-18: 12 new tests (`tests/test_google_dorks.py`); sweep +9 metadata endpoints |
| T-321 | **Combo List Checker (module P):** lab-only credential analysis — 3 fully offline caps: `cc_analyze` (real MD5/SHA-1/SHA-256/NTLM hashing + real Shannon entropy + real policy check + offline validation against a hash-only project registry `data/combo_checker/` + duplicate-password cluster reporting), `cc_registry` (add/list/remove, never round-trips plaintext), `cc_wordlist_mine` (mines a local wordlist). No network I/O → no consent/scope gate. Frontend `viewComboChecker` (nav id `combochecker`). | 2026-12-18: 14 new tests (`tests/test_combo_checker.py`); fully offline, no I/O |
| T-322 | **Webcam Finder (module Q):** public-webcam OSINT — 3 local/analytical caps (curated pattern library, ready-to-paste discovery-query generator for a location/venue, deterministic exposure model) on operator text only; 1 PUBLIC cap (`wc_public_discovery`, real bounded read-only keyword-targeted search) gated by the PUBLIC-mode setting → `403 ScopeViolation` before any network I/O while off. Frontend `viewWebcamFinder` (nav id `webcamfinder`). | 2026-12-18: 13 new tests (`tests/test_webcam.py`); public mode verified 403-when-off only |
| T-319 | **Traceless Operations (module N):** identity-hiding & traffic-obfuscation — 8 fully functional, deterministic, offline simulations on synthetic data only (VPN chain, proxy chain, traffic shaping, identity obfuscation, browser-fingerprint generation, path diversion, connection churn, circuit relay). No packet transmitted, no host state modified → no consent/scope gate. Safety envelope on every result; `_record` tags each row with a self-describing `capability`. Frontend `viewTraceless` (nav id `traceless`). | 2026-12-18: 15 new tests (`tests/test_traceless.py`) incl. full HTTP e2e over all 8 caps + persistence + `capability` tag + unknown-kind 400; sync `run()` wrapper now really executes; suite **184 passed** |
| T-318 | **WINDOWJUMPER:** most destructive/automated, Windows-specific module — 15 capabilities (9 real local/synthetic destructive runners: AES-GCM ransomware, NTLM hash kill, SAM/registry/evtx/PE/sector/Kerberos/WMI; 2 real loopback protocol attackers: SMB1 tree-connect + RDP X.224/T.125; 1 fully-automated `auto_chain` 11-step chain; 3 PUBLIC-mode caps double-gated by consent gate + platform public mode). Server-side consent gate: attestation phrase → one-shot token → 30 s cooldown (`NKT_WJ_COOLDOWN_S`); forged/replayed/skipped = 403. Public caps 403 while public mode OFF, before any network I/O | 2026-12-18: 25 new tests (gate contract, scope-boundary, genuine-behavior real MD4/AES-GCM/PE/byte-destruction/loopback sockets, e2e over HTTP); suite **169 passed**; pushed to GitHub `17893cd` |
| T-307 | **GPU sysfs fallback:** `host._probe_gpu` falls back to pure amdgpu sysfs (hwmon temp, `gpu_busy_percent`, VRAM bytes, PCI-id SKU mapping) when `rocm-smi` is absent; `GpuState.source` records provenance (`rocm-smi` \| `sysfs`); frontend badge updated | 2026-12-17: 3 deterministic monkeypatched tests (sensors read, absent card, source in dict); live probe on this host returns `source: rocm-smi` |
| T-308 | **Linux package-vulnerability audit:** `linuxsec._package_vuln_audit` — offline apt security-upgrade detection (authoritative) + online OSV/Debian CVE enrichment by installed version (`querybatch`), deduped by source, offline-degrading; wired into `scan_linux` as `package_vuln` section + summary field | live 2026-12-17: 2416 pkgs, 41 pending security upgrades (CVE-enriched), 247 tracked-CVE/no-local-fix, no overlap; 5 new deterministic tests, suite 68 passed |
| T-301 | Phase 3 virtualization management: `/api/vm/*` capability probe (KVM/QEMU/libvirt/docker), 4 lab profiles w/ isolation, RAM guards, max-2-concurrent, start/stop, journal | `vm.status()` 2026-12-17: QEMU 10.0.13 detected, `svm` flag, ~20 GB free; `start()` correctly refuses TCG fallback (no `/dev/kvm` in sandbox); code cleaned (os.kill stop path, `_now()`) |
| T-303 | Docker Compose option: `Dockerfile` (python:3.13-slim, `app.run` CMD), `docker-compose.yml` (port bound 127.0.0.1:8080 only, host-gateway Ollama URL, 2 GB mem limit, data/reports/evidence volumes), `.dockerignore` | YAML validated 2026-12-17; live `docker compose up` needs Docker (not in sandbox) — optional per spec §7 |
| T-304 | Reports HTML export: `/api/reports/generate?kind=…` renders real HTML from live module data | live 2026-12-17: `report-tools-*.html` produced (HTTP 200) |
| T-305 | Log rotation: `RotatingFileHandler` on `data/logs/nachtklaue.log` (5 MB x 5), uvicorn loggers captured; new `app/run.py` launcher with `log_config=None`; `scripts/start.sh` gains `--daemon`/`--stop`; systemd unit uses launcher | live run 2026-12-17: uvicorn + `nkt.main` lines appear in the rotating file; clean start/stop |
| T-302 | systemd **user** unit `nachtklaue.service` + `scripts/start.sh` (no root needed; `Restart=on-failure`, `MemoryMax=2G`) | files present; install = 1 `cp` + `systemctl --user enable --now` |
| T-2xx | Fix unregistered views: `overview` + `system` now `registerView`ed in `js/app.js` | 20/20 NAV ids covered; JS balanced |
| T-2xx | Security test suite (scope gate, CVSS, hash ID, header audit, DB round-trip) | 68 tests pass (packet + package-vuln tests added) |
| T-2xx | NTLMv1 48-hex identification + crack path fix | test pass |
| T-2xx | **Full end-to-end verification:** backend→task engine→real Linux audit task (SUID/SGID, sshd, scope) completed in 75 ms with real data; GPU 68 °C / 20.8 GB VRAM live; Ollama 11 models auto-detected; pause/resume control verified | 2026-12-17, this session |
| Phase 1 | Scaffold, venv, requirements, DB schema, Ollama auto-detect | running |
| Phase 2 | Dashboard, hardware monitor, task engine, 6 agent roles | 56 tests pass |

---
### Rules
- On resume: re-read DEVELOPMENT_STATUS.md §5, then pick the highest-priority IN PROGRESS or QUEUED task whose deps are satisfied.
- After each task: append to DONE, commit to git, update DEVELOPMENT_STATUS.md.
- If a task fails 3×: move to BLOCKED with reason, continue with independent tasks.
