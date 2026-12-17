# NACHTKLAUE — DEVELOPMENT STATUS

> **Recovery entry point.** After any restart, read this file first, then
> `TASK_QUEUE.md` (what to do next) and run `venv/bin/python -m pytest tests/ -q`
> to confirm the last commit still passes before continuing.
>
> Last updated: 2026-12-17 (by NACHTKLAUE agent)

## 1. Current implementation state (verified)

| Component | State | Verified by |
|---|---|---|
| Python 3.13 venv + deps (FastAPI, SQLAlchemy, httpx, pycryptodome, pytest) | ✅ works | `venv/bin/python -c "import fastapi"` |
| SQLite database (`data/nachtklaue.db`) with 6 tables: `tasks`, `scan_results`, `vulnerabilities`, `virtual_machines`, `security_tools`, `ai_messages` | ✅ works | `test_db_roundtrip` |
| FastAPI backend, 16 API prefixes (see ARCHITECTURE.md §4) | ✅ runs | server on `127.0.0.1:8080`, `/api/system/health` returns 200 |
| Task engine: priority queue, 5 s tick, checkpoints, crash recovery, retry cap, stall detection, control state machine (running/paused/stopped/emergency) | ✅ real | `test_engine_recovery`, code in `app/agent/engine.py` |
| 6 agent roles (orchestrator, research, developer, test, security, documentation) as role-prompted calls over **one** sequential Ollama model | ✅ real (documented honestly — not concurrent inference) | `app/agent/roles.py` |
| Ollama integration: model auto-detect (no hardcoded model), streaming chat, per-role history, usage | ✅ real | `app/services/ollama.py` |
| Hardware monitoring: CPU/RAM/swap/disk from /proc; AMD GPU via `rocm-smi` + sysfs VRAM (verified working on this host) | ✅ real | `app/services/host.py`, `/api/system/hardware` |
| Scope enforcement: lab CIDR allowlist gate on all network tasks | ✅ enforced + tested | `test_scope_gate` |
| Virtualization (Phase 3): `app/vm.py` + `/api/vm/*` — capability probe (KVM/QEMU/libvirt/docker), 4 lab profiles with isolation, RAM guards, max-2-concurrent, start/stop, journal | ✅ implemented. Verified 2026-12-17: QEMU 10.0.13 installed, CPU `svm` present, host kernel KVM modules loaded (`kvm`, `kvm_amd`). **Not present:** libvirt, Docker, `/dev/kvm` device visible in this sandbox — probe reports all of this honestly and `start()` refuses TCG fallback until `/dev/kvm` is accessible. ISOs still needed in `data/vms/`. | `vm.status()` run 2026-12-17 |
| React-less frontend (vanilla ES modules, no build step) with all 21 nav views registered (incl. Malware Lab REAL-WORLD) | ✅ all 21 views wired | `js/app.js` + `js/modules.js` |
| Automated tests | ✅ **112 passed** | `pytest tests/ -q` (2026-12-17) |

### Security modules — honest status

| Module | What actually works today | Tool-gated (reported as "not installed", never faked) |
|---|---|---|
| A. Network Recon | capability probe, scope gate, scan orchestration framework, TShark capture (if present) | nmap, arp-scan, tshark, tcpdump (not installed on host) |
| B. Vulnerability Mgmt | CVSS v3.1 scoring (real, tested), CVE lookup via NVD API **with dual-host DNS fallback** (`api.nvd.nist.gov` → `services.nvd.nist.gov`, verified live 2026-12-17), remediation tracking | — |
| C. Web Security | security-header audit, SQLi/XSS/CSRF/SSRF/path-traversal checks against lab targets (requests-level) | OWASP ZAP |
| D. Windows / AD | hardening checklists, EID reference, AD assessment plan, Impacket readiness check | Impacket, BloodHound CE, Sysinternals, no Windows lab VM yet |
| E. Linux Security | sshd_config review, SUID/SGID inventory, world-writable scan, service inventory, kernel knob audit, uid-0/empty-password baseline (pure /proc + /etc reads, read-only), **package-vulnerability audit** (offline apt security-upgrade detection + online OSV/Debian CVE enrichment by installed version, read-only, no root) | — (package-vuln runs without any extra binary; online enrichment degrades gracefully offline) |
| F. Malware Research | file hashing, strings, metadata, PE/ELF header parse (pure Python), YARA ruleset status | Ghidra, YARA, capa, FLOSS, Volatility, REMnux VM |
| G. Exploit Research | CVE PoC analysis framework, patch comparison | GDB/pwndbg, AFL++, libFuzzer, Metasploit (lab only) |
| H. Password Auditing | ~40 hash formats identified (tested), LM/NTLM DES with pycryptodome (tested), entropy/policy audit, offline crack with **bundled synthetic wordlist only** | hashcat, john (GPU backend not configured) |
| I. Forensics | evidence hashing + chain-of-custody JSONL, filesystem timeline (real), metadata extraction | The Sleuth Kit, Autopsy, plaso, Volatility 3 |
| J. Adversary Emulation | benign in-memory/file telemetry simulations mapped to MITRE ATT&CK IDs (no host execution, no network) | — (by design) |
| K. Malware Lab — confined **and** REAL-WORLD (own-risk) | **Confined:** genuinely functional malware behaviours on *synthetic* data only (worm virtual-FS replication, ransomware AES-256-GCM reversible, credential theft, keylogger/spyware local exfil, botnet C2 HMAC-framed loopback) in `data/malware_lab/`. **REAL-WORLD:** the same five behaviours operating on *real* local data — writes hard-confined to the project root, offline/loopback only, ransomware decrypts+restores byte-for-byte, credsteal read-only. Gated server-side (attest phrase → one-shot token → real 10 s countdown → one-shot run; forged/replayed = 403). | — (by design; defensive validation) |

## 2. Known problems / open items

1. **VM start on this host needs two host-admin steps** (root): add the
   user to the `kvm` group (`usermod -aG kvm user`) and place lab ISOs in
   `data/vms/`. The module itself is complete and verified (§1).
2. **GPU monitoring uses `rocm-smi` + sysfs** — both present and verified
   working on this host. If a future host lacks `rocm-smi`, the probe
   degrades gracefully to **pure amdgpu sysfs** (hwmon temperature,
   `gpu_busy_percent`, VRAM bytes, PCI-id SKU mapping) — implemented and
   tested (T-307, D-009); `GpuState.source` records the provenance.
3. **Deployment:** Docker Compose option ✅ (T-303: `Dockerfile`,
   `docker-compose.yml` bound to 127.0.0.1:8080, `.dockerignore`) — live
   `docker compose up` needs Docker, which is not installed in this
   sandbox (optional per spec §7). The primary path is the systemd
   *user* unit (`nachtklaue.service`) + `scripts/start.sh`; install is
   one command (see §4).
4. **Reports module** generates text/JSON/HTML (HTML export verified
   2026-12-17); no PDF export yet.
5. **Log rotation** ✅ implemented (T-305): `data/logs/nachtklaue.log`
   rotated at 5 MB x 5 backups; uvicorn loggers captured too.
6. Frontend has no build pipeline (intentional); no TypeScript yet —
   vanilla JS ES modules.

## 3. Roadmap position

- Phase 1 ✅ (host analysis, scaffold, backend, frontend, DB, Ollama)
- Phase 2 ✅ (dashboard, hardware monitoring, task engine, agent orchestration)
- **Phase 3 ✅ implemented** — virtualization management & lab isolation
  (honest capability probing, profiles, isolation, RAM guards). Remaining:
  host-admin `kvm` group + ISOs (user action, not code).
- Phases 4–6: tool integrations deepen as binaries are installed
  (nmap, hashcat, Ghidra, YARA, TSK, …) — all modules already implement
  the integration contract and report readiness honestly.
- Phase 7 ✅ (adversary emulation: benign ATT&CK telemetry simulations
  implemented; exploit research: CVE/PoC/patch framework implemented).
- **Malware Lab (K) ✅ 2026-12-17**: confined, offline malware behaviours
  (worm / ransomware / credential theft / keylogger+spyware / botnet C2)
  implemented in `app/modules/malware_lab.py` — real crypto (AES-256-GCM),
  real C2 framing (HMAC-SHA256, loopback), operating **only on synthetic
  data inside `data/malware_lab/`**. Never touches the host or any
  third-party system. 25 dedicated tests + UI page (modules.js
  `viewMalwareLab`).
- **Malware Lab — REAL-WORLD mode ✅ 2026-12-17**: the same five
  behaviours re-targeted at **real local data**, for defensive validation
  of the operator's own detection/response on their own machine.
  Gated server-side (attest phrase → one-shot token → real 10 s
  countdown → one-shot run; forged/replayed = 403), hard-confined to the
  project root, offline/loopback only; ransomware decrypts+restores
  byte-for-byte, credsteal is read-only. New `/api/malware-lab/real-world/*`
  routes, new UI page (modules.js `viewMalwareLabRW`, nav id
  `malwarelabrw`), and `/api/malware-lab/runs` now also lists the
  `rw_*` run kinds. 19-check live gate test
  (`tests/test_real_world_gate.sh`) + pytest coverage; suite now
  **112 passing**.
- Phase 8 ✅ (Docker Compose option, HTML report export, log rotation,
  systemd user unit — see §2).
- Phase 9 ✅ **final verification sweep passed 2026-12-17**:
  `scripts/verify_sweep.py` exercised **40/40 endpoints, 0 failures**
  (scope gate 403 confirmed, tool-gated endpoints report readiness
  honestly, read-only audits return real data). Remaining Phase 9
  items are host-admin actions, not code: kvm group + ISOs (T-317),
  tool installs (T-306).

## 4. How to run

```bash
cd /home/user/Documents/game3/nachtklaue
venv/bin/python -m pytest tests/ -q          # 112 tests, must pass before continuing

# Foreground (development):
venv/bin/python -m app.run        # or ./scripts/start.sh
# Logs: data/logs/nachtklaue.log (auto-rotated, 5 MB x 5 backups)

# Persistent (systemd user service, no root needed):
cp nachtklaue.service ~/.config/systemd/user/nachtklaue.service
systemctl --user daemon-reload
systemctl --user enable --now nachtklaue
# optional, survive logout:  loginctl enable-linger <user>
# check: systemctl --user status nachtklaue
```
UI: `http://127.0.0.1:8080/` (static served from `frontend/dist`, localhost-only).

## 5. Next actions (in order)

1. **VM enablement (host-admin, needs root):** `sudo usermod -aG kvm user`,
   then place lab ISOs in `data/vms/` and start a VM via `/api/vm/start` or
   the Virtual Machines page. Verify an isolated lab NIC. (T-317)
2. **Install security tools** via the Tool Manager (nmap first) and verify a
   real end-to-end recon: task → scan → report, all inside lab scope. (T-306)
3. ~~Final verification sweep~~ ✅ **DONE 2026-12-17**:
   `scripts/verify_sweep.py` → **40/40 endpoints, 0 failures**; plus a
   live end-to-end run against the real server (frontend served, full
   Linux audit → HTTP 200 in ~14 s with real CVE data). See
   CHANGELOG "Verified (live)" for details.

Remaining work is **host-admin / external**, not code (requires the user
to unlock root or provide media):
- T-317: `sudo usermod -aG kvm user` + lab ISOs → then start the first VM.
- T-306 / T-311: install nmap (or other tools) via Tool Manager, then a
  real out-of-loopback recon in an authorized lab scope.
- T-309 / T-312 / T-313: Windows 11 VM, REMnux dynamic analysis,
  hashcat GPU cracking — all downstream of the above.

Completed in the same window (see CHANGELOG 0.2.0): Docker Compose option,
HTML report export, log rotation (T-305), systemd user unit, Packet Analyzer
module (capture tool-gated + offline pcap analysis), live-verified network
scan depths (quick = pure socket probe, full = ICMP + TCP + passive banner,
scope gate 403 on out-of-scope targets).
