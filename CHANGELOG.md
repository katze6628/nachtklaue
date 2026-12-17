# NACHTKLAUE — CHANGELOG

> Append-most-recent-first. Ties to git where committed; session work is
> listed until committed.
>
> Last updated: 2026-12-17.

## [Unreleased / session] — 2026-12-17

### Added
- **Malware Lab — REAL-WORLD mode (own risk, local + offline, project-confined).**
  A second, explicitly-gated mode of the Malware Lab: the same five
  genuinely functional behaviours (worm / ransomware / credential theft /
  keylogger+spyware / botnet C2) now operating on **real local data** instead
  of synthetic data, for defensive validation of the operator's own
  detection & response on their **own machine**. Distinct from the confined
  synthetic runs in ONE respect only — the data is real. Guarantees (enforced
  in code, not just stated):
    * **LOCAL ONLY** — `_rw_confine()` hard-verifies every path stays under
      `PROJECT_ROOT`; nothing outside the project is ever read or written.
    * **OFFLINE ONLY / NO THIRD PARTY** — no egress, no DNS; the botnet C2
      still binds loopback `127.0.0.1` only.
    * **RANSOMWARE IS REVERSIBLE** — encrypts real project files (real
      AES-256-GCM) then DECRYPTS & restores them **byte-for-byte** in the same
      run; a live test proves it (no `.locked` files left, hash-verified).
    * **CREDSTEAL / SPYWARE READ-ONLY** — scan operator-supplied targets
      without modifying them (hash-verified unchanged).
  **Consent is enforced SERVER-SIDE, not just in the UI.** Flow:
  `GET /real-world/disclaimer` (exact text + version) →
  `POST /real-world/arm` (attest phrase → one-shot token) →
  `POST /real-world/run` (requires the valid token **AND** that ≥ 10 s have
  elapsed since arming, then consumes the token). A forged/replayed request
  that skips the attestation or the wait is `403`. The frontend
  (`viewMalwareLabRW`, nav id `malwarelabrw`) mirrors this: visible
  disclaimer + a **live 10 s countdown** animation, but the backend is the
  authority (bypassing the UI cannot bypass the gate).
  New endpoints: `/api/malware-lab/real-world/{disclaimer,arm,run,capabilities}`.
  Also fixed: `/api/malware-lab/runs` now **includes the `rw_*` kinds** so
  real-world runs appear in the UI history alongside the synthetic ones
  (regression test added). 19-check live end-to-end gate test
  (`tests/test_real_world_gate.sh`: countdown timeout, one-shot/replay,
  read-only, ransomware restore, path-escape containment, regression) plus
  pytest coverage; suite is now **112 passing**.
- **Malware Lab (module K) — confined, offline malware functionality.**
  New module `app/modules/malware_lab.py` + `/api/malware-lab/*` routes + a
  dedicated frontend page (`modules.js` `viewMalwareLab`, nav id
  `malwarelab`). Implements five genuinely functional malware behaviours
  operating **only on synthetic data inside `data/malware_lab/`** — never
  the host, the network, or any third-party system (see each result's
  `safety` block + `SAFETY` invariants: `local_only`, `offline_only`,
  `no_third_party`, `synthetic_data_only`, `host_untouched`):
    * **worm** — self-propagating replication over a virtual FS with
      infection chain, growth curve, re-infection protection.
    * **ransomware** — real AES-256-GCM encrypt→decrypt of synthetic victim
      files with a per-file key (HMAC-SHA256); writes a note then DECRYPTS &
      restores to prove reversibility. (Fixed a real bug: `n_files > 4`
      collided on the repeating victim-name cycle → `FileNotFoundError`;
      names are now unique per index.)
    * **credsteal** — pattern-based credential harvesting (plaintext,
      base64, hashes, secrets) over synthetic host stores, classified &
      hash-truncated.
    * **spyware** — keylogger/spyware with real keystroke buffering +
      flush threshold, transcript reconstruction, batched exfil to a LOCAL
      sandbox inbox (no network).
    * **botnet** — HMAC-SHA256-framed C2 over **loopback 127.0.0.1**
      (in-process bus fallback): register, heartbeat, command fan-out
      (exec/scan/exfil/ddos-model/kill), report. (Fixed: `run()` did not
      return the fanned-out `commands`, so `commands_fanned_out` was always
      empty; now populated in both transports.)
  25 dedicated tests in `tests/test_malware_lab.py` (unit + HTTP +
  determinism + the two regression bugs above). Suite is now **98 passing**.
- **GPU sysfs fallback (T-307):** `app/services/host.py` `_probe_gpu` now
  falls back to **pure amdgpu sysfs** (hwmon `temp1_input`,
  `gpu_busy_percent`, `mem_info_vram_*`, PCI-id → concrete SKU name) when
  `rocm-smi` is absent, so GPU monitoring works on a stock Debian driver
  with no ROCm userspace. `GpuState.source` records provenance
  (`rocm-smi` | `sysfs` | `none`) and the frontend System Monitor shows a
  "sysfs fallback" badge. 3 deterministic monkeypatched tests (sensors,
  absent card, source in dict). Live on this host: `source: rocm-smi`,
  RX 7900 XTX name refined from the multi-SKU series string.
- **README.md** (spec §15/§18 documentation): honest capability status
  table, native + Docker install, systemd user service, verification
  commands, security model (scope gate, read-only audits, synthetic data,
  VM isolation), one-time VM enablement steps, project-memory file map.
- **Linux package-vulnerability audit** (`app/modules/linuxsec.py`):
  `scan_linux` now includes a `package_vuln` section combining two
  independent signals — (1) *offline, authoritative*: packages with a
  pending **security** upgrade from the apt mirrors (`apt list --upgradable`,
  filtered to `*-security` areas, parsed from the security repository — no
  root needed) and (2) *online, best-effort*: CVEs tracked for the installed
  versions in the OSV/Debian feed via the batch `querybatch` API. A patched
  package is CVE-enriched from the OSV hit set; a source with tracked CVEs
  but **no** apt fix is reported separately (`tracked_no_local_fix`) so it
  never masquerades as "just run apt upgrade". Deduped by *source* package
  so binary/source name mismatches can't double-count. OSV ecosystem tag is
  the release **number** (`Debian:13`), read from `os-release` — the
  codename form returns nothing. Offline → section degrades to the local
  patch data with `online_enrichment: "unavailable (offline)"`, never breaks
  the scan. Verified live: 2416 packages, 41 with pending security upgrades
  (CVE-enriched), 247 with tracked CVEs and no local fix, ~13 s, no overlap
  between the two lists. 5 new deterministic tests (monkeypatched, no
  network): OSV ecosystem-number resolution, apt security-area filtering,
  dpkg/source parsing, offline degradation, and apt×OSV cross-reference.

### Fixed
- **CVE lookup always failed (502) when `api.nvd.nist.gov` did not resolve**
  (sandbox DNS). `app/modules/vuln.py` now tries `NVD_HOSTS` in order —
  `api.nvd.nist.gov/2.0/cves` → `services.nvd.nist.gov/rest/json/cves/2.0`
  (identical v2.0 schema) — via a shared `_nvd_get()` used by both
  `lookup_cve` and `audit_requirements`. Verified live: CVE-2021-44228
  (Log4Shell) returns CVSS 10.0 CRITICAL + correct 3.1 vector; unknown
  CVEs → clean 404. 3 stubbed regression tests added (no network).

### Verified (live, 2026-12-17)
- **End-to-end live verification against the running server** (uvicorn on
  127.0.0.1:8080, single invocation): frontend served (index + `js/app.js`
  200), `POST /api/linux/scan` → **HTTP 200 in ~14 s** with real data —
  45 findings (41 high = pending security upgrades), 40 SUID, 14 listeners,
  package_vuln: 2416 installed pkgs, 41 pending security upgrades
  **CVE-enriched from osv.dev live**, 247 tracked-CVE/no-local-fix, risk
  rating `high`. Ollama 11 models detected at startup.
- **Phase 9 verification sweep: 40/40 endpoints OK, 0 failures**
  (`scripts/verify_sweep.py`): system, AI, tasks, VM, network recon
  (scope gate 403 verified), vuln (real NVD data), web/windows/linux
  audits, malware/exploit/password (synthetic), forensics, adversary
  (benign simulation), packets, reports.
- **Network scan depths, live end-to-end** against `127.0.0.1` (in-scope):
  - `depth=quick` → pure async socket probe: 1 port open (8080),
    service `http-proxy`, no external binaries required.
  - `depth=full` → ICMP ping + async TCP connect + passive banner capture:
    `method: icmp-ping + async tcp-connect + passive banner`; banner is
    honestly empty for a raw-socket HTTP listener (uvicorn sends no
    connect greeting — no fabricated banner data).
  - Out-of-scope target `8.8.8.8` → **403**
    `"outside authorised scope"` (scope gate enforced on scan submit).
- **Hardware monitor live:** CPU (Ryzen 5 5600, 12 threads), RAM, GPU
  (RX 7900 XTX, 68 °C, 20.8/24 GB VRAM) via `rocm-smi` + sysfs.
- **Ollama auto-detect:** 11 models found, none hardcoded.
- **Full test suite: 68 passed** (`venv/bin/python -m pytest tests/ -q`).

## [0.2.0] — 2026-12-17
- **Packet Analyzer module** (`app/modules/packets.py`, `/api/packets`):
  capture (tshark/tcpdump, tool-gated, scope-gated, `data/captures`) +
  offline pure-Python pcap analysis (Ethernet/IPv4/IPv6/TCP/UDP/ICMP/DNS:
  protocol hierarchy, per-flow conversations, top talkers). New
  `tests/test_packets.py` (52 → 56 tests).
- **Network module rewrite** (`app/modules/network.py`): real quick/full
  scan depths (async socket probe, ICMP, passive banner), capability probe,
  scan orchestration with scope gate; no faked capabilities.
- **Log rotation (T-305):** `RotatingFileHandler` on `data/logs/nachtklaue.log`
  (5 MB x 5, configurable via `log_max_bytes`/`log_backup_count`); uvicorn
  loggers captured; `app/run.py` launcher with `log_config=None`.
- **Deployment (Phase 8):** `Dockerfile` (python:3.13-slim),
  `docker-compose.yml` (bound to 127.0.0.1:8080, host-gateway Ollama URL,
  2 GB mem limit, data volumes), `.dockerignore`, systemd **user** unit
  `nachtklaue.service`, `scripts/start.sh` (`--daemon`/`--stop`).
- **Reports HTML export:** `/api/reports/generate` renders real HTML from
  live module data (verified: `report-tools-*.html`, HTTP 200).
- **VM module hardening** (`app/vm.py`): clean stop path (`os.kill`),
  `_now()` helper, honest libvirt version reporting.
- **Vuln API error mapping:** CVE not-found → 404, network failure → 502,
  bad input → 400 (no more generic 500s from NVD lookup).
- **Hardware broadcast** now sends the full snapshot over WebSocket.
- **Overview + System Monitor views** registered in
  `frontend/dist/js/app.js` (previously rendered the "not wired" stub).
- **Repo hygiene:** `.gitignore` (Python, `data/`, `*.db`, logs, caches),
  index cleaned of `__pycache__/` and live `data/*`, `.gitkeep` for data
  dirs.
- **Persistent memory docs** (spec §15): `DEVELOPMENT_STATUS.md`,
  `TASK_QUEUE.md`, `ARCHITECTURE.md`, `DECISIONS.md`, `ERROR_LOG.md`,
  `RESEARCH_LOG.md`, `CHANGELOG.md`.
- **GPU probe fix verified live:** `rocm-smi` + sysfs VRAM returns
  `available=True` for the RX 7900 XTX (earlier
  `too many values to unpack` 500 is gone).
- **56 automated tests pass.**

## [0.1.0] — 2026-12-17 (commit `02afc63`)
- Security test suite: scope gate, CVSS v3.1, hash identification,
  security-header audit, DB round-trip.
- Fixed NTLMv1 (48-hex) identification + DES crack path (pycryptodome,
  parity bits forced).

## [0.0.1] — 2026-12-17 (commit `c5b57ae`)
- Phase 1 scaffold: project structure, Python 3.13 venv, `requirements.txt`,
  SQLite schema (tasks, scan_results, vulnerabilities, virtual_machines,
  security_tools, ai_messages), config/settings, Ollama service with model
  auto-detection, WebSocket hub, task engine, 6 agent roles, and all ten
  security modules (tool-gated), plus the vanilla-ES-module frontend with
  the 20-view dashboard.
