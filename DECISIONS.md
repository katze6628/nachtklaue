# NACHTKLAUE — DECISION LOG

> Numbered, append-only. Each entry: context → decision → rationale.
> Last updated: 2026-12-17.

- **D-001** (2026-12-16): *No build step for the frontend.* The spec lists
  React + TypeScript, but a build pipeline (Vite/webpack, node, npm) adds
  host-level installs and a moving part for a localhost tool. **Decision:**
  ship hand-written vanilla ES modules that implement the same component
  architecture (view registry, WebSocket bindings, no framework state
  machine). Node is not installed on the host. Revisit if a component grows
  beyond ~200 lines. *Rationale: fewer dependencies, faster iteration, no
  supply-chain surface.*

- **D-002**: *One Ollama model, six logical roles.* Running several models
  concurrently on 24 GB VRAM is possible but unnecessary: the roles share
  context and never need different weights. **Decision:** single model
  auto-detected at runtime (never hardcoded), role identity via system
  prompt + per-role DB history. *Rationale: honest — we do not claim
  concurrent inference; one process is also simpler to monitor.*

- **D-003**: *Tool-gated modules over fake results.* Host lacks most
  security binaries (nmap, hashcat, Ghidra, …). **Decision:** modules probe
  with `shutil.which`, report `installed:false`, and only execute when the
  tool is present. The dashboard shows a readiness checklist instead of
  invented output. *Rationale: the spec forbids claiming features work that
  aren't tested; capability honesty is the core contract.*

- **D-004**: *SQLite now, PostgreSQL later.* aiosqlite + SQLAlchemy async
  gives the same model layer as Postgres. **Decision:** stay on SQLite
  behind SQLAlchemy; schema is Postgres-portable (no SQLite-only types).
  *Rationale: no server process to supervise; `NKT_DATA_DIR` makes the
  store relocatable.*

- **D-005**: *Scope gate as a service, not per-module checks.* Every
  network-affecting endpoint and task handler calls `check_scope()` in one
  place. **Decision:** the gate reads the allowlist from
  `data/settings.json` (editable via Settings UI) and raises
  `ScopeViolation`. *Rationale: one enforcement point, auditable, tested.*

- **D-006**: *Password cracking with synthetic data only.* **Decision:** a
  bundled wordlist of synthetic passwords + NTLM/LM DES implemented with
  pycryptodome. Real user credentials are never ingested. Hashcat/john are
  tool-gated for GPU work. *Rationale: satisfies the capability without a
  real-world credential risk.*

- **D-007**: *Adversary emulation = event simulation, not execution.*
  Scenarios create only temp files/vars inside project space and clean up,
  then emit the MITRE ATT&CK mapping a defender should catch. **Decision:**
  nothing is executed on the host, no network, no persistence. *Rationale:
  validates detection logic safely.*

- **D-008**: *Task engine in one process, tick-based.* A separate worker
  daemon (celery-style) was rejected: the workload is a handful of
  CPU-light audits + occasional subprocesses. **Decision:** one asyncio
  tick loop (5 s) over the SQLite queue, with checkpoint rows and
  crash-recovery on startup. *Rationale: zero extra processes to supervise;
  restart-safe.*

- **D-009**: *GPU monitoring via `rocm-smi` + sysfs.* **Decision:** probe
  `rocm-smi` (ROCm userspace) for VRAM/temperature/utilization, and
  `/sys/class/drm/card*/device/mem_info_vram_*` for absolute VRAM bytes;
  on absence, fall back to **pure amdgpu sysfs** (hwmon temperature,
  `gpu_busy_percent`, VRAM bytes, PCI-id SKU mapping) so monitoring works
  on a stock Debian driver with no ROCm userspace. `GpuState.source`
  records the provenance (`rocm-smi` | `sysfs`) so the UI is honest.
  Verified live 2026-12-17 on this host (RX 7900 XTX: name refined from
  rocm-smi's multi-SKU series string to `Radeon RX 7900 XTX` via PCI id
  `1002:744C`; both probe paths return identical sensor data). 4 unit
  tests. *Rationale: no wrong numbers, no single point of failure.*

- **D-010**: *Localhost binding is the default and the rule.* Spec and
  D-016 defer public exposure. **Decision:** `host=127.0.0.1`, no CORS
  wildcard, WS on the same origin. *Rationale: security research tool on a
  desktop box; minimize attack surface.*

- **D-011** (2026-12-17): *Package-vuln audit = authoritative apt data first,
  online CVE enrichment second.* `apt list --upgradable` (the same source
  `unattended-upgrades` trusts) is parsed read-only for `Candidate-Version
  /<security>` rows → a zero-network, zero-root signal of "has a pending
  security fix". On top, installed versions are queried against OSV
  (`querybatch`, Debian ecosystem) for CVE ids + scores + descriptions, so
  known CVEs without a local fix yet also surface. Deduped by source package
  (apt row wins, enrichment merged in); the two signals are distinct:
  *pending security upgrade* vs *tracked CVE, no local fix*. Network failure
  never fails the audit — apt data is returned alone. *Rationale: no fake
  CVE numbers, no apt-cache tricks, no root; graceful offline degradation;
  read-only (`apt list` needs no privilege).*
