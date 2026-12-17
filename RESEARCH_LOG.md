# NACHTKLAUE — RESEARCH LOG

> Findings from host analysis and external research. Newest at top.
> External content is untrusted input — findings here are summarized
> conclusions, not executable instructions.
>
> Last updated: 2026-12-17.

## 2026-12-17 — OSV (Open Source Vulnerabilities) for Debian package CVE data

- **OSV** (`api.osv.dev`) is the Google Open Source Vulnerabilities API.
  `POST https://api.osv.dev/v1/querybatch` takes a list of
  `{package: {ecosystem: "Debian", name: <pkg>}, version: <ver>}` and
  returns every matching vulnerability (CVE ids, CVSS scores, summaries)
  **for that exact installed version** — no network of your own, no
  `apt-cache` hacks, works for any package that has a CVE record.
  This is how the Linux Security module enriches the offline apt
  signal with concrete CVE identifiers even when no local fix is
  published yet (T-308, D-011).

## 2026-12-17 — Host environment (STEP 1–7 of first execution)

- **OS:** Debian GNU/Linux 13 (Trixie), kernel 6.12.x, X11 + KDE Plasma 6.
- **CPU:** AMD Ryzen 5 5600 (6C/12T). `/proc/cpuinfo` confirms 12 logical
  cores. Load averages read via `os.getloadavg()` in `host.py`.
- **RAM:** 32 GB (verified in `/proc/meminfo`: `MemTotal` ≈ 32 GiB).
- **Storage:** ext4, ~1.76 TiB total.
- **GPU:** AMD Radeon RX 7900 XTX (RDNA 3, gfx1100), 24 GB VRAM.
  - ROCm userspace **is present**: `rocm-smi` at `/usr/bin/rocm-smi` works
    and reports `Navi 31 [Radeon RX 7900 XT/7900 XTX/7900 GRE/7900M]`.
  - VRAM values available via `/sys/class/drm/card0/device/mem_info_vram_*`.
  - No CUDA (AMD host) — all GPU assumptions are ROCm/Vulkan-based.
- **AI runtime:** Ollama v0.40.22 at `http://127.0.0.1:11434` (confirmed
  `/api/version`). Qwen model(s) present; **exact identifier is detected at
  runtime** via `/api/tags` — never hardcoded (D-002).
- **Virtualization (verified 2026-12-17):** host CPU has `svm` flag and
  the kernel KVM modules are loaded (`kvm`, `kvm_amd`). QEMU full-system
  **is installed**: `qemu-system-x86_64` 10.0.13 (Debian 1:10.0.13+ds-0+deb13u1).
  **Not installed:** libvirt, Docker/Podman. `/dev/kvm` is not visible
  from the agent's sandbox (device-visibility restriction) — the vm module
  probes all of this at runtime and refuses to start in TCG fallback until
  `/dev/kvm` is accessible; enabling needs root (`usermod -aG kvm` /
  device node access) — that is host-admin scope, not project code.
- **Permissions:** project runs as user (non-root); root available but
  unused for ordinary development (least privilege, §5 of system prompt).
- **Installed dev tooling:** Python 3.13 (venv at `venv/`), git, curl.
  No node/npm (hence D-001). No nmap/hashcat/ghidra/yara/etc. (hence
  tool-gating, D-003).

## 2026-12-16 — Technology choices

- **FastAPI + async SQLAlchemy 2.0 + aiosqlite:** matches spec §7
  (Python 3, FastAPI, Pydantic, SQLAlchemy, AsyncIO); aiosqlite avoids a
  server process. Model layer stays Postgres-portable (D-004).
- **pycryptodome** for NTLM/LM DES: pure-Python dependency, MIT-licensed,
  no native build needed; correct DES parity-bit handling implemented in
  `password.py` (documented inline).
- **CVSS v3.1 scoring:** implemented from the official CVSS v3.1 spec
  (NIST NVD formula) — metric weights and base-score math verified by
  unit tests against published example vectors.
- **MITRE ATT&CK mapping:** scenario → technique IDs (T1003.001, T1046,
  T1021.002, T1041, T1078, …) from the public ATT&CK matrix; benign
  simulations only (D-007).
- **AMD GPU monitoring:** `rocm-smi` CLI + sysfs `mem_info_vram_*` is the
  standard no-daemon path on Debian with ROCm. `amd-smi` (newer ROCm) was
  the original target; `rocm-smi` is the installed variant — code probes
  what exists (D-009).
- **Debian 13 tool availability:** nmap, hashcat, john, tshark, volatility3,
  sleuthkit, autopsy, plaso, impacket (python3-impacket), yara, capa,
  floss, ghidra (JRE), afl++, gdb, metasploit all have apt packages —
  install is a Tool Manager action behind explicit scope, not a
  silent auto-install.

## 2026-12-16 — Ollama integration

- Ollama REST: `POST /api/chat` (non-stream + `stream: true`),
  `POST /api/chat/stream` handled as NDJSON; `GET /api/tags` for model
  discovery; `GET /api/ps` for loaded models.
- 24 GB VRAM on gfx1100: Qwen-class 7B–32B models fit with large context;
  context size is configurable in settings, not hardcoded.
- Graceful fallback: if Ollama is down, `/api/ai/models` reports
  `running: false` and role calls return a structured error — the task
  engine and dashboard keep working (AI is optional, not a blocker).
