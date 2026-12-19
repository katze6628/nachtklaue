# NACHTKLAUE

**Autonomous Cybersecurity Research Platform** — self-contained, localhost-only.

NACHTKLAUE is a modular security research lab that runs on your own machine:
persistent task orchestration, an agent command center backed by a local
Ollama model, hardware-aware resource management, and a suite of security
modules that integrate the industry-standard toolchain (nmap, hashcat, Ghidra,
Volatility, …) — each module **probes for the tool it needs and reports
readiness honestly** instead of inventing output.

> Dark industrial. German precision. Cyber-cat branding. No fake results.

---

## What actually works today

Honest status (details in [`DEVELOPMENT_STATUS.md`](DEVELOPMENT_STATUS.md)):

| Area | Status |
|---|---|
| Backend (FastAPI, 24 API prefixes), SQLite persistence, task engine | ✅ working, 242 automated tests |
| Frontend dashboard (28 views, vanilla ES modules, no build step) | ✅ working |
| Ollama integration (model auto-detect, streaming, 6 agent roles) | ✅ working |
| Hardware monitoring (CPU/RAM/swap/disk + AMD GPU via rocm-smi **or** pure sysfs fallback) | ✅ working, live-verified |
| Linux security audit (sshd, SUID/SGID, kernel, accounts, **package-vulnerability audit** with CVE enrichment) | ✅ working, read-only, no root |
| Password auditing (hash identification, entropy, offline crack with bundled synthetic wordlist) | ✅ working (hashcat/john tool-gated for GPU) |
| Network recon, web security, forensics timelines, adversary emulation (ATT&CK) | ✅ frameworks working; external tools tool-gated |
| Virtualization management (KVM/QEMU profiles, isolation, RAM guards) | ✅ implemented; starting VMs needs host-admin steps (below) |
| Malicious Code — OFFENSIVE (own-risk) | ✅ 31 genuinely functional capabilities (24 original + 7 post-exploit / network-offensive), scope-gated: public ones `403` until PUBLIC mode is on, and they send no packet until then |
| Traceless Operations — Identity Hiding & Traffic Obfuscation (defensive / educational) | ✅ 8 fully functional, deterministic, **fully offline** simulations on synthetic data (VPN chain, proxy chain, traffic shaping, identity obfuscation, browser fingerprinting, path diversion, connection churn, Tor-style circuit relay); no packet is transmitted and no host state is modified |
| Google Dorks Abuse — passive OSINT (own-risk, scope-gated) | ✅ 4 genuinely functional capabilities: 3 local/analytical (curated dork library, ready-to-paste dork generator for a target domain, exposure model) on operator-supplied text only; 1 PUBLIC-MODE passive search-engine query (`gd_public_exposure`) that is double-gated (PUBLIC-mode setting + `check_scope` on the domain) — `403 ScopeViolation` **before any network I/O** until PUBLIC mode is on |
| Combo List Checker — lab-only credential analysis | ✅ 3 genuinely functional, **fully offline** capabilities (per-combo real hash computation MD5/SHA-1/SHA-256/NTLM + real Shannon entropy + real policy check + offline validation against a hash-only project registry, plus duplicate-password cluster reporting); no network I/O |
| Webcam Finder — public-webcam OSINT (own-risk, scope-gated) | ✅ 4 genuinely functional capabilities: 3 local/analytical (curated pattern library, ready-to-paste discovery-query generator for a location/venue, exposure model) on operator-supplied text only; 1 PUBLIC-MODE passive search-engine query for public webcams (`wc_public_discovery`) gated by the PUBLIC-mode setting — `403 ScopeViolation` **before any network I/O** until PUBLIC mode is on |
| Database Scanner — exposure / fingerprinting / live SQLi (OFFENSIVE, own-risk, consent-gated) | ✅ 12 genuinely functional capabilities: 11 LOCAL runners against **real in-process DB protocol services on loopback** (real MySQL 4.1 handshake + real wrong-password ERR 1045, real PostgreSQL startup/SSLRequest, real TDS prelogin/LOGIN7→LOGINACK, real Mongo OP_MSG/BSON, real Redis RESP, real SQLite forensics with a controlled corruption delta, real dump-file credential audit) + a **real SQLi lab on a real SQLite engine** (union / auth-bypass / blind / stacked-query) + an automated local chain; 1 PUBLIC-MODE capability (`ds_public_db_exposure`) that is scope-gated — `403 ScopeViolation` **before any byte leaves the process** until PUBLIC mode is on; every capability is additionally behind a server-side consent gate (attest phrase → one-shot token → 30 s cooldown) |

Tool-gated capabilities (nmap, hashcat, Ghidra, YARA, TSK, Impacket, …)
report `installed: false` in the Tool Manager until you install them —
the platform never fakes their output.

---

## Requirements

- Debian 13 (tested) or similar; Python 3.11+
- ~1 GB disk for the project (venv + SQLite data)
- Optional: Ollama + a model at `http://127.0.0.1:11434`
  (AI Command Center degrades gracefully if absent)
- Optional: AMD GPU with `rocm-smi` or the amdgpu kernel driver
  (GPU monitor degrades to `available: false` otherwise)

## Install (native, recommended)

```bash
git clone <this repo> nachtklaue && cd nachtklaue
python3 -m venv venv
venv/bin/pip install -r requirements.txt
```

Run:

```bash
# foreground
./scripts/start.sh

# or persistent systemd *user* service (no root needed):
cp nachtklaue.service ~/.config/systemd/user/nachtklaue.service
systemctl --user daemon-reload
systemctl --user enable --now nachtklaue
# survive logout:  loginctl enable-linger $USER
```

Open **http://127.0.0.1:8080/** — the UI is bound to localhost by design.

### Docker Compose (optional)

```bash
docker compose up --build
```

`docker-compose.yml` binds the port to `127.0.0.1` only and reaches
Ollama via `host-gateway`. The native install above is the primary path.

## Verify

```bash
venv/bin/python -m pytest tests/ -q          # 242 tests
venv/bin/python scripts/verify_sweep.py      # exercises all 59 endpoints
```

Exit code 0 on both means the platform is healthy.

## Security model

- **Scope gate:** every network-affecting operation is checked against the
  lab allowlist in *Settings → Scope* (default: loopback + RFC1918).
  Out-of-scope targets are rejected with 403 before any packet is sent.
- **Read-only audits:** Linux security, password auditing and forensics
  never modify the host.
- **Synthetic data:** password cracking uses a bundled synthetic wordlist;
  no real credentials are ever ingested.
- **VM isolation:** lab profiles use isolated NICs, RAM guards and a
  max-2-concurrent limit; malware analysis is intended for REMnux VMs,
  never the host.
- **Localhost binding** is the default; public exposure is deliberately
  not a feature.
- **Public mode is OFF by default** and hidden under *Settings → Risky
  options*. Enabling it is a **deliberate, consented, rate-gated** action,
  never a silent toggle: the operator must (1) read a versioned disclaimer,
  (2) type an exact attestation phrase, (3) wait a **1-minute server-side
  cooldown**, then (4) activate. The cooldown and the attestation are
  enforced **server-side** (a forged or early request is `403`); bypassing
  the UI cannot bypass the gate. While active, every network tool's scope
  gate also accepts **public targets** (public IPv4, resolvable hostnames,
  and the `*.onion`/`*.top`/`*.dev`/`*.test`/`*.local`/`*.internal` lab
  domains) so the same tools can aim at the wider web instead of only the
  local network. Audits and malware-lab behaviour are **unchanged** (still
  read-only / local-only); the backend still binds `127.0.0.1`; and every
  run is logged with target + timestamp. **Use at your own risk** — while
  active, real packets from your host may reach third parties. Disabling
  public mode restores the lab-only scope gate immediately.
- **Malicious Code — OFFENSIVE is double-gated.** Its 31 capabilities run
  under (1) a module consent gate (attest phrase → one-shot token → 15 s
  cooldown → one-shot run; forged/replayed = `403`) and (2) the scope gate
  above. Local/in-process/loopback capabilities run on synthetic or
  in-project data; the six **public** capabilities (public-target probe,
  live path-trav + SQLi, bounded UDP flood, public phishing, password spray,
  SSH brute-force) are rejected with `403 ScopeViolation` **before any
  network I/O** until public mode is on — so "test only locally, never on
  public institutions" is the enforced default.
- **Traceless Operations is fully offline and ungated by design.** All 8
  capabilities are deterministic simulations on synthetic data: no packet
  leaves the process, no host state is modified, and no external target is
  ever contacted. Because nothing network-affecting happens, it deliberately
  has no consent gate and no scope gate — there is nothing to gate.
- **Database Scanner — OFFENSIVE is double-gated.** Its 12 capabilities run
  under (1) a module consent gate (attest phrase → one-shot token → 30 s
  cooldown → one-shot run; forged/replayed = `403`) and (2) the scope gate
  above. The 11 local runners talk only to real in-process DB-protocol
  services on 127.0.0.1 that the module itself starts, work on real files
  inside the project directory, or use a local SQLite engine for the live
  SQLi lab — none touch the internet. The one **public** capability
  (`ds_public_db_exposure`) is rejected with `403 ScopeViolation` **before
  any byte leaves the process** until public mode is on. Disk writes are
  confined to `data/database_scanner/`.

## Enabling VMs (host-admin, one-time, needs sudo)

```bash
sudo usermod -aG kvm $USER        # then re-login
# place lab ISOs in data/vms/  (Kali, Windows 11, REMnux, …)
```

Then use the *Virtual Machines* page (or `/api/vm/start`). The module
refuses to boot in slow TCG fallback mode and reports exactly what it
detected (KVM flag, QEMU version, libvirt, `/dev/kvm`) in *VM Status*.

## Project memory

| File | Purpose |
|---|---|
| `DEVELOPMENT_STATUS.md` | recovery entry point; verified state |
| `TASK_QUEUE.md` | persistent task queue (done/queued/blocked/deferred) |
| `ARCHITECTURE.md` | system design, API surface |
| `DECISIONS.md` | numbered design decision log |
| `RESEARCH_LOG.md` | host findings + external research |
| `CHANGELOG.md` | release history |
| `ERROR_LOG.md` | notable errors and fixes |

## License

MIT (project code). Integrated third-party tools keep their own licenses.
