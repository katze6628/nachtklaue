# NACHTKLAUE — CHANGELOG

> Append-most-recent-first. Ties to git where committed; session work is
> listed until committed.
>
> Last updated: 2026-12-19.

## [Unreleased / session] — 2026-12-19

### Added
- **Module R — Database Scanner: exposure / fingerprinting / live SQLi
  (OFFENSIVE, own-risk, double-gated).** New module
  `app/modules/database_scanner.py` +
  `/api/database-scanner/{disclaimer,capabilities,arm,run,runs}` routes + a
  dedicated frontend page (`modules.js` `viewDatabaseScanner`, nav id
  `databasescanner`, "💾 Database Scanner · OFFENSIVE"). **12 genuinely
  functional capabilities, no placeholders, no fakes.** The module treats
  databases as the target class they are in most real breaches (exposed
  ports, weak credentials, version fingerprints, leaked dumps, live SQLi) and
  runs **REAL, in-process database-protocol servers on loopback** (MySQL 4.1
  handshake, PostgreSQL startup/SSLRequest, TDS prelogin/LOGIN7, Mongo
  OP_MSG, Redis RESP), then runs **REAL protocol probes** against them — every
  byte parsed is a real byte from a real implementation.
    * **11 LOCAL runners** (loopback / in-project / local SQL engine only —
      never the internet): `ds_port_survey` (real TCP connects + a
      refused-port control), `ds_mysql_probe` (real handshake parse **and a
      real wrong-password auth exchange — ERR 1045 captured**; the
      native-password scramble is recomputed with the genuine
      `sha1(p) xor sha1(sha1(sha1(p))^salt)` algorithm on both sides),
      `ds_postgres_probe` (real SSLRequest + StartupMessage + `server_version`
      from a real ParameterStatus packet), `ds_mssql_probe` (real TDS prelogin
      option-stream parse + **real LOGIN7 → real LOGINACK** using the genuine
      MS-TDS layouts; real ERROR for a bad user), `ds_mongo_probe` (real
      OP_MSG isMaster/buildInfo through a **real BSON encoder and decoder**,
      both ways), `ds_redis_probe` (real RESP PING/INFO, `redis_version` from
      a real reply), `ds_sqlite_forensics` (real .db header/schema/
      `integrity_check` surgery, **a controlled bit-flip corruption with a
      measured integrity delta**, and deleted-row residual recovery from raw
      page bytes), `ds_dumper_audit` (real regex/structure audit of a real
      .sql dump — embedded passwords, AWS/Stripe/Slack keys, bcrypt — masked,
      risk-scored), `ds_leaked_credentials` (real credential/token extraction
      from a real synthetic dump, per-item classification),
      `ds_sqlite_sqli_lab` (real SQL injection against a **real SQLite engine
      on a real table**: union-based schema reveal, auth bypass, blind
      character-by-character extraction, stacked-query DDL), and
      `ds_automatic_chain` (end-to-end local survey → fingerprint → SQLi →
      dump-audit chain with a per-step report).
    * **1 PUBLIC-MODE capability** (`ds_public_db_exposure`, a real
      open-internet TCP connect + service first-byte probe) that is
      **scope-gated** — while PUBLIC HACKING MODE is off it is
      `403 ScopeViolation` in the dispatcher **before a single byte leaves the
      process**.
  **Hard boundaries enforced in code, not just stated:** loopback-only lab
  services on 127.0.0.1 that the module itself starts, writes confined to
  `data/database_scanner/` (a path escape raises), and a **server-side consent
  gate** on every capability — attestation phrase → one-shot token → 30 s
  cooldown → one-shot run, the same contract as malicious-code / windowjumper;
  a forged, stale or replayed token is `403`.
  **Tests:** `tests/test_database_scanner.py` (19) — consent-gate contract
  (wrong phrase/version, no arm, invalid token, before-cooldown, single-use
  token), scope-boundary (public capability `403` while PUBLIC mode is off,
  proven to be the public-mode gate and not a bad token; public-mode-on lifts
  the gate, asserted on gate state only), genuine-behaviour (real MySQL ERR
  1045 + correct-password auth, real PostgreSQL `server_version`, real TDS
  LOGINACK/ERROR, real Mongo BSON round-trip, real Redis version, real SQLite
  corruption delta, real SQLi union/auth-bypass/blind/stacked results, real
  dump-file credential extraction), and HTTP end-to-end runs proving the
  consent gate unblocks real execution over the live endpoint. Full suite is
  now **242 passing** (was 223; +19). `scripts/verify_sweep.py` → **59/59
  endpoints, 0 failures** (was 56; +3). Frontend nav/views grew 27 → **28**;
  API prefixes 23 → **24**. Public capability verified only for its
  default **403-when-off** behaviour — never executed against the internet.

### Verified (live, 2026-12-19)
- **Test suite: 242 passed** (`pytest tests/ -q`), including the 19 new
  Database Scanner tests. No regression.
- **Verification sweep: 59/59 endpoints OK, 0 failures**
  (`scripts/verify_sweep.py`).
- All 11 local Database Scanner capabilities return 200 with real output over
  the live endpoint; `ds_public_db_exposure` returns `403 ScopeViolation`
  while PUBLIC mode is off (no byte leaves the process by design).

## [Unreleased / session] — 2026-12-18

### Added
- **Three new modules (O / P / Q) — 2026-12-18.**
  - **O — Google Dorks Abuse (passive OSINT, own-risk, scope-gated).** New
    module `app/modules/google_dorks.py` + `/api/google-dorks/{readiness,
    capabilities,run,runs}` routes + a dedicated frontend page
    (`modules.js` `viewGoogleDorks`, nav id `googledorks`, "🔎 Google Dorks
    Abuse"). **4 capabilities, no placeholders/fakes**: 3 local/analytical —
    `gd_dork_library` (curated, categorised, risk-rated dork library),
    `gd_generate` (ready-to-paste dork set for a target domain), and
    `gd_exposure_model` (deterministic simulation of which dorks surface an
    operator-declared site on its own paths) — operate on operator-supplied
    text only, no I/O, no consent gate. 1 PUBLIC-MODE capability
    (`gd_public_exposure`, a REAL bounded, read-only, capped search-engine
    query) is **double-gated** — the dispatcher requires PUBLIC HACKING MODE
    to be ON (`_cap_public_or_raise`) *and* the runner additionally passes the
    domain through `check_scope` (the platform scope gate): while off it is
    `403 ScopeViolation` in the dispatcher **before any network I/O** (no
    separate module consent gate — the public-mode consent is the boundary).
    12 dedicated tests (`tests/test_google_dorks.py`).
  - **P — Combo List Checker (lab-only, offline).** New module
    `app/modules/combo_checker.py` + `/api/combo-checker/{readiness,
    capabilities,analyze,registry,wordlist-mine,runs}` routes + a dedicated
    frontend page (`modules.js` `viewComboChecker`, nav id `combochecker`,
    "🔑 Combo List Checker"). **3 lab-only capabilities, no network I/O (no
    scope gate, no consent gate — nothing is sent)**: `cc_analyze` (REAL
    offline per-combo analysis — real hash computation MD5/SHA-1/SHA-256/NTLM,
    real Shannon entropy + a real length/class/pattern/leet policy check, and
    REAL offline validation against the operator's project-confined hash-only
    lab registry in `data/combo_checker/`, plus duplicate-password cluster
    reporting), `cc_registry` (manages that hash-only lab registry —
    add/list/remove, never round-trips plaintext), and `cc_wordlist_mine`
    (mines a local wordlist for candidate combos, offline). All operate on
    operator-supplied text / local project files only. 14 dedicated tests
    (`tests/test_combo_checker.py`).
  - **Q — Webcam Finder (public-webcam OSINT, own-risk, scope-gated).** New
    module `app/modules/webcam.py` + `/api/webcam/{readiness,capabilities,
    run,runs}` routes + a dedicated frontend page (`modules.js`
    `viewWebcamFinder`, nav id `webcamfinder`, "📷 Webcam Finder"). **4
    capabilities, no placeholders/fakes**: 3 local/analytical — `wc_library`
    (curated, categorised, exposure-rated webcam-discovery pattern library),
    `wc_generate` (ready-to-paste discovery query set for a location/venue),
    and `wc_exposure_model` (deterministic simulation of which patterns
    surface operator-declared webcam pages) — operate on operator-supplied
    text only, no I/O, no consent gate. 1 PUBLIC-MODE capability
    (`wc_public_discovery`, a REAL bounded, read-only, capped search-engine
    query for public webcams, keyword-targeted) is gated by the PUBLIC HACKING
    MODE **setting** check in the dispatcher (`_cap_public_or_raise`) — a
    keyword/location query has no IP or domain to run through `check_scope`,
    so the public-mode setting is the boundary: while off it is
    `403 ScopeViolation` in the dispatcher **before any network I/O** (no
    separate module consent gate). 13 dedicated tests
    (`tests/test_webcam.py`).
  Public capabilities were **not** executed against the internet by design —
  verified only that they return `403 ScopeViolation` while PUBLIC mode is off.
  Frontend nav/views grew 24 → **27**; full suite is now **223 passing** (was
  184; +39).
- **Traceless Operations — Identity Hiding & Traffic Obfuscation module (N)
  (defensive / educational, fully offline).** New module
  `app/modules/traceless.py` + `/api/traceless/{readiness,capabilities,run,runs}`
  routes + a dedicated frontend page (`modules.js` `viewTraceless`, nav id
  `traceless`, "👤 Traceless Operations"). **8 fully functional, deterministic,
  offline simulations on synthetic data only** — no packet is transmitted, no
  host state is modified, and no third-party system is touched:
    * **VPN chain** — multi-hop simulation with per-hop latency, jitter, and
      AES-256-GCM header wrap; reports total latency and payload growth.
    * **Proxy chain** — per-proxy auth (Basic) and `X-Forwarded-For` /
      `X-Proxy-N` header accumulation across the chain.
    * **Traffic shaping** — per-packet bandwidth + latency constraint, queue
      delay, and effective-throughput accounting.
    * **Identity obfuscation** — user-agent / cookie / identity transforms at
      `low` / `medium` / `high` levels.
    * **Browser-fingerprint generation** — N distinct synthetic fingerprints.
    * **Network-path diversion** — multi-point path with jitter.
    * **Connection churn / pattern obfuscation** — connection lifecycle with a
      configurable churn rate.
    * **Circuit relay** — multi-relay circuit with per-hop metadata.
  Because nothing leaves the process, this module has **no consent gate and no
  scope gate** (unlike L/M). Every result carries the standard safety envelope
  (`local_only` / `offline_only` / `no_third_party` / `synthetic_data_only`),
  is persisted to `scan_results`, and `_record` now tags each row with a
  self-describing `capability` so the run history labels it.
  **Frontend:** `viewTraceless` lists all 8 capabilities (fetched from
  `/api/traceless/capabilities`), renders per-capability inputs, and a live run
  history (reads `data.capability`).
  **Tests:** `tests/test_traceless.py` (15) — module readiness, all 8
  capabilities directly, the sync `run()` wrapper now actually executing via
  its own event loop (previously a no-op test), safety invariants, a realistic
  multi-step scenario, and a full HTTP end-to-end test that drives all 8
  capabilities over `/api/traceless/run` and verifies persistence + the
  `capability` tag, plus the unknown-kind `400`. Full suite is now **184
  passing** (was 169).
- **WINDOWJUMPER — Windows-specific DESTRUCTIVE module (own risk, hard-bound
  to the scope gate).** New module `app/modules/windowjumper.py` +
  `/api/windowjumper/{disclaimer,capabilities,arm,run}` routes + a dedicated
  frontend page (`modules.js` `viewWindowJumper`, nav id `windowjumper`,
  "🪖 WindowJumper · DESTRUCTIVE"). The most destructive / most automated,
  **Windows-specific** module — **15 capabilities, no placeholders, no fakes**:
    * **genuine LOCAL / synthetic destructive runners** (run anywhere, writes
      confined to `data/windowjumper/`, no third party): ransomware (real
      AES-256-GCM, byte-for-byte restorable), NTLM hash kill (real per-account
      MD4 + salt replacement), SAM-hive destruction, registry-hive destruction,
      event-log (evtx) destruction, PE executable destruction, disk-sector
      wipe, Kerberos (krbtgt) destruction, WMI persistence destruction — all
      verified on real bytes.
    * **genuine loopback protocol attackers** (real sockets, wire bytes
      captured): SMB1 TREE_CONNECT brute-force and RDP (X.224 / T.125)
      brute-force against real local listeners.
    * **fully-automated local destruction chain** (`auto_chain`, 11 steps).
    * **3 PUBLIC-MODE capabilities** (`win_os_probe_public`,
      `win_password_spray_public`, `win_smb_scan_public`) that target the open
      internet **only when the operator has separately enabled PUBLIC HACKING
      MODE**.
  **Hard-bound to the scope gate:** while PUBLIC mode is OFF every public
  capability is rejected with a `403 ScopeViolation` in the dispatcher **before
  a single byte of network I/O is sent** — so the operator's "test only
  locally, never on public institutions" requirement is the *default and
  enforced* behaviour, not a promise.
  **Consent is enforced SERVER-SIDE, not just in the UI** — two independent
  gates. (1) the windowjumper consent gate:
  `GET /windowjumper/disclaimer` →
  `POST /windowjumper/arm` (attest phrase → one-shot token) →
  `POST /windowjumper/run` (requires the valid token **AND** that the 30 s
  cooldown has elapsed, then consumes the token). (2) the platform **scope
  gate** (`app/services/scope.py`), which stays closed for public targets until
  PUBLIC HACKING MODE is separately switched on. A forged/replayed request that
  skips the attestation or races the cooldown is `403`; a public target while
  PUBLIC mode is off is `403` regardless of token.
  **Tests:** `tests/test_windowjumper.py` (25) — consent-gate contract (wrong
  phrase/version, no arm, invalid token, before-cooldown, unknown capability),
  scope-boundary (all three public caps `403` while PUBLIC mode is off, proven
  to be the public-mode gate and not a bad token; public-mode-on lifts the
  scope gate, asserted on gate state only), genuine-behaviour tests that
  execute the local/loopback runners directly (real MD4 of "password" =
  `8846F7EAEE8FB117AD06BDD830B7586C`, real AES-256-GCM encrypt→decrypt
  reversibility, real PE surgery still parseable, real SAM/evtx/sector/KRB5/WMI
  byte-level destruction, real loopback socket attacks with wire bytes captured),
  and two HTTP end-to-end runs (local + loopback) proving the consent gate
  unblocks real execution and the token is single-use. Full suite is now
  **169 passing** (was 144).
  Committed + pushed: `17893cd`.

### Verified (live, 2026-12-18)
- **Test suite: 184 passed** (`pytest tests/ -q`), including the 25 new
  WINDOWJUMPER tests and the 15 new Traceless Operations tests. No regression.

## [Unreleased / session] — 2026-12-17

### Added
- **Post-exploitation & network-offensive capabilities (module L extension).**
  Added **7 genuinely functional** techniques to the Offensive module —
  **no placeholders, no faked results**. Five are LOCAL / loopback / in-process
  (run anywhere, no third party); two are PUBLIC-MODE (require the scope gate
  open, `403 ScopeViolation` in the dispatcher **before any network I/O** while
  PUBLIC mode is off):
    * **local / loopback / in-process**:
      `reverse_shell` (real loopback TCP listener + client subprocess executes
      a REAL shell command and streams its real output back),
      `dns_tunnel` (real QNAME base64 chunk-encode → transmit → reassemble →
      decode round-trip; proves the exact payload survives and transport
      integrity holds),
      `memory_dump` (reads a REAL live process via `/proc/<pid>/mem` and locates
      a known marker in the dumped bytes),
      `keylogger_capture` (opens a real PTY and captures the REAL keystroke bytes
      of a "typed" credential, then recovers the secret),
      `privilege_escalation` (REAL read-only enumeration of the host's
      SUID-root binaries, pkexec/PwnKit and sudo surface — honestly reports
      presence, never fabricates).
    * **PUBLIC-MODE** (scope-gated, `403` before any packet while off):
      `password_spray` (sprays real usernames/passwords at a real login endpoint)
      and `ssh_bruteforce` (real SSH auth attempts against a real host:port).
  **Bug fixed:** the reverse-shell client sent an `NKREVSHELL\x00` prefix that
  the server treated as the command (exit 127); it now sends only the command
  (null-terminated), and the server executes exactly that.
  **Endpoint plumbing:** `McRunBody` + the `/api/malicious-code/run`
  forward-list now carry the new params (`command`, `message`, `secret`,
  `usernames`, `passwords`, `timeout_s`); the scope gate tuple now includes
  `password_spray` / `ssh_bruteforce`.
  **Frontend:** `viewMaliciousCode` adds per-capability input fields
  (shell command, tunnel payload, keylogger secret, username/password lists,
  SSH port) wired into `syncOpts()` and `doRun()`.
  **Tests:** `tests/test_malicious_code.py` expanded `EXPECTED_KEYS`/
  `PUBLIC_KEYS` to all 31 caps, and adds **8 new genuine-behaviour tests** that
  actually execute the local/loopback runners and assert REAL output (reverse
  shell output, DNS-tunnel exact round-trip, memory-dump marker found,
  keylogger secret recovered, real SUID enumeration) plus public-off
  `403` for the two new public caps and one HTTP end-to-end run. Full suite is
  now **144 passing** (was 125).
- **Malicious Code — OFFENSIVE module (own risk, hard-bound to the scope gate).**
  New module `app/modules/malicious_code.py` + `/api/malicious-code/*` routes + a
  dedicated frontend page (`modules.js` `viewMaliciousCode`, nav id
  `maliciouscode`, "☠ Malicious Code · OFFENSIVE"). Exposes **24 genuinely
  functional** offensive capabilities — **no placeholders, no faked results**:
  each one either performs a REAL, bounded action on synthetic/local/in-process
  targets, or (for the four public ones) a REAL action against a real third-party
  host *only when the operator has enabled PUBLIC HACKING MODE*.
    * **local-project / local** (run anywhere, writes confined to
      `data/malicious_code/`): ransomware (real AES-256-GCM, restorable), worm
      (self-propagating file worm across a real dir tree), virus (real PE-section
      injection), wiper (real tree deletion, dry-run by default), rootkit
      (userspace hide), bootkit (real MBR surgery on a project disk image),
      persistence / self-reinstall, cryptojacker (real scrypt proof-of-work),
      process injection, log-wipe / anti-forensics, detection evasion (real
      XOR+base64 pack).
    * **in-process / loopback**: auto-exploit + exploit chains (real vulnerable
      sink), botnet C2 (real bot subprocesses, loopback), DDoS flood (bounded,
      in-process victim), EDR/AV-kill + Defender-disable (real in-process
      services), phishing kit (real fake-login + real capture, loopback), BAC
      mail (real in-process SMTP delivery), MFA-bypass (real TOTP replay).
    * **PUBLIC-MODE** (require the scope gate to be open, i.e. PUBLIC Hacking
      Mode ON): public-target probe (one read-only GET), live path-traversal +
      SQLi probes, bounded UDP flood vs a real host, and a public-facing fake
      login. **While PUBLIC mode is OFF these are rejected with a `403`
      `ScopeViolation` in the dispatcher, before a single byte of network I/O is
      sent** — so the operator's "test only locally, never on public
      institutions" requirement is the *default and enforced* behaviour, not a
      promise.
  **Consent is enforced SERVER-SIDE, not just in the UI** — two independent
  gates. (1) the malicious-code consent gate:
  `GET /malicious-code/disclaimer` →
  `POST /malicious-code/arm` (attest
  "I ACCEPT FULL RESPONSIBILITY FOR OFFENSIVE ACTION" → one-shot token) →
  `POST /malicious-code/run` (requires the valid token **AND** that the 15 s
  cooldown has elapsed, then consumes the token). (2) the platform **scope
  gate** (`app/services/scope.py`), which stays closed for public targets until
  PUBLIC HACKING MODE is separately switched on. A forged/replayed request that
  skips the attestation or races the cooldown is `403`; a public target while
  PUBLIC mode is off is `403` regardless of token. `GET /malicious-code/runs`
  lists recorded offensive runs. New tests `tests/test_malicious_code.py`
  (10): registry/disclaimer, consent-gate 403s (wrong phrase, stale version,
  not-armed, **early-run cooldown 403**, one-shot replay), and — critically —
  that **all four public capabilities are `403` while PUBLIC mode is OFF**
  (proving the scope gate, not the token, blocks, with no packet leaving the
  machine) plus one real LOCAL end-to-end run (`evasion`) proving the
  consent→gate→execute pipeline works. Suite is now **135 passing**.
- **PUBLIC MODE (risky option, hidden in Settings) — real online reach.**
  A deliberately-gated, hidden setting under *Settings → Risky options* that
  lets **every network tool target the wider web** instead of only the local
  network: public IPv4, resolvable hostnames, and the `.onion`/`.top`/`.dev`/
  `.test`/`.local`/`.internal` domains. **OFF by default; nothing changes
  until the operator consents.** Enabling is a four-step, **server-side
  enforced** flow (bypassing the UI cannot bypass the gate):
    1. `GET /api/system/public-mode/disclaimer` — versioned disclaimer text.
    2. `POST /api/system/public-mode/arm` — type the **exact attestation
       phrase** ("I UNDERSTAND I MAY AFFECT PUBLIC SYSTEMS") → one-shot token.
    3. **Wait 1 minute** — server-side cooldown; activating early is `403`.
    4. `POST /api/system/public-mode/activate` — with the valid token *after*
       the cooldown → sets `public_mode`.
  A plain `PUT /api/system/settings {"public_mode":true}` is rejected with
  `400` — the toggle only moves through the consent gate. While active the
  scope gate (`app/security/scope.py`) also accepts public targets for
  network-affecting runs; audits and the Malware Lab are **unchanged** (still
  read-only / local-only); the backend still binds `127.0.0.1`;
  every run is logged with target + timestamp. `POST /api/system/public-mode/
  disable` restores the lab-only gate immediately. Frontend: a hidden
  *Risky options* panel in *Settings* (collapsed by default) showing the
  disclaimer, a **live 60 s countdown** and the arm/activate/disable
  controls; the status card shows a red **PUBLIC MODE ACTIVE** banner and the
  *Scope* view reports the lifted scope. **Use at your own risk** — while
  active, real packets from your host may reach third parties.
  New endpoints: `/api/system/public-mode/{status,disclaimer,arm,activate,
  disable}`. New tests: `tests/test_public_mode.py` (13 — phrase/version
  gating, token issuance, **early-activate `403`**, token consumption, public
  + `.onion`/`.top`/`.dev` scope acceptance, private-lab still allowed, and a
  full arm→wait→activate→disable cycle with real time).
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
