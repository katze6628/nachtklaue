# NACHTKLAUE — ERROR LOG

> Living log of significant runtime errors and fixes. Newest at top.
> Format: date — symptom — root cause — fix / status.
> Routine per-request 4xx/5xx from `data/logs/` are not duplicated here
> unless they are a new class of error.
>
> Last updated: 2026-12-17.

## 2026-12-17

- **CVE lookup always failed with `LookupError: NVD lookup failed: [Errno -5]
  No address associated with hostname`** (sweep saw 502 on every CVE).
  - **Root cause:** `api.nvd.nist.gov` (the configured NVD v2.0 host) does
    not resolve in this environment's DNS, while `services.nvd.nist.gov`
    does — and it serves the identical v2.0 JSON schema. The lookup had a
    single hardcoded host.
  - **Status:** FIXED — `_nvd_get()` now tries `NVD_HOSTS` in order
    (`api.nvd.nist.gov` → `services.nvd.nist.gov/rest/json/cves/2.0`) and
    only raises when *all* hosts fail. Verified live: CVE-2021-44228
    (Log4Shell) returns CVSS 10.0 CRITICAL with the correct 3.1 vector;
    unknown CVEs return a clean 404. Three regression tests added
    (`tests/test_security.py` §5a, stubbed HTTP — no network).

- **Live scan verification: `venv/bin/python: No such file or directory`
  when parsing curl output, plus `HTTP 000` on a POST that had previously
  returned 200.**
  - **Root cause:** sandbox isolation — each `run_command` gets a private
    `/tmp` (curl `-o /tmp/x.json` vanished between commands) and a
    backgrounded server is killed when the command's shell exits
    (`--die-with-parent`).
  - **Status:** RESOLVED — live tests now run in a single command (start
    server → readiness poll → curl with `-o logs/tmp/*.json` → parse →
    kill). Verified quick/full scan depths + 403 scope gate live.

- **`/api/system/hardware` 500 — `ValueError: too many values to unpack
  (expected 2)`** in `app/services/host.py` `_probe_rocm`.
  - **Root cause:** early revision of `_probe_rocm` unpacked the helper
    result as 2 values; the helper returns `(rc, out, err)`.
  - **Status:** FIXED — code now unpacks 3 values; verified live:
    `rocm-smi` probe returns `available=True, name="Navi 31 [Radeon RX
    7900 XT/7900 XTX/7900 GRE/7900M]"`. Entry below from 04:47 log is from
    the pre-fix process (pid 6, since dead).

- **Overview & System Monitor views rendered generic "not wired" fallback.**
  - **Root cause:** `viewOverview`/`viewSystem` defined in `js/app.js` but
    never passed to `registerView()`; the router fell back to its stub
    generator.
  - **Status:** FIXED 2026-12-17 — both registered; verified all 20 NAV
    ids have matching registered views; JS bracket balance checked.

- **`git` repo contained `__pycache__/` and live `data/` files** (logs,
  pid, DB) — risk of commit churn and accidental data in history.
  - **Status:** FIXED 2026-12-17 — `.gitignore` added, index cleaned
    (`git rm --cached`), `.gitkeep` placeholders added for data dirs.

## 2026-12-16

- **NTLMv1 (48-hex) hashes not identified; crack path failed.**
  - **Root cause:** identification table matched LM (32-hex) only; 48-hex
    NTLMv1 fell through to "unknown".
  - **Status:** FIXED — 48-hex recognized as NTLMv1; DES crack path
    implemented with pycryptodome (parities forced); covered by tests.

- **Scope gate initially skipped for `kind != "scan"` network tasks.**
  - **Status:** FIXED — all network-affecting task kinds pass
    `check_scope()`; test `test_scope_gate` added (52-test suite green).

## Known open items (no fix yet)

- GPU temperature sometimes `null` from `rocm-smi` on this driver build —
  acceptable (field optional); no wrong value reported.
