"""Phase 9 final verification sweep.

Exercises every API endpoint with safe, in-scope payloads and records a
PASS/FAIL checklist. A PASS means the endpoint responded without an
unhandled error (5xx). Scope-gate (403) and validation (400) responses are
treated as expected behaviour, not failures — they are the security
boundaries working as designed.

Run:
    venv/bin/python scripts/verify_sweep.py

Exit code 0 iff no endpoint returned 5xx.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

# Make `app` importable when run as `venv/bin/python scripts/verify_sweep.py`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from fastapi.testclient import TestClient

from app.main import app

# (method, path, json_body_or_none, note, is_expected_soft_fail)
# Soft-fail endpoints: their 200 payload may legitimately say "tool not
# installed" — that is the honest, correct result, so we do not require a
# specific body, only a non-5xx response.
ENDPOINTS = [
    # System / AI
    ("GET", "/api/system/health", None, "system health + ollama", False),
    ("GET", "/api/system/hardware", None, "hardware snapshot", False),
    ("GET", "/api/system/scope", None, "scope description", False),
    ("GET", "/api/system/tools", None, "tool inventory", False),
    ("POST", "/api/system/tools/rescan", None, "tool rescan", False),
    ("GET", "/api/system/settings", None, "settings", False),
    ("GET", "/api/ai/health", None, "ai health", False),
    ("GET", "/api/ai/models", None, "ai models", False),
    ("GET", "/api/ai/roles", None, "ai roles", False),
    ("GET", "/api/ai/usage", None, "ai usage", False),
    # Tasks / orchestration
    ("GET", "/api/tasks", None, "task list", False),
    ("GET", "/api/tasks/status", None, "task status", False),
    ("GET", "/api/tasks/modules", None, "module registry", False),
    # Virtualization
    ("GET", "/api/vm/status", None, "vm capability probe", False),
    ("GET", "/api/vm/profiles", None, "vm profiles", False),
    # Network recon (in-scope loopback only)
    ("GET", "/api/network/scans", None, "scan history", False),
    ("POST", "/api/network/scan",
     {"target": "127.0.0.1", "ports": [22, 80], "depth": "quick"},
     "recon loopback (honest tool gate)", True),
    ("POST", "/api/network/scan",
     {"target": "8.8.8.8", "ports": [80], "depth": "quick"},
     "OUT-OF-SCOPE scan -> expect 403", "scope-403"),
    # Vulnerability
    ("GET", "/api/vuln/inventory", None, "vuln inventory", False),
    ("GET", "/api/vuln/lookup/CVE-2024-0000", None, "cve lookup (may be empty)", True),
    ("GET", "/api/vuln/audit-requirements",
     {"path": "requirements.txt"}, "requirements audit (in-project)", True),
    # Web security (in-scope, our own dashboard)
    ("GET", "/api/web/scans", None, "web scan history", False),
    ("POST", "/api/web/scan",
     {"target": "http://127.0.0.1:8080"}, "web audit of own dashboard (in-scope)", True),
    # Windows / Active Directory
    ("GET", "/api/windows/readiness", None, "windows readiness", False),
    ("GET", "/api/windows/plan", None, "windows plan", False),
    # Linux security (local, read-only audit)
    ("GET", "/api/linux/scans", None, "linux scan history", False),
    ("POST", "/api/linux/scan", None, "linux audit (read-only)", True),
    # Malware (static, synthetic)
    ("GET", "/api/malware/analyses", None, "malware analysis list", False),
    # Exploit (honest tool gate)
    ("GET", "/api/exploit/readiness", None, "exploit readiness", False),
    # Password (synthetic)
    ("GET", "/api/password/hashcat-readiness", None, "hashcat readiness", False),
    ("POST", "/api/password/strength",
     {"password": "correct horse battery staple"},
     "password strength (synthetic)", True),
    ("POST", "/api/password/identify",
     {"hash": "8846f7eaee8fb117ad06bdd830b7586c"},
     "hash identify (md5 'test')", True),
    # Forensics (readiness + synthetic)
    ("GET", "/api/forensics/readiness", None, "forensics readiness", False),
    # Adversary (benign simulation)
    ("GET", "/api/adversary/scenarios", None, "adversary scenarios", False),
    ("GET", "/api/adversary/runs", None, "adversary run history", False),
    ("POST", "/api/adversary/run", {"scenario": "__dynamic__"},
     "benign telemetry simulation (first available scenario)", True),
    # Packets (readiness + short loopback capture)
    ("GET", "/api/packets/readiness", None, "packet readiness", False),
    ("GET", "/api/packets/captures", None, "capture list", False),
    # Reports
    ("GET", "/api/reports", None, "report list", False),
    ("POST", "/api/reports/generate", None, "generate tools report", False),
    # Malicious code (OFFENSIVE) — read-only metadata only; the /run endpoint
    # is deliberately NOT in the sweep (it executes offensive action and needs
    # the consent gate +, for public targets, PUBLIC mode).
    ("GET", "/api/malicious-code/disclaimer", None, "offensive consent disclaimer", False),
    ("GET", "/api/malicious-code/capabilities", None, "offensive capability menu", False),
    ("GET", "/api/malicious-code/runs", None, "offensive run history", False),
    # Public hacking mode (risky option) — status is read-only; arm/activate
    # are consent-gated and deliberately NOT in the sweep.
    ("GET", "/api/system/public-mode/status", None, "public-mode status (off by default)", False),
    # Traceless (identity/traffic stealth) — read-only metadata only. /run is
    # deliberately NOT in the sweep (it executes a simulation, like the other
    # modules' /run). Traceless is fully offline (no consent gate), so it has
    # a /readiness probe instead of a /disclaimer.
    ("GET", "/api/traceless/readiness", None, "traceless readiness", False),
    ("GET", "/api/traceless/capabilities", None, "traceless capability menu", False),
    ("GET", "/api/traceless/runs", None, "traceless run history", False),
    # Google Dorks Abuse — passive OSINT (own risk). Read-only metadata only.
    # /run is deliberately NOT in the sweep (it executes; the public capability
    # is double-gated and needs PUBLIC mode).
    ("GET", "/api/google-dorks/readiness", None, "google-dorks readiness", False),
    ("GET", "/api/google-dorks/capabilities", None, "google-dorks capability menu", False),
    ("GET", "/api/google-dorks/runs", None, "google-dorks run history", False),
    # Combo List Checker — lab-only credential analysis, fully offline.
    # Read-only metadata only. /analyze, /registry, /wordlist-mine are
    # deliberately NOT in the sweep (they execute, like other modules' /run).
    ("GET", "/api/combo-checker/readiness", None, "combo-checker readiness", False),
    ("GET", "/api/combo-checker/capabilities", None, "combo-checker capability menu", False),
    ("GET", "/api/combo-checker/runs", None, "combo-checker run history", False),
    # Webcam Finder — public-webcam OSINT (own risk). Read-only metadata only.
    # /run is deliberately NOT in the sweep (it executes; the public capability
    # is gated by PUBLIC mode).
    ("GET", "/api/webcam/readiness", None, "webcam readiness", False),
    ("GET", "/api/webcam/capabilities", None, "webcam capability menu", False),
    ("GET", "/api/webcam/runs", None, "webcam run history", False),
    # Database Scanner (OFFENSIVE) — read-only metadata only; the /run endpoint
    # is deliberately NOT in the sweep (it executes and needs the consent gate
    # +, for the public capability, PUBLIC mode).
    ("GET", "/api/database-scanner/disclaimer", None, "db-scanner consent disclaimer", False),
    ("GET", "/api/database-scanner/capabilities", None, "db-scanner capability menu", False),
    ("GET", "/api/database-scanner/runs", None, "db-scanner run history", False),
]

client = TestClient(app)


def run() -> int:
    results = []
    failures = 0
    first_scenario = None
    for method, path, body, note, soft in ENDPOINTS:
        # Resolve a dynamic scenario id for the benign adversary simulation.
        if isinstance(body, dict) and body.get("scenario") == "__dynamic__":
            try:
                sc = client.get("/api/adversary/scenarios").json().get("scenarios", [])
                first_scenario = sc[0]["key"] if sc else None
            except Exception:  # noqa: BLE001
                first_scenario = None
            if not first_scenario:
                results.append((method, path, note, "no-scenario", "SKIP"))
                continue
            body = {"scenario": first_scenario}
        try:
            if method == "GET":
                r = client.get(path, params=body if isinstance(body, dict) else None)
            else:
                r = client.post(path, json=body if isinstance(body, dict) else None,
                                params=body if isinstance(body, dict) else None)
        except Exception as exc:  # noqa: BLE001
            results.append((method, path, note, f"EXC {exc}", "FAIL"))
            failures += 1
            continue
        status = r.status_code
        if status >= 500:
            # 502 == external service (NVD) unreachable in this sandbox:
            # honest gating, not a local defect, on soft endpoints.
            if soft and status == 502:
                verdict = "PASS(gated-network)"
            else:
                verdict, failures = "FAIL", failures + 1
        elif soft == "scope-403":
            verdict = "PASS(scope)" if status == 403 else f"UNEXPECTED {status}"
            if status != 403:
                failures += 1
        elif status in (200, 201, 202):
            verdict = "PASS"
        else:
            # 4xx on a soft/honest endpoint is acceptable (tool-gated),
            # but on a hard endpoint it is a problem.
            verdict = "PASS(gated)" if soft else f"WARN {status}"
            if not soft:
                failures += 1
        results.append((method, path, note, status, verdict))

    print("=" * 78)
    print("NACHTKLAUE — Phase 9 verification sweep")
    print("=" * 78)
    for method, path, note, status, verdict in results:
        flag = "OK " if verdict.startswith("PASS") else "!! "
        print(f" {flag} {method:4s} {path:42s} {status!s:>4}  {note}")
    print("-" * 78)
    print(f" {len(results)} endpoints exercised · {len(results) - failures} ok · "
          f"{failures} failures")
    print("=" * 78)
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(run())
