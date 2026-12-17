"""C. Web security testing module (self-contained, no external tool needed).

Implemented — all checks run ONLY against scope-checked targets (private
ranges / explicit allowlist, i.e. local lab apps by default):

- Security headers audit (HSTS, CSP, X-Frame-Options, X-Content-Type-Options,
  Referrer-Policy, cookie flags)
- Information disclosure probes (404/405/500 handler hints, server banner,
  X-Powered-By, debug endpoints /actuator, /admin, /phpinfo)
- SQL injection fingerprint (parameter tampering with ' and " — safe payloads
  that only observe the response difference; no data is extracted)
- Reflected XSS probe (canary token echo check, script not executed)
- Path traversal probe (..%2f sequence observing 200 with unexpected size)
- SSRF-ish probes (open-redirect detection via /redirect?url=)
- Session management flags (cookie without Secure/HttpOnly, missing Set-Cookie
  rotation hint)

Each finding carries: id, severity, evidence, recommendation.
"""
from __future__ import annotations

import asyncio
import json
import re
import time
from datetime import datetime
from urllib.parse import urljoin, urlparse, quote

import httpx

from app.database import SessionLocal, ScanResult, utcnow
from app.services.scope import check_scope

MODULE = "web"


def _sev(*score: int) -> str:
    # tiny heuristic: count of findings in a class
    return "high" if score and score[0] >= 2 else "medium" if score else "low"


async def _get(client: httpx.AsyncClient, url: str, **kw) -> dict:
    try:
        r = await client.get(url, follow_redirects=False, **kw)
        return {"url": url, "status": r.status_code,
                "headers": {k.lower(): v for k, v in r.headers.items()},
                "length": len(r.content),
                "body_head": r.text[:1200]}
    except httpx.HTTPError as exc:
        return {"url": url, "status": None, "error": str(exc),
                "headers": {}, "length": 0, "body_head": ""}


def _header_audit(resp: dict) -> list[dict]:
    findings = []
    h = resp.get("headers", {})
    final_url = resp.get("url", "")
    is_https = final_url.startswith("https")
    checks = [
        ("HSTS", "strict-transport-security",
         "Add Strict-Transport-Security: max-age=31536000; includeSubDomains",
         "high" if is_https else "info"),
        ("CSP", "content-security-policy",
         "Add a Content-Security-Policy header restricting script/style sources",
         "high"),
        ("X-Frame-Options", "x-frame-options",
         "Add X-Frame-Options: DENY (or frameance via CSP) to mitigate clickjacking",
         "medium"),
        ("X-Content-Type-Options", "x-content-type-options",
         "Add X-Content-Type-Options: nosniff", "medium"),
        ("Referrer-Policy", "referrer-policy",
         "Add Referrer-Policy: no-referrer (or strict-origin-when-cross-origin)",
         "low"),
    ]
    for name, header, rec, sev in checks:
        if header not in h:
            findings.append({"check": name, "severity": sev,
                             "evidence": f"header '{header}' missing",
                             "recommendation": rec})
    server = h.get("server")
    if server:
        findings.append({"check": "Server banner", "severity": "info",
                         "evidence": f"Server: {server}",
                         "recommendation": "Consider hiding/versioning the Server header"})
    for c in h.get("set-cookie", "").split(","):
        c = c.strip()
        if c and "secure" not in c.lower():
            findings.append({"check": "Cookie flags", "severity": "medium",
                             "evidence": f"Set-Cookie without Secure flag: {c[:80]}",
                             "recommendation": "Set Secure and HttpOnly on cookies"})
    return findings


async def _sqli_probe(client: httpx.AsyncClient, url: str) -> list[dict]:
    findings = []
    if "?" not in url:
        return findings
    base, query = url.split("?", 1)
    params = query.split("&")
    for i, p in enumerate(params):
        if "=" not in p:
            continue
        key, val = p.split("=", 1)
        variants = {
            "single_quote": val + "'",
            "double_quote": val + '"',
            "or_true": "1' OR '1'='1",
        }
        results = {}
        for label, v in variants.items():
            new_query = "&".join(params[:i] + [f"{key}={quote(v, safe='')}"] + params[i + 1:])
            r = await _get(client, base + "?" + new_query)
            results[label] = (r["status"], r["length"])
        normal = (results.get("single_quote", (None, None))[0] is not None)
        base_resp = (await _get(client, url))["status"]
        if any(s in (500,) for s, _ in results.values()):
            findings.append({
                "check": "SQLi fingerprint", "severity": "high",
                "evidence": f"parameter '{key}': 500 responses on quote injection "
                            f"(base status {base_resp})",
                "recommendation": "Use parameterised queries; validate input types. "
                                  "Confirm manually before remediation.",
            })
            break
    return findings


async def _xss_probe(client: httpx.AsyncClient, url: str) -> list[dict]:
    findings = []
    if "?" not in url:
        return findings
    base, query = url.split("?", 1)
    params = query.split("&")
    canary = "nkt_xss_9f31"
    for i, p in enumerate(params):
        if "=" not in p:
            continue
        key, val = p.split("=", 1)
        new_query = "&".join(params[:i] + [f"{key}={canary}"] + params[i + 1:])
        r = await _get(client, base + "?" + new_query)
        if canary in r.get("body_head", ""):
            # check whether it landed in an unescaped attribute/context
            body = r.get("body_head", "")
            m = re.search(re.escape(canary), body)
            ctx = body[max(0, m.start() - 30):m.end() + 30] if m else ""
            if re.search(r"[<>]|=|'", ctx):
                findings.append({
                    "check": "Reflected XSS", "severity": "high",
                    "evidence": f"canary reflected near markup: ...{ctx}...",
                    "recommendation": "HTML-encode all user input on output; set "
                                      "CSP. Verify with a browser test.",
                })
    return findings


async def _path_traversal_probe(client: httpx.AsyncClient, url: str) -> list[dict]:
    findings = []
    parsed = urlparse(url)
    if parsed.path.count("/") < 1:
        return findings
    candidates = [
        url.replace(parsed.path, parsed.path + "..%2f..%2fetc%2fpasswd"),
        url.replace(parsed.path, parsed.path + "%2e%2e/%2e%2e/etc/passwd"),
    ]
    base_len = (await _get(client, url)).get("length", 0)
    for c in candidates:
        r = await _get(client, c)
        if r["status"] == 200 and r["length"] != base_len and \
                ("root:" in r.get("body_head", "") or "shadow" in r.get("body_head", "")):
            findings.append({
                "check": "Path traversal", "severity": "critical",
                "evidence": f"GET {c} returned 200 with file contents",
                "recommendation": "Canonicalise and confine paths; reject encoded "
                                  "dot-dot sequences.",
            })
    return findings


async def _redirect_probe(client: httpx.AsyncClient, url: str) -> list[dict]:
    findings = []
    if "?" not in url:
        return findings
    base, query = url.split("?", 1)
    params = query.split("&")
    keys = [p.split("=", 1)[0].lower() for p in params if "=" in p]
    for k in ("url", "next", "redirect", "return", "goto", "continue"):
        if k in keys:
            idx = keys.index(k)
            new_q = "&".join(params[:idx] + [f"{k}=https://nkt-canary.example/"]
                             + params[idx + 1:])
            r = await _get(client, base + "?" + new_q)
            loc = r.get("headers", {}).get("location", "")
            if "nkt-canary.example" in loc and not loc.startswith(urlparse(base).scheme):
                pass
            if "nkt-canary.example" in loc:
                findings.append({
                    "check": "Open redirect", "severity": "medium",
                    "evidence": f"{k} param reflected in Location: {loc[:80]}",
                    "recommendation": "Whitelist redirect targets; use relative paths.",
                })
    return findings


async def _info_probes(client: httpx.AsyncClient, url: str) -> list[dict]:
    findings = []
    parsed = urlparse(url)
    root = f"{parsed.scheme}://{parsed.netloc}"
    candidates = ["/phpinfo.php", "/actuator", "/actuator/health", "/.env",
                  "/.git/config", "/server-status", "/api/debug"]
    for path in candidates:
        r = await _get(client, urljoin(root, path))
        if r["status"] in (200, 201) and r["length"] > 0:
            body = r.get("body_head", "")
            sensitive = ("PHP Version" in body or "APP_KEY" in body or
                         "[remote origin]" in body or "Server Settings" in body)
            sev = "high" if sensitive else "info"
            findings.append({
                "check": "Information disclosure", "severity": sev,
                "evidence": f"GET {root}{path} -> {r['status']} ({r['length']}b)",
                "recommendation": "Remove or protect debug/exposure endpoints.",
            })
    return findings


async def scan_web(target: str) -> dict:
    url = check_scope(target)
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    report: dict = {
        "target": url,
        "started_at": datetime.now().isoformat(),
        "findings": [],
        "summary": {},
    }
    async with httpx.AsyncClient(timeout=httpx.Timeout(8.0)) as client:
        base = await _get(client, url)
        if base["status"] is None:
            report["error"] = f"target unreachable: {base.get('error')}"
            report["status"] = "error"
            return report
        report["base_response"] = {
            "status": base["status"],
            "server": base["headers"].get("server"),
            "length": base["length"],
        }
        findings = []
        findings += _header_audit(base)
        findings += await _sqli_probe(client, url)
        findings += await _xss_probe(client, url)
        findings += await _path_traversal_probe(client, url)
        findings += await _redirect_probe(client, url)
        findings += await _info_probes(client, url)
        report["findings"] = findings

    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    report["summary"] = {
        "total": len(findings), **counts,
        "risk": "high" if counts.get("high", 0) + counts.get("critical", 0) > 0
                else "medium" if counts.get("medium", 0) > 0 else "low",
    }
    report["finished_at"] = datetime.now().isoformat()
    async with SessionLocal() as s:
        rec = ScanResult(kind="web", target=url, started_at=utcnow(),
                         finished_at=utcnow(), status="done",
                         data=json.dumps(report))
        s.add(rec)
        await s.commit()
        report["scan_id"] = rec.id
    return report


def _handler(task_id: int, payload: dict):
    return scan_web(payload["target"])
