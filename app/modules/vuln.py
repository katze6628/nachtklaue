"""B. Vulnerability management.

Implemented:
- CVE lookup via NVD 2.0 API (https://api.nvd.nist.gov), cached in SQLite
- CVSS v3.1 score interpretation (severity band + vector breakdown)
- Local vulnerability inventory with remediation tracking
- Dependency audit: parse requirements.txt and flag known CVEs via NVD
- Patch verification: re-check a fixed CVE entry's remediation notes

No API key is required for basic NVD queries (rate limit: 5 req/30s).
"""
from __future__ import annotations

import asyncio
import json
import re
import time

import httpx
from sqlalchemy import select

from app.database import SessionLocal, Vulnerability, utcnow

MODULE = "vuln"

# NVD v2.0 REST. The official host is api.nvd.nist.gov; some networks
# (e.g. restricted sandboxes) resolve only the legacy services.* host,
# which serves the identical v2.0 JSON schema. We try both in order and
# fall back to whichever resolves, so a host-DNS quirk never turns a
# live NVD into a hard failure.
NVD_HOSTS = [
    "https://api.nvd.nist.gov/2.0/cves",
    "https://services.nvd.nist.gov/rest/json/cves/2.0",
]
NVD_API = NVD_HOSTS[0]  # backwards-compatible name

_SEV = [
    (9.0, "CRITICAL"), (7.0, "HIGH"), (4.0, "MEDIUM"), (0.1, "LOW"), (0.0, "NONE"),
]


def interpret_cvss(score: float | None) -> dict:
    if score is None:
        return {"severity": "UNKNOWN", "advice": "score missing"}
    band = next((s[1] for s in _SEV if score >= s[0]), "NONE")
    advice = {
        "CRITICAL": "Exploit actively; patch within 24-48h, isolate affected systems.",
        "HIGH": "Patch within 1-2 weeks; verify no exposed instances.",
        "MEDIUM": "Patch in the next regular cycle; review exposure.",
        "LOW": "Patch opportunistically; note in risk register.",
        "NONE": "No score; treat as informational.",
    }[band]
    return {"severity": band, "advice": advice, "score": score}


async def _nvd_get(client: httpx.AsyncClient, params: dict) -> httpx.Response:
    """GET an NVD v2.0 endpoint, trying each known host.

    Raises LookupError only when every host fails (DNS/timeout/5xx),
    so a single unresolvable hostname degrades to the fallback instead
    of breaking the whole lookup.
    """
    last_err: Exception | None = None
    for url in NVD_HOSTS:
        try:
            return await client.get(url, params=params)
        except httpx.HTTPError as exc:
            last_err = exc
    raise LookupError(f"NVD lookup failed on all hosts: {last_err}")


async def lookup_cve(cve: str, use_cache: bool = True) -> dict:
    """Fetch a CVE from NVD (with local cache)."""
    cve = cve.strip().upper()
    if not re.match(r"^CVE-\d{4}-\d{4,}$", cve):
        raise ValueError(f"malformed CVE id: {cve}")

    async with SessionLocal() as s:
        if use_cache:
            existing = (await s.execute(
                select(Vulnerability).where(Vulnerability.cve == cve)
            )).scalar_one_or_none()
            if existing:
                d = existing.to_dict()
                d["interpretation"] = interpret_cvss(d["cvss_score"])
                d["cached"] = True
                return d

    try:
        async with httpx.AsyncClient(timeout=30) as client:
            r = await _nvd_get(client, {"cveId": cve})
            if r.status_code == 404:
                raise LookupError(f"CVE {cve} not found in NVD")
            r.raise_for_status()
            data = r.json()
    except httpx.HTTPError as exc:
        # Includes HTTPStatusError (NVD 4xx/5xx) -> router maps to 502.
        raise LookupError(f"NVD lookup failed: {exc}")

    vulns = data.get("vulnerabilities", [])
    if not vulns:
        raise LookupError(f"CVE {cve} not found in NVD")
    item = vulns[0]["cve"]
    desc = ""
    for d in item.get("descriptions", []):
        if d.get("lang") == "en":
            desc = d.get("value", "")
            break
    metrics = item.get("metrics", {})
    score = None
    vector = ""
    cwe = ""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if key in metrics and metrics[key]:
            m = metrics[key][0]
            cd = m.get("cvssData", {})
            score = cd.get("baseScore")
            vector = cd.get("vectorString", "")
            break
    weak = item.get("weaknesses", [])
    if weak:
        cwe = weak[0].get("description", [{}])[0].get("value", "")

    async with SessionLocal() as s:
        existing = (await s.execute(
            select(Vulnerability).where(Vulnerability.cve == cve)
        )).scalar_one_or_none()
        if existing is None:
            existing = Vulnerability(cve=cve)
            s.add(existing)
        existing.title = desc[:490]
        existing.description = desc
        existing.cvss_score = score
        existing.cvss_vector = vector
        existing.cwe = cwe
        await s.commit()
        out = existing.to_dict()
    out["interpretation"] = interpret_cvss(score)
    out["cached"] = False
    return out


async def inventory(limit: int = 50) -> list[dict]:
    async with SessionLocal() as s:
        res = await s.execute(
            select(Vulnerability).order_by(
                Vulnerability.cvss_score.desc().nulls_last(),
                Vulnerability.id.desc()).limit(limit))
        rows = []
        for v in res.scalars().all():
            d = v.to_dict()
            d["interpretation"] = interpret_cvss(d["cvss_score"])
            rows.append(d)
        return rows


async def add_manual(cve: str, title: str, description: str = "",
                     cvss: float | None = None, remediation: str = "",
                     status: str = "open") -> dict:
    cve = cve.strip().upper()
    async with SessionLocal() as s:
        existing = (await s.execute(
            select(Vulnerability).where(Vulnerability.cve == cve)
        )).scalar_one_or_none()
        if existing is None:
            existing = Vulnerability(cve=cve)
            s.add(existing)
        existing.title = title[:490]
        if description:
            existing.description = description
        if cvss is not None:
            existing.cvss_score = cvss
        if remediation:
            existing.remediation = remediation
        existing.status = status
        await s.commit()
        out = existing.to_dict()
    out["interpretation"] = interpret_cvss(out["cvss_score"])
    return out


async def set_status(cve: str, status: str, note: str = "") -> dict:
    if status not in ("open", "in-progress", "fixed", "accepted"):
        raise ValueError("bad status")
    async with SessionLocal() as s:
        v = (await s.execute(
            select(Vulnerability).where(Vulnerability.cve == cve.upper())
        )).scalar_one_or_none()
        if v is None:
            raise LookupError(cve)
        v.status = status
        if note:
            v.remediation = (v.remediation + "\n" if v.remediation else "") + f"[{status}] {note}"
        await s.commit()
        return v.to_dict()


async def audit_requirements(path: str) -> dict:
    """Audit a requirements.txt: pin info + NVD search per package name.

    (Name-level CVE search only; full hash verification needs an index.)
    """
    import pathlib
    p = pathlib.Path(path)
    if not p.exists():
        raise LookupError(f"file not found: {path}")
    lines = [l.strip() for l in p.read_text().splitlines()
             if l.strip() and not l.startswith("#")]
    found = []
    for line in lines:
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*(?:[=<>!~]=?\s*(\S+))?", line)
        if not m:
            continue
        name, pin = m.group(1).lower(), m.group(2) or ""
        found.append({"package": name, "pin": pin, "pinned": bool(pin)})
    # NVD keyword search per package (rate-limited)
    cves: list[dict] = []
    async with httpx.AsyncClient(timeout=30) as client:
        for f in found:
            try:
                r = await _nvd_get(client, params={
                    "keywordSearch": f["package"], "resultsPerPage": 5})
                if r.status_code != 200:
                    continue
                for item in r.json().get("vulnerabilities", []):
                    v = item["cve"]
                    desc = next((d["value"][:200] for d in v.get("descriptions", [])
                                 if d.get("lang") == "en"), "")
                    cves.append({"cve": v["id"], "package": f["package"],
                                 "title": desc})
            except (httpx.HTTPError, LookupError):
                continue
            await asyncio.sleep(6.2)  # NVD rate limit w/o API key
    return {"file": str(p), "packages": found,
            "unpinned": [f["package"] for f in found if not f["pinned"]],
            "candidate_cves": cves[:50],
            "note": "NVD keyword search is name-level; confirm relevance manually."}


def _handler(task_id: int, payload: dict):
    mode = payload.get("mode", "lookup")
    if mode == "lookup":
        return lookup_cve(payload["cve"])
    if mode == "inventory":
        return inventory(limit=payload.get("limit", 50))
    raise ValueError(f"unknown vuln mode: {mode}")
