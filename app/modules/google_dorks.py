"""GOOGLE DORKS — search-engine abuse / passive-exposure module.

Google Dorks (search-engine operators such as ``site:``, ``inurl:``,
``intitle:``, ``filetype:``, ``inurl:admin``, ``"password"`` …) are a
passive, high-yield OSINT technique: a single well-formed query surfaces
hidden admin panels, exposed databases, API keys, upload directories and
backup files on a target that is already on the open internet. This module
is the NACHTKLAUE implementation of that technique, with two families:

  * LOCAL / SYNTHETIC (no network, no consent needed):
      - ``gd_dork_library``   — a curated, categorised library of high-value
        dork patterns (admin panels, databases, backups, keys, uploads,
        cloud buckets) with a risk rating and a short "why it hurts" note.
      - ``gd_generate``       — generate a full, ready-to-paste dork set for
        a specific target host / domain / path prefix (local string
        construction, deterministic, real — nothing is faked).
      - ``gd_exposure_model`` — given a SYNTHETIC site manifest (paths the
        operator tells the module about), compute which library dorks would
        surface it, rank the findings by risk and show the exact query that
        would leak each item.

  * PUBLIC-MODE (REAL, bounded, operator-authorised, scope-gated):
      - ``gd_public_exposure`` — take a target domain and ONE or more dorks,
        run a REAL bounded read-only search-engine query (DuckDuckGo HTML by
        default, configurable) and report the REAL result URLs / titles that
        mention the target. This is the actual "abuse" — it touches a public
        search engine and is about a public target.

HARD SAFETY MODEL (enforced in code, not just stated):

* SCOPE GATE IS ABSOLUTE — ``gd_public_exposure`` calls the platform scope
  gate (``check_scope``) on the target domain. With PUBLIC HACKING MODE OFF
  a public domain raises ScopeViolation (HTTP 403) BEFORE a single byte of
  network I/O leaves this process. The capability is also rejected by the
  module-level PUBLIC-family gate (``_cap_public_or_raise``), so it is a
  double gate: public mode off -> 403, no query is ever sent.
* THE LOCAL FAMILY NEVER TOUCHES THE NETWORK. ``gd_dork_library``,
  ``gd_generate`` and ``gd_exposure_model`` operate purely on strings and on
  the operator-supplied synthetic manifest. They need no consent and no
  public mode.
* BOUNDED PUBLIC PROBE — the live query is a SINGLE read-only GET to the
  search endpoint (configurable, ``search_url``), capped at a small result
  window. No login, no POST, no crawling, no follow-through on result links.
* NO PERSISTED PUBLIC DATA — results are recorded to the local scan-results
  database for review only.
* HONEST LIMITS — search engines rate-limit and block non-browser clients.
  When the endpoint cannot be reached or returns nothing, the module reports
  exactly that (``status`` + ``results: 0``) rather than inventing hits.

Use only on targets you are authorised to research. Own risk.
"""
from __future__ import annotations

import asyncio
import html
import json
import re
import time
import uuid
from urllib.parse import quote_plus, urlparse

from app.config import settings
from app.database import SessionLocal, ScanResult, utcnow
from app.services.scope import ScopeViolation, check_scope

MODULE = "googledorks"

# ---------------------------------------------------------------------------
# Helpers (same shape as the other modules)
# ---------------------------------------------------------------------------

def _uid() -> str:
    return uuid.uuid4().hex[:10]


def _scope_or_raise(target: str) -> str:
    """Apply the platform scope gate. Public targets raise ScopeViolation
    (403) while PUBLIC mode is OFF — the single boundary used across the
    whole platform; no runner bypasses it."""
    return check_scope(target)


async def _record(kind: str, target: str, data: dict) -> int:
    async with SessionLocal() as s:
        rec = ScanResult(kind=kind, target=target, started_at=utcnow(),
                         finished_at=utcnow(), status="done",
                         data=json.dumps(data, default=str))
        s.add(rec)
        await s.commit()
        return rec.id


def _envelope(capability: str, detail: dict) -> dict:
    detail = dict(detail)
    detail.setdefault("capability", capability)
    detail.setdefault("mode", "passive-osint")
    detail.setdefault("safety", {
        "scope_gate": "active — public targets require PUBLIC mode; else 403 before any byte",
        "public_mode_active": bool(getattr(settings, "public_mode", False)),
        "network_io": "none for the local family; one bounded GET for gd_public_exposure",
        "risk": "USER'S OWN RISK FOR PUBLIC OPERATIONS",
    })
    detail.setdefault("risk", "USER'S OWN RISK")
    return detail


def _norm_domain(target: str) -> str:
    """Normalise a target to a bare domain (strip scheme, path, port)."""
    t = (target or "").strip()
    p = urlparse(t if "://" in t else "http://" + t)
    return (p.hostname or t).lower().strip(".")


# ---------------------------------------------------------------------------
# Curated dork library (the real knowledge base)
# ---------------------------------------------------------------------------
# Each entry: pattern (the operator string), category, risk, why.
DORK_LIBRARY: list[dict] = [
    # --- Admin / control panels ---
    {"pattern": "site:{domain} inurl:admin", "category": "admin",
     "risk": "high", "why": "Surfaces admin/login panels that are not linked from the public site."},
    {"pattern": "site:{domain} inurl:login", "category": "admin",
     "risk": "high", "why": "Finds login forms; combined with weak or default creds this is a foothold."},
    {"pattern": "site:{domain} inurl:dashboard", "category": "admin",
     "risk": "medium", "why": "Internal dashboards (Grafana, Kibana, CMS back-office) often sit unauthenticated."},
    {"pattern": "site:{domain} inurl:wp-admin", "category": "admin",
     "risk": "high", "why": "WordPress admin area; exposed wp-admin + default creds = full takeover."},
    # --- Exposed data / databases ---
    {"pattern": "site:{domain} filetype:sql", "category": "data",
     "risk": "critical", "why": "Leaked .sql dumps can contain the entire database, including password hashes."},
    {"pattern": "site:{domain} filetype:csv", "category": "data",
     "risk": "high", "why": "CSV exports (user lists, orders, exports) exposed by a misconfigured upload dir."},
    {"pattern": "site:{domain} filetype:db", "category": "data",
     "risk": "critical", "why": "Bare .db / .sqlite files on the web = direct database read."},
    {"pattern": "site:{domain} intitle:index.of", "category": "data",
     "risk": "high", "why": "Directory listing (index.of) exposes the file tree and lets an attacker walk it."},
    {"pattern": "site:{domain} filetype:xls OR filetype:xlsx", "category": "data",
     "risk": "medium", "why": "Spreadsheet exports — often contain PII, pricing, internal contacts."},
    # --- Secrets / keys ---
    {"pattern": "site:{domain} inurl:api", "category": "secrets",
     "risk": "high", "why": "API endpoints; unversioned / unauthenticated APIs leak data and write paths."},
    {"pattern": "site:{domain} \"api_key\" OR \"apikey\" OR \"secret\" OR \"token\"",
     "category": "secrets",
     "risk": "critical", "why": "Source / config pages that accidentally printed credentials."},
    {"pattern": "site:{domain} filetype:env", "category": "secrets",
     "risk": "critical", "why": "A served .env / .env.example file reveals database + service credentials."},
    # --- Backups / staging ---
    {"pattern": "site:{domain} inurl:backup", "category": "backup",
     "risk": "high", "why": "Backup dirs / .bak files — often the unobfuscated copy of the live app."},
    {"pattern": "site:{domain} filetype:zip OR filetype:tar", "category": "backup",
     "risk": "high", "why": "Archives left behind after a deploy; can contain source + secrets."},
    {"pattern": "site:{domain} inurl:staging OR inurl:dev OR inurl:test",
     "category": "backup",
     "risk": "medium", "why": "Non-production hosts with weaker auth and debug features left on."},
    # --- Uploads / temp ---
    {"pattern": "site:{domain} inurl:uploads", "category": "uploads",
     "risk": "medium", "why": "Upload dirs are a classic RCE vector (image-upload bypass, web shells)."},
    {"pattern": "site:{domain} filetype:php", "category": "uploads",
     "risk": "medium", "why": "Lists all .php files; surfaces the entry points an attacker should try."},
    # --- Cloud / misc ---
    {"pattern": "site:{domain} inurl:.s3.amazonaws.com OR inurl:cloudfront.net",
     "category": "cloud",
     "risk": "high", "why": "Object-store / CDN buckets that the organisation forgot to lock down."},
    {"pattern": "site:{domain} intitle:\"index of\" \"password\" OR \"config\"",
     "category": "data",
     "risk": "high", "why": "Config / password files that leaked through a directory listing."},
]

# Categories used by the exposure model + library grouping.
CATEGORIES = ["admin", "data", "secrets", "backup", "uploads", "cloud"]

# Risk ordering for ranking (higher = more dangerous).
_RISK_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}


# ---------------------------------------------------------------------------
# 1. gd_dork_library — curated library (local, no network)
# ---------------------------------------------------------------------------
async def gd_dork_library(category: str | None = None) -> dict:
    """Return the curated, categorised dork library.

    ``category`` optionally filters to one category (admin / data / secrets /
    backup / uploads / cloud). Purely local — no network, no consent.
    """
    items = DORK_LIBRARY
    if category:
        cat = category.strip().lower()
        if cat not in CATEGORIES:
            raise ValueError(f"unknown category '{category}' — "
                             f"one of: {', '.join(CATEGORIES)}")
        items = [d for d in DORK_LIBRARY if d["category"] == cat]
    detail = {
        "description": "Curated library of high-value Google/search-engine dork patterns",
        "categories": CATEGORIES,
        "filtered_category": category.strip().lower() if category else None,
        "count": len(items),
        "dorks": items,
        "note": "Each pattern uses the {domain} placeholder — replace it with "
                "the target domain (use gd_generate to build them all at once).",
    }
    detail["scan_id"] = await _record("gd_dork_library", category or "all", detail)
    return _envelope("gd_dork_library", detail)


# ---------------------------------------------------------------------------
# 2. gd_generate — build a ready-to-paste dork set for a target (local)
# ---------------------------------------------------------------------------
async def gd_generate(target: str, category: str | None = None) -> dict:
    """Generate the full, ready-to-paste dork set for a specific target.

    Every ``{domain}`` placeholder in the library is replaced with the
    operator's target domain (and, when a path prefix is supplied, the
    ``site:`` operator is narrowed to that path). Deterministic local string
    construction — nothing is networked, nothing is faked.
    """
    domain = _norm_domain(target)
    if not domain:
        raise ValueError("gd_generate needs a non-empty target domain")
    path_prefix = ""
    if "//" in target and "/" in target.split("://")[-1]:
        path_prefix = urlparse(target if "://" in target else "http://" + target).path
    items = DORK_LIBRARY
    if category:
        cat = category.strip().lower()
        if cat not in CATEGORIES:
            raise ValueError(f"unknown category '{category}'")
        items = [d for d in DORK_LIBRARY if d["category"] == cat]
    out = []
    for d in items:
        pat = d["pattern"]
        if path_prefix and path_prefix not in ("/", ""):
            # narrow site: to the path prefix so the dork is scoped tighter
            pat = pat.replace("site:{domain}", f"site:{domain}{path_prefix}")
        pat = pat.replace("{domain}", domain)
        out.append({"query": pat, "category": d["category"],
                    "risk": d["risk"], "why": d["why"]})
    detail = {
        "description": "Ready-to-paste dork set generated for a specific target (local)",
        "target": domain,
        "path_prefix": path_prefix or None,
        "filtered_category": category.strip().lower() if category else None,
        "count": len(out),
        "dorks": out,
    }
    detail["scan_id"] = await _record("gd_generate", domain, detail)
    return _envelope("gd_generate", detail)


# ---------------------------------------------------------------------------
# 3. gd_exposure_model — simulate which dorks would surface a synthetic site
# ---------------------------------------------------------------------------
async def gd_exposure_model(target: str, paths: list[str] | None = None) -> dict:
    """Compute which library dorks would expose a SYNTHETIC site manifest.

    The operator supplies ``paths`` — a list of paths (as they exist on the
    target) the module is told about. For each path the module matches it
    against every library dork's category markers (inurl tokens, filetype
    extensions, intitle markers) and reports the exact dork that would leak
    it, ranked by risk. This is a deterministic simulation on the operator's
    own declared data — no network, no consent, no target is contacted.
    """
    domain = _norm_domain(target)
    if not domain:
        raise ValueError("gd_exposure_model needs a non-empty target domain")
    paths = [p for p in (paths or []) if p]
    if not paths:
        raise ValueError("gd_exposure_model needs a non-empty 'paths' list to model")

    # Heuristic: map a path to the dork markers that would catch it.
    # We match on URL path segments, extensions and a few well-known tokens.
    findings: list[dict] = []
    for p in paths:
        lp = p.lower().strip("/")
        ext = lp.rsplit(".", 1)[-1] if "." in lp else ""
        segs = [s for s in lp.split("/") if s]
        matched: list[dict] = []
        for d in DORK_LIBRARY:
            pat = d["pattern"]
            hit = False
            reason = ""
            low = pat.lower()
            # inurl:<token>
            for m in re.findall(r"inurl:([a-z0-9.\-]+)", low):
                tok = m.rstrip(".")
                if tok in segs or (ext and tok == ext):
                    hit = True
                    reason = f"path segment/extension '{tok}'"
                    break
            # filetype:<ext>
            if not hit:
                for m in re.findall(r"filetype:([a-z0-9]+)", low):
                    if ext == m or (ext and ext.startswith(m)):
                        hit = True
                        reason = f"file extension '{ext}'"
                        break
            # intitle markers like "index.of"
            if not hit:
                for m in re.findall(r'""([a-z0-9\.\s\-]+)"', low):
                    if m.strip() and m.strip().split(".")[0] in lp:
                        hit = True
                        reason = f"intitle marker '{m.strip()}'"
                        break
            if hit:
                matched.append({"path": p, "query": pat.replace("{domain}", domain),
                                "category": d["category"], "risk": d["risk"],
                                "match_reason": reason})
        if matched:
            findings.append({"path": p, "leaks": sorted(
                matched, key=lambda x: -_RISK_ORDER.get(x["risk"], 0))})

    ranked = sorted(findings,
                    key=lambda f: -max((_RISK_ORDER.get(l["risk"], 0)
                                        for l in f["leaks"]), default=0))
    detail = {
        "description": "Simulation: which dorks would surface the declared paths (synthetic, local)",
        "target": domain,
        "paths_modelled": len(paths),
        "paths_with_exposure": len(ranked),
        "findings": ranked,
        "note": "Deterministic match on the operator's own declared paths; "
                "no network and no target was contacted.",
    }
    detail["scan_id"] = await _record("gd_exposure_model", domain, detail)
    return _envelope("gd_exposure_model", detail)


# ---------------------------------------------------------------------------
# 4. gd_public_exposure — REAL bounded search-engine query (PUBLIC-MODE)
# ---------------------------------------------------------------------------
async def gd_public_exposure(target: str, dorks: list[str] | None = None,
                             category: str | None = None,
                             search_url: str = "https://html.duckduckgo.com/html/",
                             max_results: int = 5) -> dict:
    """REAL bounded, read-only search-engine query for a public target domain.

    Requires PUBLIC HACKING MODE. With public mode OFF the scope gate raises
    ScopeViolation (403) on the target domain BEFORE any network I/O, and the
    module PUBLIC-family gate rejects the capability — so nothing is sent.

    When armed, for each supplied (or category-generated) dork it performs
    ONE read-only GET to ``search_url`` with the dork as the query and parses
    the REAL result URLs / titles that reference the target domain. Bounded:
    at most ``max_results`` kept per dork, no POST, no login, no follow-up
    requests. If the endpoint blocks or returns nothing, the module reports
    ``status`` honestly and an empty result list.
    """
    domain = _norm_domain(target)
    if not domain:
        raise ValueError("gd_public_exposure needs a non-empty target domain")
    # SCOPE GATE on the target — public mode OFF -> ScopeViolation (403)
    # before a single byte is sent. This is the first, absolute gate.
    _scope_or_raise(domain)

    max_results = max(1, min(int(max_results), 12))
    # build the dork set
    dorks = [d.strip() for d in (dorks or []) if d.strip()]
    if not dorks:
        src = DORK_LIBRARY
        if category:
            cat = category.strip().lower()
            if cat not in CATEGORIES:
                raise ValueError(f"unknown category '{category}'")
            src = [d for d in DORK_LIBRARY if d["category"] == cat]
        dorks = [d["pattern"].replace("{domain}", domain) for d in src][:max_results]
    if not dorks:
        raise ValueError("no dorks to run (supply 'dorks' or a valid 'category')")

    import httpx
    results: list[dict] = []
    total_hits = 0
    errors: list[str] = []
    async with httpx.AsyncClient(timeout=8.0, follow_redirects=True,
                                 headers={"User-Agent": "Mozilla/5.0 (NKT)"}) as c:
        for q in dorks:
            entry: dict = {"query": q, "status": "ok", "results": []}
            try:
                r = await c.get(search_url, params={"q": q})
                entry["status"] = r.status_code
                hits = _parse_duckduckgo_html(r.text, domain)
                entry["results"] = hits[:max_results]
                total_hits += len(hits)
            except Exception as e:  # noqa: BLE001
                entry["status"] = "error"
                entry["error"] = str(e)
                errors.append(f"{q}: {e}")
            results.append(entry)
            await asyncio.sleep(0)  # cooperative yield between bounded GETs

    detail = {
        "description": "REAL bounded read-only search-engine query against a public target — PUBLIC mode",
        "target": domain,
        "search_url": search_url,
        "dorks_run": len(results),
        "total_hits": total_hits,
        "errors": errors,
        "results": results,
        "mode": "PUBLIC-MODE (real network, bounded read-only GETs)",
    }
    detail["scan_id"] = await _record("gd_public_exposure", domain, detail)
    return _envelope("gd_public_exposure", detail)


def _parse_duckduckgo_html(body: str, domain: str) -> list[dict]:
    """Best-effort parse of DuckDuckGo HTML results for links to ``domain``.

    Tolerant of markup changes: it grabs every anchor whose href contains
    the target domain (or a URL-encoded form of it) and returns the real,
    decoded URLs + a short title. Returns [] when nothing matches — never
    invents hits.
    """
    out: list[dict] = []
    seen: set[str] = set()
    enc = quote_plus(domain)
    for m in re.finditer(r'<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>', body,
                         re.IGNORECASE | re.DOTALL):
        href, title_raw = m.group(1), m.group(2)
        url = html.unescape(href)
        title = re.sub(r"<[^>]+>", "", title_raw).strip()
        try:
            cand = html.unescape(url)
        except Exception:  # noqa: BLE001
            cand = url
        if domain not in cand and enc not in cand:
            continue
        host = urlparse(cand if "://" in cand else "https://" + cand).hostname or ""
        if host and (host == domain or host.endswith("." + domain)):
            if cand not in seen:
                seen.add(cand)
                out.append({"url": cand, "title": title[:160] or None})
    return out


# ===========================================================================
# Capability registry + dispatcher
# ===========================================================================
CAPABILITIES: list[dict] = [
    {"key": "gd_dork_library", "label": "Curated dork library (categorised, risk-rated)",
     "scope": "local/synthetic", "category": "knowledge"},
    {"key": "gd_generate", "label": "Generate ready-to-paste dork set for a target",
     "scope": "local/synthetic", "category": "recon"},
    {"key": "gd_exposure_model", "label": "Simulate which dorks surface a declared site",
     "scope": "local/synthetic", "category": "recon"},
    {"key": "gd_public_exposure", "label": "REAL bounded search-engine query (PUBLIC)",
     "scope": "PUBLIC-mode", "category": "recon"},
]

CAP_BY_KEY = {c["key"]: c for c in CAPABILITIES}

_PUBLIC_CAPS = {c["key"] for c in CAPABILITIES if c["scope"] == "PUBLIC-mode"}


def _cap_public_or_raise(cap: str) -> None:
    """Enforce the platform PUBLIC-mode requirement for the public family.

    A public capability cannot run unless the operator has enabled PUBLIC
    HACKING MODE (settings.public_mode); each public runner additionally
    passes the target through check_scope (a double gate). Never run by the
    agent — only by the operator after public mode is enabled.
    """
    if cap not in _PUBLIC_CAPS:
        return
    if not bool(getattr(settings, "public_mode", False)):
        raise ScopeViolation(
            f"capability '{cap}' requires PUBLIC mode "
            "(Settings → Risky options → Public hacking mode)")


async def run_async(capability: str, **kw) -> dict:
    cap = (capability or "").strip().lower()
    if cap not in CAP_BY_KEY:
        raise ValueError(f"unknown capability: {capability}")
    _cap_public_or_raise(cap)
    if cap == "gd_dork_library":
        return await gd_dork_library(category=kw.get("category"))
    if cap == "gd_generate":
        target = kw.get("target")
        if not target:
            raise ValueError("gd_generate requires a 'target' domain")
        return await gd_generate(target, category=kw.get("category"))
    if cap == "gd_exposure_model":
        target = kw.get("target")
        if not target:
            raise ValueError("gd_exposure_model requires a 'target' domain")
        return await gd_exposure_model(target, paths=kw.get("paths"))
    if cap == "gd_public_exposure":
        target = kw.get("target")
        if not target:
            raise ValueError("gd_public_exposure requires a 'target' domain")
        return await gd_public_exposure(
            target, dorks=kw.get("dorks"), category=kw.get("category"),
            search_url=kw.get("search_url"),
            max_results=kw.get("max_results", 5))
    raise ValueError(f"unhandled capability: {cap}")  # pragma: no cover


def list_capabilities() -> list[dict]:
    return [dict(c) for c in CAPABILITIES]


def readiness() -> dict:
    return {
        "module": MODULE,
        "public_mode_required_for_public_targets": True,
        "public_mode_active": bool(getattr(settings, "public_mode", False)),
        "capabilities": len(CAPABILITIES),
        "dork_library_size": len(DORK_LIBRARY),
        "categories": CATEGORIES,
        "scope_gate": "active — public targets rejected unless PUBLIC mode",
        "note": "Passive-OSINT dork module. The local family (library / "
                "generate / exposure model) is offline and needs no consent. "
                "gd_public_exposure performs REAL bounded search-engine "
                "queries and requires PUBLIC HACKING MODE; with it OFF it "
                "raises 403 ScopeViolation before any byte is sent.",
    }


def _handler(task_id: int, payload: dict) -> dict:
    """Task engine handler for Google Dorks operations."""
    import asyncio
    capability = payload.get("capability", "")
    if not capability:
        raise ValueError("capability is required in payload")
    params = {k: v for k, v in payload.items() if k != "capability"}
    result = asyncio.run(run_async(capability, **params))
    if "task_id" not in result:
        result["task_id"] = task_id
    return result


__all__ = [
    "MODULE", "CAPABILITIES", "CAP_BY_KEY", "DORK_LIBRARY", "CATEGORIES",
    "readiness", "list_capabilities", "run_async", "_handler",
    "gd_dork_library", "gd_generate", "gd_exposure_model", "gd_public_exposure",
]
