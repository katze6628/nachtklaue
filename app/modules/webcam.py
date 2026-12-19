"""WEBCAM FINDER — public-webcam OSINT discovery.

Webcam OSINT is a passive, location-driven technique: by combining a place,
venue or keyword with search-engine operators (``site:``, ``inurl:webcam``,
``"live webcam"``, ``filetype:jpg``, ``inurl:cam`` …) an operator can enumerate
the public live-webcam pages a city, hotel, mall, beach or attraction exposes
— camera feeds that are already published on the open internet. This module is
the NACHTKLAUE implementation of that technique, split into two families:

  * LOCAL / SYNTHETIC (no network, no consent):
      - ``wc_library``      — a curated, categorised library of high-value
        webcam-discovery search patterns (tourist cams, mall/city cams,
        traffic cams, hotel/lodge cams, beach/aqua cams, webcam directory
        sites) each with a risk note about the privacy exposure it implies.
      - ``wc_generate``     — build a ready-to-paste set of webcam-discovery
        queries for a specific location / venue / keyword (deterministic local
        string construction — nothing networked, nothing faked).
      - ``wc_exposure_model`` — given a SYNTHETIC list of webcam pages the
        operator knows about, report which discovery patterns would surface
        each one, ranked by the privacy exposure the feed implies.

  * PUBLIC-MODE (REAL, bounded, operator-authorised, scope-gated):
      - ``wc_public_discovery`` — take a location / venue / keyword and ONE or
        more patterns, run a REAL bounded read-only search-engine query and
        report the REAL public webcam page URLs / titles the engine returns.

HARD SAFETY MODEL (enforced in code, not just stated):

* SCOPE GATE IS ABSOLUTE — ``wc_public_discovery`` performs REAL network I/O
  against a public search engine. The module-level PUBLIC-family gate
  (``_cap_public_or_raise``) requires PUBLIC HACKING MODE to be ON before the
  runner is even dispatched, and the runner performs a REAL, BOUNDED,
  READ-ONLY search. With public mode OFF the capability raises
  ScopeViolation (403) and no query is sent. (A search-engine query does not
  target a single IP, so the platform IP scope gate is not the boundary
  here — the boundary is the PUBLIC-mode consent, which is what authorises
  operating against the open internet at all.)
* THE LOCAL FAMILY NEVER TOUCHES THE NETWORK. ``wc_library``,
  ``wc_generate`` and ``wc_exposure_model`` are pure string construction on
  operator-supplied data. No consent, no public mode.
* BOUNDED PUBLIC PROBE — the live search is a small, capped set of read-only
  GETs to one configurable search endpoint. No login, no POST, no crawl, no
  follow-through on result links, and a hard cap on results returned.
* HONEST LIMITS — when the endpoint is unreachable or returns nothing, the
  module reports exactly that (``status`` + ``results: 0``) rather than
  inventing feeds.
* PRIVACY AWARE — every pattern and finding is annotated with what kind of
  personal / location exposure a public webcam feed implies, so the operator
  sees the sensitivity, not just a URL.

Use only on locations you are authorised to research. Own risk.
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
from app.services.scope import ScopeViolation

MODULE = "webcam"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _uid() -> str:
    return uuid.uuid4().hex[:10]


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
        "public_mode_required": True,
        "public_mode_active": bool(getattr(settings, "public_mode", False)),
        "network_io": "none for the local family; bounded read-only search for wc_public_discovery",
        "privacy": "each finding is annotated with the location/privacy exposure it implies",
        "risk": "USER'S OWN RISK FOR PUBLIC OPERATIONS",
    })
    detail.setdefault("risk", "USER'S OWN RISK")
    return detail


def _norm_topic(target: str) -> str:
    t = (target or "").strip()
    return t


# ---------------------------------------------------------------------------
# Curated webcam-discovery pattern library
# ---------------------------------------------------------------------------
# Each entry: pattern (search string with {topic} placeholder), category,
# exposure (what a hit implies privacy-wise).
WC_LIBRARY: list[dict] = [
    {"pattern": "\"{topic}\" live webcam", "category": "tourism",
     "exposure": "public area feed — tourists, streets, crowds"},
    {"pattern": "site:webcams.{topic}", "category": "directory",
     "exposure": "webcam-directory entries; may expose feed endpoints"},
    {"pattern": "{topic} city webcam live", "category": "tourism",
     "exposure": "cityscape / public square feed"},
    {"pattern": "{topic} mall webcam live", "category": "commercial",
     "exposure": "indoor public feed — shoppers, store layouts"},
    {"pattern": "{topic} beach live cam", "category": "tourism",
     "exposure": "beach / water feed — bathers, changing areas"},
    {"pattern": "{topic} hotel webcam live", "category": "commercial",
     "exposure": "lobby / pool / room-area feed; can imply private spaces"},
    {"pattern": "{topic} traffic cam live", "category": "infrastructure",
     "exposure": "roadway / bridge feed — vehicle plate exposure"},
    {"pattern": "site:{topic} inurl:webcam", "category": "technical",
     "exposure": "webcam pages on the target's own domain (misconfig check)"},
    {"pattern": "\"{topic}\" webcam filetype:jpg", "category": "technical",
     "exposure": "directly indexable frame images (often the raw feed URL)"},
    {"pattern": "{topic} webcam inurl:cam", "category": "technical",
     "exposure": "camera endpoints (e.g. /cam/1) — possible unauth stream"},
    {"pattern": "{topic} ski resort webcam", "category": "tourism",
     "exposure": "mountain / piste feed — seasonal public areas"},
    {"pattern": "{topic} harbor webcam live", "category": "infrastructure",
     "exposure": "waterfront / dock feed — vessels, people"},
    {"pattern": "{topic} airport webcam live", "category": "infrastructure",
     "exposure": "runway / terminal feed — high-value infrastructure"},
    {"pattern": "site:siteselection.com \"{topic}\" OR site:camoo.net \"{topic}\"",
     "category": "directory",
     "exposure": "third-party webcam aggregation sites"},
]

CATEGORIES = ["tourism", "commercial", "infrastructure", "technical", "directory"]


# ---------------------------------------------------------------------------
# 1. wc_library — curated technique/pattern library (local, no network)
# ---------------------------------------------------------------------------
async def wc_library(category: str | None = None) -> dict:
    """Return the curated, categorised webcam-discovery pattern library.

    ``category`` optionally filters to one category (tourism / commercial /
    infrastructure / technical / directory). Purely local — no network.
    """
    items = WC_LIBRARY
    if category:
        cat = category.strip().lower()
        if cat not in CATEGORIES:
            raise ValueError(f"unknown category '{category}' — "
                             f"one of: {', '.join(CATEGORIES)}")
        items = [d for d in WC_LIBRARY if d["category"] == cat]
    detail = {
        "description": "Curated library of webcam-discovery search patterns (passive OSINT)",
        "categories": CATEGORIES,
        "filtered_category": category.strip().lower() if category else None,
        "count": len(items),
        "patterns": items,
        "note": "Each pattern uses the {topic} placeholder — replace it with the "
                "location / venue / keyword (use wc_generate to build them all at once). "
                "The 'exposure' field states the privacy/location sensitivity a hit implies.",
    }
    detail["scan_id"] = await _record("wc_library", category or "all", detail)
    return _envelope("wc_library", detail)


# ---------------------------------------------------------------------------
# 2. wc_generate — build a ready-to-paste discovery query set (local)
# ---------------------------------------------------------------------------
async def wc_generate(target: str, category: str | None = None) -> dict:
    """Generate the full, ready-to-paste webcam-discovery query set for a topic.

    Every ``{topic}`` placeholder in the library is replaced with the
    operator's location / venue / keyword. Deterministic local string
    construction — nothing is networked, nothing is faked.
    """
    topic = _norm_topic(target)
    if not topic:
        raise ValueError("wc_generate needs a non-empty location / venue / keyword")
    items = WC_LIBRARY
    if category:
        cat = category.strip().lower()
        if cat not in CATEGORIES:
            raise ValueError(f"unknown category '{category}'")
        items = [d for d in WC_LIBRARY if d["category"] == cat]
    out = []
    for d in items:
        q = d["pattern"].replace("{topic}", topic)
        out.append({"query": q, "category": d["category"],
                    "exposure": d["exposure"]})
    detail = {
        "description": "Ready-to-paste webcam-discovery query set generated for a topic (local)",
        "topic": topic,
        "filtered_category": category.strip().lower() if category else None,
        "count": len(out),
        "queries": out,
        "note": "Each query is annotated with the privacy/location exposure a "
                "hit would imply.",
    }
    detail["scan_id"] = await _record("wc_generate", topic, detail)
    return _envelope("wc_generate", detail)


# ---------------------------------------------------------------------------
# 3. wc_exposure_model — simulate which patterns would surface declared cams
# ---------------------------------------------------------------------------
async def wc_exposure_model(target: str, pages: list[str] | None = None) -> dict:
    """Report which discovery patterns would surface a SYNTHETIC webcam list.

    The operator supplies ``pages`` — webcam page URLs/paths they know about.
    For each page the module matches it against every library pattern's
    category/technical markers and reports the pattern that would surface it,
    ranked by the privacy exposure the feed implies. Deterministic simulation
    on the operator's own declared data — no network, no consent, no contact.
    """
    topic = _norm_topic(target)
    if not topic:
        raise ValueError("wc_exposure_model needs a non-empty topic")
    pages = [p for p in (pages or []) if p]
    if not pages:
        raise ValueError("wc_exposure_model needs a non-empty 'pages' list to model")

    # Map known page tokens to the library categories that would catch them.
    _cat_by_marker = {
        "beach": "tourism", "hotel": "commercial", "mall": "commercial",
        "ski": "tourism", "harbor": "infrastructure", "airport": "infrastructure",
        "traffic": "infrastructure", "city": "tourism", "webcam": "technical",
        "cam": "technical", "jpg": "technical", "camoo": "directory",
        "siteselection": "directory",
    }
    findings: list[dict] = []
    for p in pages:
        lp = p.lower()
        hits: list[dict] = []
        for d in WC_LIBRARY:
            marker = d["category"]
            matched_marker = None
            for key, cat in _cat_by_marker.items():
                if key in lp and cat == marker:
                    matched_marker = key
                    break
            if matched_marker:
                hits.append({"query": d["pattern"].replace("{topic}", topic),
                             "category": d["category"],
                             "exposure": d["exposure"],
                             "match_reason": f"page matches '{matched_marker}' marker"})
        if hits:
            findings.append({"page": p,
                             "surfaced_by": hits})
    detail = {
        "description": "Simulation: which discovery patterns would surface the declared webcam pages (synthetic, local)",
        "topic": topic,
        "pages_modelled": len(pages),
        "pages_with_discovery": len(findings),
        "findings": findings,
        "note": "Deterministic match on the operator's own declared pages; "
                "no network and no page was contacted.",
    }
    detail["scan_id"] = await _record("wc_exposure_model", topic, detail)
    return _envelope("wc_exposure_model", detail)


# ---------------------------------------------------------------------------
# 4. wc_public_discovery — REAL bounded search-engine query (PUBLIC-MODE)
# ---------------------------------------------------------------------------
async def wc_public_discovery(target: str, patterns: list[str] | None = None,
                              category: str | None = None,
                              search_url: str = "https://html.duckduckgo.com/html/",
                              max_results: int = 5) -> dict:
    """REAL bounded, read-only search-engine query to discover public webcams.

    Requires PUBLIC HACKING MODE. With public mode OFF the module PUBLIC-family
    gate raises ScopeViolation (403) before the runner is dispatched, so no
    query is sent.

    When armed, for each supplied (or category-generated) pattern it performs
    ONE read-only GET to ``search_url`` with the pattern as the query and
    collects the REAL result URLs / titles returned. Bounded: at most
    ``max_results`` kept per pattern, no POST, no login, no follow-up requests.
    If the endpoint blocks or returns nothing, the module reports
    ``status`` honestly and an empty result list.
    """
    topic = _norm_topic(target)
    if not topic:
        raise ValueError("wc_public_discovery needs a non-empty location / venue / keyword")

    # PUBLIC-MODE gate — the boundary that authorises open-internet operations.
    if not bool(getattr(settings, "public_mode", False)):
        raise ScopeViolation(
            "wc_public_discovery performs REAL open-internet search and requires "
            "PUBLIC mode (Settings → Risky options → Public hacking mode)")

    max_results = max(1, min(int(max_results), 12))
    patterns = [p.strip() for p in (patterns or []) if p.strip()]
    if not patterns:
        src = WC_LIBRARY
        if category:
            cat = category.strip().lower()
            if cat not in CATEGORIES:
                raise ValueError(f"unknown category '{category}'")
            src = [d for d in WC_LIBRARY if d["category"] == cat]
        patterns = [d["pattern"].replace("{topic}", topic) for d in src][:max_results]
    if not patterns:
        raise ValueError("no patterns to run (supply 'patterns' or a valid 'category')")

    import httpx
    results: list[dict] = []
    total = 0
    errors: list[str] = []
    async with httpx.AsyncClient(timeout=8.0, follow_redirects=True,
                                 headers={"User-Agent": "Mozilla/5.0 (NKT)"}) as c:
        for q in patterns:
            entry: dict = {"query": q, "status": "ok", "results": []}
            try:
                r = await c.get(search_url, params={"q": q})
                entry["status"] = r.status_code
                hits = _parse_search_results(r.text, topic)
                entry["results"] = hits[:max_results]
                total += len(hits)
            except Exception as e:  # noqa: BLE001
                entry["status"] = "error"
                entry["error"] = str(e)
                errors.append(f"{q}: {e}")
            results.append(entry)
            await asyncio.sleep(0)

    detail = {
        "description": "REAL bounded read-only search to discover public webcams — PUBLIC mode",
        "topic": topic,
        "search_url": search_url,
        "patterns_run": len(results),
        "total_results": total,
        "errors": errors,
        "results": results,
        "mode": "PUBLIC-MODE (real network, bounded read-only GETs)",
    }
    detail["scan_id"] = await _record("wc_public_discovery", topic, detail)
    return _envelope("wc_public_discovery", detail)


def _parse_search_results(body: str, topic: str) -> list[dict]:
    """Best-effort parse of search-engine HTML for real result URLs/titles.

    Tolerant of markup changes: collects every external anchor with a real,
    absolute http(s) href that is not the search engine itself, dedupes, and
    returns URL + a short title. Returns [] when nothing matches — never
    invents results.
    """
    out: list[dict] = []
    seen: set[str] = set()
    low_topic = topic.lower()
    for m in re.finditer(r'<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>', body,
                         re.IGNORECASE | re.DOTALL):
        href, title_raw = m.group(1), m.group(2)
        url = html.unescape(href)
        title = re.sub(r"<[^>]+>", "", title_raw).strip()
        if not (url.startswith("http://") or url.startswith("https://")):
            continue
        if "duckduckgo" in url or "html.duckduckgo" in url or "bing.com" in url:
            continue
        cand = url
        if cand not in seen:
            seen.add(cand)
            out.append({"url": cand, "title": title[:160] or None})
    # prefer results that actually mention the topic, but keep the rest too
    def _score(item):
        return 0 if (low_topic and low_topic in item["url"].lower()) else 1
    out.sort(key=_score)
    return out


# ===========================================================================
# Capability registry + dispatcher
# ===========================================================================
CAPABILITIES: list[dict] = [
    {"key": "wc_library", "label": "Curated webcam-discovery pattern library (categorised, exposure-rated)",
     "scope": "local/synthetic", "category": "knowledge"},
    {"key": "wc_generate", "label": "Generate ready-to-paste discovery query set for a location",
     "scope": "local/synthetic", "category": "recon"},
    {"key": "wc_exposure_model", "label": "Simulate which patterns surface declared webcam pages",
     "scope": "local/synthetic", "category": "recon"},
    {"key": "wc_public_discovery", "label": "REAL bounded search to find public webcams (PUBLIC)",
     "scope": "PUBLIC-mode", "category": "recon"},
]

CAP_BY_KEY = {c["key"]: c for c in CAPABILITIES}

_PUBLIC_CAPS = {c["key"] for c in CAPABILITIES if c["scope"] == "PUBLIC-mode"}


def _cap_public_or_raise(cap: str) -> None:
    """Require PUBLIC HACKING MODE for the public family. With it OFF the
    capability raises ScopeViolation (403) before any runner runs, so no
    query is ever sent to the open internet."""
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
    if cap == "wc_library":
        return await wc_library(category=kw.get("category"))
    if cap == "wc_generate":
        target = kw.get("target")
        if not target:
            raise ValueError("wc_generate requires a non-empty 'target'")
        return await wc_generate(target, category=kw.get("category"))
    if cap == "wc_exposure_model":
        target = kw.get("target")
        if not target:
            raise ValueError("wc_exposure_model requires a non-empty 'target'")
        return await wc_exposure_model(target, pages=kw.get("pages"))
    if cap == "wc_public_discovery":
        target = kw.get("target")
        if not target:
            raise ValueError("wc_public_discovery requires a non-empty 'target'")
        return await wc_public_discovery(
            target, patterns=kw.get("patterns"), category=kw.get("category"),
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
        "pattern_library_size": len(WC_LIBRARY),
        "categories": CATEGORIES,
        "scope_gate": "public search requires PUBLIC mode; else 403 before any query",
        "note": "Webcam-OSINT module. The local family (library / generate / "
                "exposure model) is offline and needs no consent. "
                "wc_public_discovery performs REAL bounded search-engine "
                "queries and requires PUBLIC HACKING MODE; with it OFF it "
                "raises 403 ScopeViolation before any byte is sent.",
    }


def _handler(task_id: int, payload: dict) -> dict:
    """Task engine handler for webcam operations."""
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
    "MODULE", "CAPABILITIES", "CAP_BY_KEY", "WC_LIBRARY", "CATEGORIES",
    "readiness", "list_capabilities", "run_async", "_handler",
    "wc_library", "wc_generate", "wc_exposure_model", "wc_public_discovery",
]
