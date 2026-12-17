"""Security-critical pure-logic tests.

These cover the *correctness* of the platform's core safety and analysis
functions without needing a running server, Ollama, or any external target:

- scope gate (the single security boundary for all active testing)
- CVSS v3 severity interpretation
- password hash identification + synthetic offline cracking
- web security-header audit
- one end-to-end async DB round-trip (vulnerability record)

All are deterministic and fast. They guard against regressions in the exact
logic that keeps NACHTKLAUE safe and its findings accurate.
"""
from __future__ import annotations

import hashlib
import ipaddress

import pytest

# --------------------------------------------------------------------------
# 1. Scope enforcement — the single gate no module may bypass
# --------------------------------------------------------------------------
from app.services.scope import check_scope, ScopeViolation


@pytest.mark.parametrize("target", [
    "8.8.8.8", "1.1.1.1", "9.9.9.9", "203.0.113.50",
    "malware-host.example", "example.com", "ftp://8.8.8.8",
    "gopher://10.0.0.1", "http://198.51.100.9/secret",
])
def test_scope_rejects_external_or_unknown(target):
    with pytest.raises(ScopeViolation):
        check_scope(target)


@pytest.mark.parametrize("target", [
    "127.0.0.1", "localhost", "192.168.1.10", "10.0.0.5",
    "172.16.5.5", "169.254.10.2", "http://192.168.1.10/admin",
])
def test_scope_accepts_lab_and_loopback(target):
    # Returns the normalised target; must NOT raise.
    assert check_scope(target)


def test_scope_rejects_empty():
    with pytest.raises(ScopeViolation):
        check_scope("   ")


def test_scope_gate_is_deterministic_no_dns():
    """A non-IP hostname not in the explicit allowlist is rejected without
    performing DNS — keeping the gate deterministic and offline-safe."""
    with pytest.raises(ScopeViolation):
        check_scope("unregistered-lab-node.internal")


# --------------------------------------------------------------------------
# 2. CVSS v3 interpretation
# --------------------------------------------------------------------------
from app.modules.vuln import interpret_cvss


def test_cvss_severity_bands():
    assert interpret_cvss(9.8)["severity"] == "CRITICAL"
    assert interpret_cvss(9.0)["severity"] == "CRITICAL"   # boundary
    assert interpret_cvss(8.9)["severity"] == "HIGH"
    assert interpret_cvss(7.0)["severity"] == "HIGH"       # boundary
    assert interpret_cvss(6.9)["severity"] == "MEDIUM"
    assert interpret_cvss(4.0)["severity"] == "MEDIUM"     # boundary
    assert interpret_cvss(3.9)["severity"] == "LOW"
    assert interpret_cvss(0.0)["severity"] == "NONE"
    assert interpret_cvss(0.1)["severity"] == "LOW"


def test_cvss_missing_score():
    out = interpret_cvss(None)
    assert out["severity"] == "UNKNOWN"
    assert out["advice"]


def test_cvss_advice_is_specific():
    assert "24-48h" in interpret_cvss(9.9)["advice"]
    assert interpret_cvss(7.5)["advice"]


# --------------------------------------------------------------------------
# 3. Password hash identification + synthetic offline cracking
# --------------------------------------------------------------------------
from app.modules.password import identify, crack_offline, strength, lm_split


def test_identify_md5_or_ntlm_by_length():
    assert identify("d8578edf8458ce06fbc5db764f400404")["family"] == "md5_or_ntlm"
    # 32 hex is ambiguous MD5/NTLM -> flagged for both
    assert identify("a" * 32)["family"] == "md5_or_ntlm"


def test_identify_sha_families():
    assert identify("da39a3ee5e6b4b0d3255bfef95601890afd80709")["family"] == "sha1"
    assert identify(hashlib.sha256(b"").hexdigest())["family"] == "sha256"
    assert identify("b" * 128)["family"] == "sha512"


def test_identify_ntlmv1_48hex():
    """A 48-hex NTLMv1 hash must be identified as NTLM, not 'unknown'."""
    out = identify("d458c7aa1b902999aad3b435b51404eeaad3b435b51404ee")
    assert out["family"] == "ntlm"
    assert out["format"].startswith("NTLM")


def test_identify_unknown():
    out = identify("zzzz-not-a-hash")
    assert out["family"] == "unknown"


def test_lm_split():
    full = "0123456789abcdef0123456789ABCDEF"
    assert lm_split(full) == {
        "left": "0123456789abcdef", "right": "0123456789abcdef"}
    assert lm_split("tooshort") is None


def test_crack_offline_md5():
    h = hashlib.md5(b"password").hexdigest()
    out = crack_offline(h, extra_words=["password"])
    assert out["status"] == "cracked"
    assert out["password"] == "password"


def test_crack_offline_ntlm_real_hash():
    """Generate a real NTLMv1 hash via the module's own implementation and
    confirm the cracker recovers the password from the synthetic list."""
    from app.modules.password import _ntlm
    h = _ntlm("admin")
    out = crack_offline(h, extra_words=["admin"])
    assert out["status"] == "cracked"
    assert out["password"] == "admin"
    assert out.get("cracked_as") in ("ntlm", "md5")


def test_crack_offline_uncrackable_reports_honest_status():
    # A hash not in the wordlist must report not-cracked, never guess.
    out = crack_offline(hashlib.md5(b"zzznotinthelist").hexdigest(),
                        extra_words=["wrong", "guess"])
    assert out["status"] == "not-cracked"
    assert "password" not in out


def test_strength_entropy_and_policy():
    weak = strength("abc")
    assert weak["level"] == "very-weak"
    assert weak["verdict"] == "policy violation"
    assert weak["checks"]["meets_min_len"] is False

    strong = strength("Xk9#mQ2$vL7pR4tW")
    assert strong["checks"]["meets_min_len"] is True
    assert strong["checks"]["classes"] >= 3

    # Entropy must increase with length and alphabet.
    assert strong["entropy_bits"] > weak["entropy_bits"]


# --------------------------------------------------------------------------
# 4. Web security-header audit (pure function, private but stable)
# --------------------------------------------------------------------------
from app.modules.websec import _header_audit


def _resp(headers, url="https://lab.local/"):
    return {"headers": {k.lower(): v for k, v in headers.items()}, "url": url}


def test_header_audit_flags_missing_security_headers():
    findings = _header_audit(_resp({"content-type": "text/html"}, url="http://lab.local/"))
    names = {f["check"] for f in findings}
    # On plain HTTP, HSTS is informational; CSP/XFO/XCTO/Referrer must be flagged.
    assert "CSP" in names
    assert "X-Frame-Options" in names
    assert "X-Content-Type-Options" in names


def test_header_audit_https_escalates_hsts_to_high():
    findings = _header_audit(_resp({"content-type": "text/html"}, url="https://lab.local/"))
    hsts = next(f for f in findings if f["check"] == "HSTS")
    assert hsts["severity"] == "high"


def test_header_audit_clean_response_has_fewer_findings():
    good = {
        "content-type": "text/html",
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "content-security-policy": "default-src 'self'",
        "x-frame-options": "DENY",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
    }
    findings = _header_audit(_resp(good, url="https://lab.local/"))
    # No missing-header findings should remain (Server banner / cookie flags absent).
    missing = [f for f in findings if "missing" in f["evidence"]]
    assert missing == []


def test_header_audit_flags_insecure_cookie():
    findings = _header_audit(_resp({"set-cookie": "sid=abc123"}))
    assert any(f["check"] == "Cookie flags" for f in findings)


# --------------------------------------------------------------------------
# 5a. NVD host fallback (DNS resilience, no network)
# --------------------------------------------------------------------------
import httpx


class _FakeResponse:
    def __init__(self, status: int, payload: dict):
        self.status_code = status
        self._payload = payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise httpx.HTTPStatusError("bad status",
                                        request=httpx.Request("GET", "x"),
                                        response=httpx.Response(self.status_code))

    def json(self):
        return self._payload


class _StubClient:
    """Yields one canned result per get(); no real network."""

    def __init__(self, results):
        self.results = list(results)
        self.attempted = 0

    async def get(self, url, params=None):
        self.attempted += 1
        item = self.results.pop(0)
        if isinstance(item, Exception):
            raise item
        return _FakeResponse(*item)


async def test_nvd_get_falls_back_to_second_host():
    """If the first NVD host is unreachable (DNS/timeout), the lookup must
    transparently retry the fallback host instead of failing outright."""
    from app.modules import vuln
    stub = _StubClient([
        httpx.ConnectError("api.nvd.nist.gov does not resolve"),
        (200, {"vulnerabilities": []}),
    ])
    resp = await vuln._nvd_get(stub, {"cveId": "CVE-2021-44228"})
    assert resp.status_code == 200
    assert stub.attempted == 2  # first host failed, second succeeded


async def test_nvd_get_raises_when_all_hosts_fail():
    """When every host fails we surface a single clear LookupError."""
    from app.modules import vuln
    stub = _StubClient([
        httpx.ConnectError("host A down"),
        httpx.ConnectError("host B down"),
    ])
    with pytest.raises(LookupError) as exc:
        await vuln._nvd_get(stub, {"cveId": "CVE-2021-44228"})
    assert "all hosts" in str(exc.value)
    assert stub.attempted == len(vuln.NVD_HOSTS)


async def test_lookup_cve_returns_real_cvss_when_reachable():
    """lookup_cve must extract score/vector/severity from a real-shaped
    NVD payload (no network: cache path via add_manual is covered elsewhere;
    here we stub the HTTP layer and force a fresh fetch)."""
    from app.modules import vuln
    payload = {
        "vulnerabilities": [{
            "cve": {
                "id": "CVE-2021-44228",
                "descriptions": [{"lang": "en",
                                  "value": "Apache Log4j2 RCE (Log4Shell)."}],
                "metrics": {"cvssMetricV31": [{
                    "cvssData": {"baseScore": 10.0,
                                 "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"},
                }]},
                "weaknesses": [],
            },
        }]
    }
    stub = _StubClient([(200, payload)])

    async def fake_nvd_get(client, params):
        return await stub.get(params.get("url", "x"), params)

    real = vuln._nvd_get
    vuln._nvd_get = fake_nvd_get
    try:
        out = await vuln.lookup_cve("CVE-2021-44228", use_cache=False)
    finally:
        vuln._nvd_get = real
    assert out["cvss_score"] == 10.0
    assert out["interpretation"]["severity"] == "CRITICAL"
    assert out["cve"] == "CVE-2021-44228"


# --------------------------------------------------------------------------
# 5. Async DB round-trip (one real persistence test)
# --------------------------------------------------------------------------
async def test_banner_probe_reads_greeting():
    """The passive banner probe must read a server greeting without sending
    any bytes, and return '' cleanly when the port is closed."""
    import asyncio
    from app.modules.network import _banner_probe

    served = []

    async def handle(reader, writer):
        writer.write(b"SSH-2.0-TESTBAN\r\n")
        await writer.drain()
        writer.close()
        try:
            await writer.wait_closed()
        except (ConnectionError, OSError):
            pass
        served.append(True)

    loop = asyncio.get_running_loop()
    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        banner = await _banner_probe("127.0.0.1", port)
    finally:
        server.close()
        await server.wait_closed()

    assert banner.startswith("SSH-2.0-TESTBAN")
    assert served, "test server handler never ran"
    # closed port -> clean empty string, no exception
    closed = await _banner_probe("127.0.0.1", 1, timeout=1.0)
    assert closed == ""


async def test_vulnerability_record_roundtrip():
    from app.modules import vuln
    rec = await vuln.add_manual("CVE-2026-1337", "Test vuln", "desc",
                                cvss=9.8, remediation="patch", status="open")
    assert rec["cve"] == "CVE-2026-1337"
    assert rec["interpretation"]["severity"] == "CRITICAL"

    inv = await vuln.inventory()
    match = next(v for v in inv if v["cve"] == "CVE-2026-1337")
    assert match["status"] == "open"
    assert match["cvss_score"] == 9.8

    upd = await vuln.set_status("CVE-2026-1337", "fixed", note="patched")
    assert upd["status"] == "fixed"
    assert "patched" in upd["remediation"]
