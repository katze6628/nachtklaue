"""Packet Analyzer tests: build a real pcap in-memory and verify parsing.

Covers the pure-Python parser (the feature that works with no external
tools): magic detection, protocol hierarchy, TCP/UDP/DNS/ICMP flows,
top-talkers aggregation, and malformed-file handling.
"""
from __future__ import annotations

import struct

from app.modules import packets


def _eth(dst, src, ethertype: int, payload: bytes) -> bytes:
    return dst + src + struct.pack("!H", ethertype) + payload


def _ip(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    total = 20 + len(payload)
    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total, 1, 0, 64, proto, 0,
        bytes(int(o) for o in src.split(".")),
        bytes(int(o) for o in dst.split(".")),
    )
    return hdr + payload


def _tcp(sport, dport, flags=0x10):
    # 20-byte TCP header:
    #   src(2) dst(2) seq(4) ack(4) dataoff(1) flags(1) win(2) csum(2) urg(2)
    return struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5, flags, 0x4000, 0, 0)


def _udp(sport, dport, payload=b""):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def _dns_query(name: str, txn: int = 1) -> bytes:
    hdr = struct.pack("!HHHHHH", txn, 0x0100, 1, 0, 0, 0)
    q = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\x00"
    return hdr + q + struct.pack("!HH", 1, 1)


def _icmp(code=8):
    return struct.pack("!BBHHH", code, 0, 0, txn := 1, 0)[:8] + b"hello"


def _build_pcap(packets_list: list[tuple[float, bytes]]) -> bytes:
    buf = b""
    # global header, little-endian v2.4, linktype 1 (Ethernet)
    buf += struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for ts, pkt in packets_list:
        sec = int(ts)
        usec = int((ts - sec) * 1e6)
        buf += struct.pack("<IIII", sec, usec, len(pkt), len(pkt))
        buf += pkt
    return buf


def _eth_ipv4(src, dst, proto, payload):
    return _eth(b"\x00" * 6, b"\x00" * 6, 0x0800, _ip(src, dst, proto, payload))


def test_pcap_magic_and_hierarchy(tmp_path):
    pkts = [
        (1.0, _eth_ipv4("10.0.0.1", "10.0.0.2", 6, _tcp(5000, 80, 0x02))),
        (1.1, _eth_ipv4("10.0.0.2", "10.0.0.1", 6, _tcp(80, 5000, 0x10))),
        (1.2, _eth_ipv4("10.0.0.1", "10.0.0.2", 17,
                        _udp(5353, 53, _dns_query("example.com")))),
        (1.3, _eth_ipv4("10.0.0.1", "10.0.0.2", 1, _icmp(8))),
    ]
    blob = _build_pcap(pkts)
    p = tmp_path / "t.pcap"
    p.write_bytes(blob)
    a = packets.analyze_pcap(p)
    assert a.packets == 4, a.to_dict()
    assert a.linktype == 1
    assert a.proto_counts.get("eth") == 4
    assert a.proto_counts.get("ipv4") == 4
    assert a.proto_counts.get("tcp") == 2
    assert a.proto_counts.get("tcp:syn") == 1
    assert a.proto_counts.get("dns") == 1
    assert a.proto_counts.get("icmp") == 1
    # DNS qname captured into the hierarchy
    assert any("dns:example.com" == k for k in a.proto_counts)


def test_flows_and_top_talkers(tmp_path):
    pkts = [
        (1.0, _eth_ipv4("10.0.0.1", "10.0.0.9", 6, _tcp(1000, 80))),
        (1.5, _eth_ipv4("10.0.0.1", "10.0.0.9", 6, _tcp(1000, 80))),
        (2.0, _eth_ipv4("10.0.0.7", "10.0.0.9", 6, _tcp(2000, 80))),
    ]
    p = tmp_path / "t.pcap"
    p.write_bytes(_build_pcap(pkts))
    a = packets.analyze_pcap(p)
    d = a.to_dict()
    # one TCP flow for 10.0.0.1:1000 -> 10.0.0.9:80 (2 pkts)
    target = [c for c in d["conversations"]
              if c["src"] == "10.0.0.1" and c["dst"] == "10.0.0.9"
              and c["proto"] == "TCP" and c["packets"] == 2]
    assert target, d["conversations"]
    assert target[0]["duration_s"] >= 0.4
    # top talkers: 10.0.0.1 has 2 pkts of tcp -> more bytes than 10.0.0.7 (1)
    tt = d["top_talkers"]
    assert tt[0]["host"] in ("10.0.0.1", "10.0.0.9")
    assert any(t["host"] == "10.0.0.7" for t in tt)


def test_rejects_bad_file(tmp_path):
    p = tmp_path / "bad.pcap"
    p.write_bytes(b"this is not a pcap file at all, definitely not")
    a = packets.analyze_pcap(p)
    assert a.packets == 0
    assert a.errors and "magic" in " ".join(a.errors)


def test_truncated_record(tmp_path):
    # header + one record claiming 100 bytes but only 20 present
    buf = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    buf += struct.pack("<IIII", 0, 0, 100, 100) + b"\x00" * 20
    p = tmp_path / "trunc.pcap"
    p.write_bytes(buf)
    a = packets.analyze_pcap(p)
    assert a.truncated >= 1
    assert a.errors
