"""Tests for the traceless module."""
import asyncio
import json
from pathlib import Path

import pytest

from app.modules.traceless import (
    readiness,
    list_capabilities,
    run_async,
    vpn_chain_simulation,
    proxy_chain_simulation,
    traffic_shaping_simulation,
    identity_obfuscation,
    generate_fingerprints,
    simulate_path_diversion,
    simulate_connection_churn,
    circuit_relay_simulation,
)


@pytest.mark.asyncio
async def test_readiness():
    """Test module readiness check."""
    info = readiness()
    assert info["module"] == "traceless"
    assert info["installed"] is True
    assert "capabilities" in info
    assert len(info["capabilities"]) > 0
    assert "safety" in info


def test_list_capabilities():
    """Test listing available capabilities."""
    caps = list_capabilities()
    assert isinstance(caps, list)
    assert len(caps) > 0
    
    keys = [c["key"] for c in caps]
    expected_keys = [
        "vpn_chain", "proxy_chain", "traffic_shaping",
        "identity_obfuscation", "fingerprint",
        "path_diversion", "connection_churn", "circuit_relay",
    ]
    for key in expected_keys:
        assert key in keys, f"Missing capability: {key}"


@pytest.mark.asyncio
async def test_vpn_chain_simulation():
    """Test VPN chain simulation."""
    result = await vpn_chain_simulation(hops=3, payload_size=1024)
    
    assert "description" in result
    assert result["hops"] == 3
    assert len(result["nodes"]) == 3
    assert "hop_results" in result
    assert len(result["hop_results"]) == 3
    assert "total_latency_ms" in result
    assert result["total_latency_ms"] > 0
    assert "capability" in result
    assert result["capability"] == "vpn_chain"
    assert "safety" in result


@pytest.mark.asyncio
async def test_proxy_chain_simulation():
    """Test proxy chain simulation."""
    result = await proxy_chain_simulation(
        target_url="https://example.com",
        proxy_count=3,
        user_agent="TestAgent/1.0"
    )
    
    assert "description" in result
    assert result["proxy_chain"] == ["proxy-01.traceless.net:8081", "proxy-02.traceless.net:8082", "proxy-03.traceless.net:8083"]
    assert len(result["proxy_chain"]) == 3
    assert "request_headers" in result
    # Proxy-Authorization may or may not be present depending on random auth_required
    assert "capability" in result
    assert result["capability"] == "proxy_chain"
    assert "safety" in result


@pytest.mark.asyncio
async def test_traffic_shaping_simulation():
    """Test traffic shaping simulation."""
    result = await traffic_shaping_simulation(
        packet_count=10,
        avg_packet_size=512,
        bandwidth_limit_kbps=128,
        latency_ms=50
    )
    
    assert "description" in result
    assert result["packets_transmitted"] == 10
    assert "avg_packet_size" in result
    assert "total_transmit_time_s" in result
    assert "effective_throughput_kbps" in result
    assert result["effective_throughput_kbps"] > 0
    assert "capability" in result
    assert result["capability"] == "traffic_shaping"
    assert "safety" in result


@pytest.mark.asyncio
async def test_identity_obfuscation():
    """Test identity obfuscation."""
    base_identity = {
        "user_agent": "TestAgent/1.0",
        "ip_address": "192.168.1.100",
    }
    
    result = await identity_obfuscation(base_identity, obfuscation_level="medium")
    
    assert "description" in result
    assert result["base_identity"] == base_identity
    assert "obfuscated_identities" in result
    assert len(result["obfuscated_identities"]) == 5
    
    # Check that identities are obfuscated
    for obfuscated in result["obfuscated_identities"]:
        assert "synthetic_headers" in obfuscated
        assert "X-Forwarded-For" in obfuscated["synthetic_headers"]
    
    assert "capability" in result
    assert result["capability"] == "identity_obfuscation"
    assert "safety" in result


@pytest.mark.asyncio
async def test_generate_fingerprints():
    """Test browser fingerprint generation."""
    result = await generate_fingerprints(count=5, template="modern")
    
    assert "description" in result
    assert result["fingerprints"] is not None
    assert len(result["fingerprints"]) == 5
    
    # Check fingerprint structure
    fp = result["fingerprints"][0]
    assert "user_agent" in fp
    assert "canvas_fingerprint" in fp
    assert "webgl_fingerprint" in fp
    assert "audio_context_fingerprint" in fp
    
    assert "capability" in result
    assert result["capability"] == "fingerprint"
    assert "safety" in result


@pytest.mark.asyncio
async def test_path_diversion():
    """Test network path diversion simulation."""
    result = await simulate_path_diversion(
        target="https://example.com",
        diversion_points=3,
        jitter_ms=30
    )
    
    assert "description" in result
    assert result["target"] == "https://example.com"
    assert result["diversion_points"] == 3
    assert "paths" in result
    assert len(result["paths"]) == 3
    assert "traffic_results" in result
    assert len(result["traffic_results"]) == 3
    
    assert "capability" in result
    assert result["capability"] == "path_diversion"
    assert "safety" in result


@pytest.mark.asyncio
async def test_connection_churn():
    """Test connection churn simulation."""
    result = await simulate_connection_churn(
        connections=10,
        duration_seconds=5.0,
        churn_rate=0.2
    )
    
    assert "description" in result
    assert result["connections_total"] == 10
    assert result["duration_seconds"] == 5.0
    assert "events" in result
    assert len(result["events"]) > 0
    
    # Check event structure
    for event in result["events"]:
        assert "event" in event
        assert event["event"] in ["connect", "disconnect"]
        assert "connection_id" in event
        assert "active_connections" in event
    
    assert "capability" in result
    assert result["capability"] == "connection_churn"
    assert "safety" in result


@pytest.mark.asyncio
async def test_circuit_relay_simulation():
    """Test circuit relay simulation."""
    result = await circuit_relay_simulation(
        target="https://example.com",
        relay_count=3
    )
    
    assert "description" in result
    assert result["target"] == "https://example.com"
    assert result["relay_count"] == 3
    assert "circuit_id" in result
    assert len(result["relays"]) == 3
    assert "hop_results" in result
    assert len(result["hop_results"]) == 3
    
    # Check that last hop is marked as exit
    assert result["hop_results"][-1]["exit"] is True
    
    assert "capability" in result
    assert result["capability"] == "circuit_relay"
    assert "safety" in result


@pytest.mark.asyncio
async def test_run_async_dispatch():
    """Test the async dispatch function."""
    # Test VPN chain
    result = await run_async("vpn_chain", hops=2, payload_size=512)
    assert result["capability"] == "vpn_chain"
    
    # Test proxy chain
    result = await run_async("proxy_chain", target_url="https://test.com", proxy_count=2)
    assert result["capability"] == "proxy_chain"
    
    # Test unknown capability
    with pytest.raises(ValueError, match="Unknown traceless capability: unknown"):
        await run_async("unknown")


def test_sync_run_wrapper():
    """The sync wrapper must run a real capability via its own event loop."""
    from app.modules.traceless import run as sync_run
    result = sync_run("fingerprint", count=2)
    assert result["capability"] == "fingerprint"
    assert len(result["fingerprints"]) == 2
    assert "safety" in result


async def test_safety_invariants():
    """Test that all operations maintain safety invariants."""
    capabilities = list_capabilities()
    
    for cap in capabilities:
        cap_key = cap["key"]
        
        # Test each capability
        if cap_key == "vpn_chain":
            result = await vpn_chain_simulation()
        elif cap_key == "proxy_chain":
            result = await proxy_chain_simulation()
        elif cap_key == "traffic_shaping":
            result = await traffic_shaping_simulation()
        elif cap_key == "identity_obfuscation":
            result = await identity_obfuscation({"user_agent": "Test"})
        elif cap_key == "fingerprint":
            result = await generate_fingerprints(count=2)
        elif cap_key == "path_diversion":
            result = await simulate_path_diversion("https://example.com")
        elif cap_key == "connection_churn":
            result = await simulate_connection_churn(connections=5, duration_seconds=2.0)
        elif cap_key == "circuit_relay":
            result = await circuit_relay_simulation("https://example.com")
        else:
            continue
        
        # Verify safety envelope
        assert "safety" in result
        assert result["safety"]["local_only"] is True
        assert result["safety"]["offline_only"] is True
        assert result["safety"]["no_third_party"] is True
        assert "capability" in result
        assert result["capability"] == cap_key


@pytest.mark.asyncio
async def test_realistic_scenario():
    """Test a realistic traceless operations scenario."""
    # 1. Generate multiple identities
    base_identity = {"user_agent": "Mozilla/5.0", "ip_address": "10.0.0.1"}
    identities = await identity_obfuscation(base_identity, obfuscation_level="high")
    
    # 2. Generate fingerprints for each identity
    fingerprints = await generate_fingerprints(count=3)
    
    # 3. Simulate VPN chain
    vpn_result = await vpn_chain_simulation(hops=3, payload_size=2048)
    
    # 4. Simulate traffic shaping
    traffic_result = await traffic_shaping_simulation(
        packet_count=20,
        avg_packet_size=1500,
        bandwidth_limit_kbps=256,
        latency_ms=80
    )
    
    # 5. Simulate path diversion
    path_result = await simulate_path_diversion(
        target="https://example.com",
        diversion_points=2,
        jitter_ms=40
    )
    
    # Verify all results are valid
    assert len(identities["obfuscated_identities"]) == 10
    assert len(fingerprints["fingerprints"]) == 3
    assert vpn_result["hops"] == 3
    assert traffic_result["packets_transmitted"] == 20
    assert path_result["diversion_points"] == 2
    
    # All should have safety envelopes
    for result in [identities, fingerprints, vpn_result, traffic_result, path_result]:
        assert "safety" in result
        assert result["safety"]["local_only"] is True


# ---------------------------------------------------------------------------
# HTTP API end-to-end
# ---------------------------------------------------------------------------

def test_traceless_http_api():
    """All 8 capabilities are reachable over HTTP and persist their runs."""
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as c:
        # capabilities endpoint lists all 8
        r = c.get("/api/traceless/capabilities")
        assert r.status_code == 200
        caps = r.json()["capabilities"]
        assert len(caps) == 8
        keys = {cap["key"] for cap in caps}
        assert keys == {
            "vpn_chain", "proxy_chain", "traffic_shaping", "identity_obfuscation",
            "fingerprint", "path_diversion", "connection_churn", "circuit_relay",
        }

        # every capability executes over the dispatcher
        payloads = {
            "vpn_chain": {"hops": 2, "payload_size": 512},
            "proxy_chain": {"proxy_count": 2, "target_url": "https://example.com"},
            "traffic_shaping": {"packet_count": 10, "bandwidth_limit_kbps": 256, "latency_ms": 50},
            "identity_obfuscation": {"obfuscation_level": "low",
                                     "base_identity": {"user_agent": "Mozilla/5.0"}},
            "fingerprint": {"count": 2},
            "path_diversion": {"target": "https://example.com", "diversion_points": 2},
            "connection_churn": {"connections": 4, "duration_seconds": 1.0, "churn_rate": 0.25},
            "circuit_relay": {"target": "https://example.com", "relay_count": 2},
        }
        for kind, body in payloads.items():
            r = c.post("/api/traceless/run", json={"kind": kind, **body})
            assert r.status_code == 200, r.text
            d = r.json()
            assert d["capability"] == kind
            assert d["safety"]["offline_only"] is True

        # unknown kind is rejected
        r = c.post("/api/traceless/run", json={"kind": "nope"})
        assert r.status_code == 400

        # runs are persisted and listed
        r = c.get("/api/traceless/runs?limit=20")
        assert r.status_code == 200
        runs = r.json()["runs"]
        assert len(runs) == 8
        assert all(run["status"] == "done" for run in runs)
        assert all(run["data"]["capability"] in keys for run in runs)
