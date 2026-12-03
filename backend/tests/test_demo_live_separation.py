"""
Tests for demo/live mode separation:
- demo domains use fixtures and are stored as scan_mode='demo'
- live scans perform real DNS work (mocked here at the network boundary)
  and are stored as scan_mode='live'
- a live scan failure surfaces the actual error and status 'failed'
"""
import asyncio

import pytest
from httpx import AsyncClient, ASGITransport

from app.api import app
from app import storage, engine
from app.modules.ns_discovery import NameserverInfo
from app.modules.zone_transfer import AXFRResult
from app.modules.dnssec_check import DNSSECResult


@pytest.fixture()
async def client():
    await storage.init_db()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


async def _wait_done(client, scan_id, timeout=15):
    for _ in range(int(timeout / 0.2)):
        await asyncio.sleep(0.2)
        data = (await client.get(f"/api/scans/{scan_id}")).json()
        if data["status"] in ("done", "failed"):
            return data
    return data


def _fake_live_world(monkeypatch):
    """Replace the network boundary with deterministic, real-shaped data."""
    async def fake_discover(domain, resolver):
        return [
            NameserverInfo(
                hostname="ns1.testdomain.example", ipv4=["192.0.2.53"],
                dns_resolved=True, responsive=True, soa_status="ok",
                soa_status_label="SOA query answered", response_time_ms=12.0,
            ),
        ]

    async def fake_axfr(domain, nameservers, timeout, concurrency, max_records):
        return [
            AXFRResult(
                nameserver="ns1.testdomain.example", ip="192.0.2.53",
                status="refused",
                error_detail="Server explicitly refused the zone transfer (RCODE REFUSED).",
            )
        ]

    async def fake_dnssec(domain, resolver):
        return DNSSECResult(
            enabled=False, dnskey_present=False, ds_status="missing",
            validation_status="insecure",
            validation_status_label="Delegation is unsigned (no DNSSEC)",
            resolver={"type": "recursive", "ip": "8.8.8.8"},
        )

    monkeypatch.setattr(engine, "discover_nameservers", fake_discover)
    monkeypatch.setattr(engine, "test_zone_transfers", fake_axfr)
    monkeypatch.setattr(engine, "run_dnssec_checks", fake_dnssec)


@pytest.mark.asyncio
async def test_demo_scan_is_flagged(client):
    r = await client.post("/api/scans", json={
        "domain": "example.com", "consent": True,
        "options": {"zone_transfer": True, "dnssec": True},
    })
    assert r.status_code == 202
    scan_id = r.json()["scan_id"]
    data = await _wait_done(client, scan_id)
    assert data["status"] == "done"
    assert data["scan_mode"] == "demo"
    assert data["is_demo"] is True
    # Demo findings must be identifiable as demo data
    assert data["ns_records"][0]["hostname"].endswith(("iana-servers.net",))
    assert data["dnssec_results"]["resolver"]["type"] == "demo-fixture"


@pytest.mark.asyncio
async def test_live_scan_uses_real_pipeline(client, monkeypatch):
    _fake_live_world(monkeypatch)
    r = await client.post("/api/scans", json={
        "domain": "testdomain.example", "consent": True,
        "options": {"zone_transfer": True, "dnssec": True},
    })
    assert r.status_code == 202
    assert r.json()["mode"] == "live"
    scan_id = r.json()["scan_id"]
    data = await _wait_done(client, scan_id)
    assert data["status"] == "done", data.get("error_message")
    assert data["scan_mode"] == "live"
    assert data["is_demo"] is False
    # Live results come from the (mocked-network) real pipeline
    assert data["ns_records"][0]["hostname"] == "ns1.testdomain.example"
    assert data["axfr_results"][0]["status"] == "refused"
    assert data["axfr_results"][0]["vulnerable"] is False
    assert data["dnssec_results"]["resolver"]["type"] == "recursive"


@pytest.mark.asyncio
async def test_live_failure_reports_error(client, monkeypatch):
    def boom(domain, resolver):
        raise RuntimeError("DNS resolver timed out resolving NS for testdomain.example.")

    async def async_boom(domain, resolver):
        raise RuntimeError("DNS resolver timed out resolving NS for testdomain.example.")

    monkeypatch.setattr(engine, "discover_nameservers", async_boom)
    r = await client.post("/api/scans", json={
        "domain": "testdomain.example", "consent": True,
        "options": {"zone_transfer": True, "dnssec": True},
    })
    scan_id = r.json()["scan_id"]
    data = await _wait_done(client, scan_id)
    assert data["status"] == "failed"
    assert "timed out" in data["error_message"]
    assert data["scan_mode"] == "live"


@pytest.mark.asyncio
async def test_live_scan_never_falls_back_to_fixtures(client, monkeypatch):
    """If the live pipeline fails, no demo data must be present."""
    async def async_boom(domain, resolver):
        raise ValueError("No NS records found for 'unresolvable.example'.")

    monkeypatch.setattr(engine, "discover_nameservers", async_boom)
    r = await client.post("/api/scans", json={
        "domain": "unresolvable.example", "consent": True,
    })
    scan_id = r.json()["scan_id"]
    data = await _wait_done(client, scan_id)
    assert data["status"] == "failed"
    assert data["ns_records"] is None
    assert data["findings"] is None
    assert data["score"] is None
