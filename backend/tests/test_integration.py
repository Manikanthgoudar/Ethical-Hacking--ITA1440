"""
Integration test: full scan flow using demo domains (no live DNS).
Runs with function-scope to avoid event-loop fixture mismatch.
"""
import asyncio
import pytest
from httpx import AsyncClient, ASGITransport

from app.api import app
from app import storage


@pytest.fixture()
async def client():
    await storage.init_db()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


@pytest.mark.asyncio
async def test_health(client):
    r = await client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


@pytest.mark.asyncio
async def test_create_scan_requires_consent(client):
    r = await client.post("/api/scans", json={"domain": "example.com", "consent": False})
    assert r.status_code == 422


@pytest.mark.asyncio
async def test_create_scan_rejects_ip(client):
    r = await client.post("/api/scans", json={"domain": "192.168.1.1", "consent": True})
    assert r.status_code == 422


@pytest.mark.asyncio
async def test_full_demo_scan_flow(client):
    # Submit demo scan
    r = await client.post(
        "/api/scans",
        json={
            "domain": "vulnerable.example",
            "consent": True,
            "options": {"zone_transfer": True, "dnssec": True},
        },
    )
    assert r.status_code == 202
    scan_id = r.json()["scan_id"]
    assert scan_id

    # Wait for scan to complete (demo mode takes ~2s)
    for _ in range(40):
        await asyncio.sleep(0.3)
        status_r = await client.get(f"/api/scans/{scan_id}")
        if status_r.status_code == 200:
            data = status_r.json()
            if data["status"] in ("done", "failed"):
                break

    result = (await client.get(f"/api/scans/{scan_id}")).json()
    assert result["status"] == "done", f"Scan status: {result.get('status')}, error: {result.get('error_message')}"
    assert result["score"] is not None
    assert result["grade"] in list("ABCDF")
    assert isinstance(result["findings"], list)
    assert len(result["findings"]) > 0

    # Critical finding for open AXFR must be present
    sevs = [f["severity"] for f in result["findings"]]
    assert "critical" in sevs

    # History
    history = (await client.get("/api/scans")).json()
    assert history["total"] >= 1
    ids = [s["id"] for s in history["items"]]
    assert scan_id in ids

    # JSON report
    report_r = await client.get(f"/api/scans/{scan_id}/report.json")
    assert report_r.status_code == 200
    report = report_r.json()
    assert report["domain"] == "vulnerable.example"
    assert report["schema_version"] == "1.1"
    assert report["is_demo"] is True
    assert report["scan_mode"] == "demo"
    assert len(report["findings"]) > 0

    # Demo scans must be flagged in the scan record itself
    assert result["scan_mode"] == "demo"
    assert result["is_demo"] is True

    # PDF report
    pdf_r = await client.get(f"/api/scans/{scan_id}/report.pdf")
    assert pdf_r.status_code == 200
    assert pdf_r.headers["content-type"] == "application/pdf"
    assert pdf_r.content[:4] == b"%PDF"

    # Delete scan
    del_r = await client.delete(f"/api/scans/{scan_id}")
    assert del_r.status_code == 204

    # Confirm deleted
    gone_r = await client.get(f"/api/scans/{scan_id}")
    assert gone_r.status_code == 404
