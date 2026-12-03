"""
FastAPI Application
-------------------
Exposes the DNS audit engine as a REST API with Server-Sent Events (SSE)
for real-time progress, PDF/JSON report generation, and scan history.
"""
import asyncio
import json
import traceback
from datetime import datetime, timezone
from typing import Optional

from fastapi import FastAPI, HTTPException, Request, BackgroundTasks, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse, JSONResponse, Response
from pydantic import BaseModel, field_validator

from .config import settings
from . import storage, engine
from .domain_validator import validate
from .modules.report import generate_pdf, generate_json


app = FastAPI(
    title="DNSGuard – DNS Security Auditor",
    version="1.0.0",
    description="Automated DNS Security Audit API",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ----- Rate limiting (simple in-memory per IP) -----
from collections import defaultdict
import time as _time

_rate_data: dict = defaultdict(list)
_RATE_MAX = 10        # max scans
_RATE_WINDOW = 60     # per 60 seconds


def _check_rate_limit(ip: str) -> None:
    now = _time.time()
    hits = [t for t in _rate_data[ip] if now - t < _RATE_WINDOW]
    if len(hits) >= _RATE_MAX:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded: max {_RATE_MAX} scans per {_RATE_WINDOW}s per IP.",
        )
    hits.append(now)
    _rate_data[ip] = hits


# ----- Models -----
class ScanRequest(BaseModel):
    domain: str
    consent: bool
    options: Optional[dict] = {}

    @field_validator("domain")
    @classmethod
    def _validate_domain(cls, v: str) -> str:
        ok, result = validate(v)
        if not ok:
            raise ValueError(result)
        return result

    @field_validator("consent")
    @classmethod
    def _require_consent(cls, v: bool) -> bool:
        if not v:
            raise ValueError("You must confirm authorisation to scan this domain.")
        return v


# ----- Startup / shutdown -----
@app.on_event("startup")
async def startup():
    await storage.init_db()


# ----- Health -----
@app.get("/api/health")
async def health():
    return {"status": "ok", "version": "1.0.0", "ts": datetime.now(timezone.utc).isoformat()}


# ----- Start scan -----
@app.post("/api/scans", status_code=202)
async def create_scan(req: ScanRequest, request: Request, bg: BackgroundTasks):
    ip = request.client.host if request.client else "0.0.0.0"
    _check_rate_limit(ip)

    mode = "demo" if req.domain in engine.DEMO_DOMAINS else "live"
    scan_id = await storage.create_scan(
        domain=req.domain,
        opt_zone_transfer=req.options.get("zone_transfer", True),
        opt_dnssec=req.options.get("dnssec", True),
        consent_given=req.consent,
        requester_ip=ip,
        scan_mode=mode,
    )
    bg.add_task(engine.run_scan, scan_id)
    return {"scan_id": scan_id, "domain": req.domain, "mode": mode}


# ----- SSE progress stream -----
@app.get("/api/scans/{scan_id}/events")
async def scan_events(scan_id: str, request: Request):
    scan = await storage.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")

    queue = engine.subscribe(scan_id)

    async def event_stream():
        try:
            # Replay final state if scan already done
            if scan.status in ("done", "failed"):
                data = json.dumps(scan.to_full(), default=str)
                yield f"event: scan_state\ndata: {data}\n\n"
                return

            while True:
                if await request.is_disconnected():
                    break
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=30.0)
                    yield f"data: {json.dumps(event, default=str)}\n\n"
                    if event.get("type") in ("scan_complete", "scan_failed"):
                        break
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            engine.unsubscribe(scan_id, queue)

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


# ----- Get scan result -----
@app.get("/api/scans/{scan_id}")
async def get_scan(scan_id: str):
    scan = await storage.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return scan.to_full()


# ----- Scan history -----
@app.get("/api/scans")
async def list_scans(
    domain: Optional[str] = Query(None),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    scans = await storage.list_scans(domain=domain, limit=limit, offset=offset)
    total = await storage.count_scans(domain=domain)
    return {
        "total": total,
        "offset": offset,
        "limit": limit,
        "items": [s.to_summary() for s in scans],
    }


# ----- Delete scan -----
@app.delete("/api/scans/{scan_id}", status_code=204)
async def delete_scan(scan_id: str):
    deleted = await storage.delete_scan(scan_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Scan not found.")


# ----- PDF report -----
@app.get("/api/scans/{scan_id}/report.pdf")
async def get_pdf_report(scan_id: str):
    scan = await storage.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    if scan.status != "done":
        raise HTTPException(status_code=400, detail="Scan is not complete yet.")

    loop = asyncio.get_event_loop()
    pdf_bytes = await loop.run_in_executor(None, generate_pdf, scan.to_full())

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="dnsguard-{scan.domain}-{scan_id[:8]}.pdf"',
        },
    )


# ----- JSON report -----
@app.get("/api/scans/{scan_id}/report.json")
async def get_json_report(scan_id: str):
    scan = await storage.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    if scan.status != "done":
        raise HTTPException(status_code=400, detail="Scan is not complete yet.")

    report = generate_json(scan.to_full())
    return JSONResponse(
        content=report,
        headers={
            "Content-Disposition": f'attachment; filename="dnsguard-{scan.domain}-{scan_id[:8]}.json"',
        },
    )


# ----- Error handlers -----
@app.exception_handler(Exception)
async def generic_error_handler(request: Request, exc: Exception):
    traceback.print_exc()
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error."},
    )
