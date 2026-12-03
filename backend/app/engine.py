"""
DNS Audit Engine
----------------
Coordinates the 5-stage pipeline and emits SSE progress events.

Mode handling:
- DEMO_DOMAINS run entirely from fixtures (mock_scan) and are stored with
  scan_mode='demo' so they can never be confused with genuine live audits.
- Live scans perform real DNS queries (ns_discovery, zone_transfer,
  dnssec_check). A failure of NS discovery is fatal (nothing can be
  audited). Failures of later stages are recorded as errors and the scan
  completes with partial results — the frontend shows the actual error.
"""
import asyncio
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional

from .config import settings
from . import storage
from .modules.ns_discovery import discover_nameservers
from .modules.zone_transfer import test_zone_transfers
from .modules.dnssec_check import run_dnssec_checks
from .modules.risk_scorer import score_results
from .modules.mock_scan import mock_scan_pipeline

# In-memory event queues (scan_id → list of asyncio.Queue)
_event_queues: Dict[str, List[asyncio.Queue]] = {}

DEMO_DOMAINS = {"vulnerable.example", "example.com"}


def subscribe(scan_id: str) -> asyncio.Queue:
    q: asyncio.Queue = asyncio.Queue(maxsize=200)
    _event_queues.setdefault(scan_id, []).append(q)
    return q


def unsubscribe(scan_id: str, q: asyncio.Queue) -> None:
    if scan_id in _event_queues:
        try:
            _event_queues[scan_id].remove(q)
        except ValueError:
            pass
        if not _event_queues[scan_id]:
            del _event_queues[scan_id]


def _emit(scan_id: str, event: dict) -> None:
    for q in list(_event_queues.get(scan_id, [])):
        try:
            q.put_nowait(event)
        except asyncio.QueueFull:
            pass


def _ts() -> str:
    return datetime.now(timezone.utc).isoformat()


STAGE_LABELS = {
    "ns_discovery": "NS Discovery",
    "zone_transfer": "Zone Transfer (AXFR)",
    "dnssec_validation": "DNSSEC Validation",
    "risk_scoring": "Risk Scoring",
    "reporting": "Report Generation",
}


def _emit_stage(scan_id: str, stage_id: str, status: str, error: str = None):
    event = {
        "type": "stage_update",
        "stage": stage_id,
        "label": STAGE_LABELS.get(stage_id, stage_id),
        "status": status,
        "ts": _ts(),
    }
    if error:
        event["error"] = error
    _emit(scan_id, event)


def _emit_log(scan_id: str, message: str, severity: str = "info"):
    _emit(scan_id, {"type": "log", "message": message, "severity": severity, "ts": _ts()})


async def _run_demo(scan_id: str, domain: str, opts: dict) -> dict:
    for stage_id in STAGE_LABELS:
        _emit_stage(scan_id, stage_id, "running")
        await asyncio.sleep(0.4)
        _emit_stage(scan_id, stage_id, "done")
    return mock_scan_pipeline(domain, opts)


async def run_scan(scan_id: str) -> None:
    t0 = time.perf_counter()
    scan = await storage.get_scan(scan_id)
    if not scan:
        return

    domain = scan.domain
    opts = {"zone_transfer": scan.opt_zone_transfer, "dnssec": scan.opt_dnssec}
    is_demo = domain in DEMO_DOMAINS

    if is_demo:
        await storage.update_scan(scan_id, scan_mode="demo")

    await storage.update_scan(scan_id, status="running")
    _emit(scan_id, {
        "type": "scan_started",
        "domain": domain,
        "mode": "demo" if is_demo else "live",
        "ts": _ts(),
    })
    if is_demo:
        _emit_log(scan_id, "DEMO MODE — using predefined fixture data, no live DNS queries.", "warning")

    ns_dicts = []
    axfr_dicts = []
    dnssec_dict: Optional[dict] = None
    scoring = {}
    partial_errors: List[str] = []

    if is_demo:
        # ---------- Demo mode: fixtures only, stored for display ----------
        result = await _run_demo(scan_id, domain, opts)
        ns_dicts = result["ns_records"]
        axfr_dicts = result["axfr_results"]
        dnssec_dict = result["dnssec_results"]
        await storage.update_scan(
            scan_id,
            ns_records=ns_dicts,
            axfr_results=axfr_dicts,
            dnssec_results=dnssec_dict,
        )
    else:
        # ---------- Live mode: real DNS queries ----------
        # Stage 1: NS Discovery (fatal on failure)
        _emit_stage(scan_id, "ns_discovery", "running")
        try:
            nameservers = await discover_nameservers(domain, settings.dns_resolver)
            ns_dicts = [ns.to_dict() for ns in nameservers]
            for ns in ns_dicts:
                status = ns.get("soa_status_label") or "unresponsive"
                _emit_log(
                    scan_id,
                    f"NS {ns['hostname']} "
                    f"[{', '.join((ns.get('ipv4') or []) + (ns.get('ipv6') or [])) or 'unresolved'}] "
                    f"— {status}"
                    + (f" ({ns.get('response_time_ms')} ms)" if ns.get("response_time_ms") else ""),
                )
            _emit_log(scan_id, f"Discovered {len(ns_dicts)} nameserver(s) for {domain}.")
            await storage.update_scan(scan_id, ns_records=ns_dicts)
            _emit_stage(scan_id, "ns_discovery", "done")
        except Exception as exc:
            _emit_stage(scan_id, "ns_discovery", "failed", str(exc))
            duration = round(time.perf_counter() - t0, 1)
            await storage.update_scan(
                scan_id, status="failed",
                error_message=str(exc),
                finished_at=datetime.now(timezone.utc),
                duration_seconds=duration,
            )
            _emit(scan_id, {"type": "scan_failed", "error": str(exc), "ts": _ts()})
            return

        # Stage 2: Zone Transfer (non-fatal; partial results allowed)
        if opts["zone_transfer"]:
            _emit_stage(scan_id, "zone_transfer", "running")
            try:
                axfr_results = await test_zone_transfers(
                    domain, nameservers,
                    timeout=settings.axfr_timeout,
                    concurrency=settings.scan_concurrency,
                    max_records=settings.max_zone_records_stored,
                )
                axfr_dicts = [r.to_dict() for r in axfr_results]
                for a in axfr_dicts:
                    if a["vulnerable"]:
                        _emit_log(
                            scan_id,
                            f"⚠ AXFR ALLOWED on {a['nameserver']} ({a['ip']}) — "
                            f"{a.get('record_count', '?')} records transferred",
                            "critical",
                        )
                    else:
                        _emit_log(
                            scan_id,
                            f"AXFR {a['status']} on {a['nameserver']} ({a['ip']})"
                            + (f": {a['error_detail']}" if a.get("error_detail") else ""),
                        )
                await storage.update_scan(scan_id, axfr_results=axfr_dicts)
                _emit_stage(scan_id, "zone_transfer", "done")
            except Exception as exc:
                _emit_stage(scan_id, "zone_transfer", "failed", str(exc))
                _emit_log(scan_id, f"Zone transfer stage failed: {exc}", "critical")
                partial_errors.append(f"zone_transfer: {exc}")
        else:
            _emit_stage(scan_id, "zone_transfer", "done")

        # Stage 3: DNSSEC (non-fatal; partial results allowed)
        if opts["dnssec"]:
            _emit_stage(scan_id, "dnssec_validation", "running")
            try:
                dnssec_result = await run_dnssec_checks(domain, settings.dns_resolver)
                dnssec_dict = dnssec_result.to_dict()
                _emit_log(
                    scan_id,
                    f"DNSSEC validation status: {dnssec_dict['validation_status']} "
                    f"({dnssec_dict['validation_status_label']}). "
                    f"Resolver: {settings.dns_resolver} (recursive).",
                )
                await storage.update_scan(scan_id, dnssec_results=dnssec_dict)
                _emit_stage(scan_id, "dnssec_validation", "done")
            except Exception as exc:
                _emit_stage(scan_id, "dnssec_validation", "failed", str(exc))
                _emit_log(scan_id, f"DNSSEC stage failed: {exc}", "critical")
                partial_errors.append(f"dnssec: {exc}")
        else:
            _emit_stage(scan_id, "dnssec_validation", "done")

    # ---------- Stage 4: Risk Scoring ----------
    _emit_stage(scan_id, "risk_scoring", "running")
    try:
        scoring = await asyncio.to_thread(
            score_results,
            domain, ns_dicts, axfr_dicts, dnssec_dict,
            opts["zone_transfer"], opts["dnssec"],
        )
        await storage.update_scan(
            scan_id,
            findings=scoring["findings"],
            score=scoring["score"],
            grade=scoring["grade"],
        )
        _emit_log(scan_id, f"Score: {scoring['score']}/100 (Grade {scoring['grade']}).")
        _emit_stage(scan_id, "risk_scoring", "done")
    except Exception as exc:
        _emit_stage(scan_id, "risk_scoring", "failed", str(exc))
        duration = round(time.perf_counter() - t0, 1)
        await storage.update_scan(
            scan_id, status="failed",
            error_message=str(exc),
            finished_at=datetime.now(timezone.utc),
            duration_seconds=duration,
        )
        _emit(scan_id, {"type": "scan_failed", "error": str(exc), "ts": _ts()})
        return

    # ---------- Stage 5: Reporting ----------
    _emit_stage(scan_id, "reporting", "running")
    # Monotonic execution duration, stored at the same instant as finished_at.
    duration = round(time.perf_counter() - t0, 1)
    finished = datetime.now(timezone.utc)
    if partial_errors:
        await storage.update_scan(
            scan_id,
            status="done",
            finished_at=finished,
            duration_seconds=duration,
            error_message="Scan completed with partial results: " + "; ".join(partial_errors),
        )
    else:
        await storage.update_scan(
            scan_id, status="done",
            finished_at=finished,
            duration_seconds=duration,
        )
    _emit_stage(scan_id, "reporting", "done")
    _emit(scan_id, {
        "type": "scan_complete",
        "scan_id": scan_id,
        "mode": "demo" if is_demo else "live",
        "score": scoring.get("score"),
        "grade": scoring.get("grade"),
        "partial": bool(partial_errors),
        "ts": _ts(),
    })
