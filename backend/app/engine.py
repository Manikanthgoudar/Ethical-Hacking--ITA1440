"""
DNS Audit Engine
----------------
Coordinates the 5-stage pipeline and emits SSE progress events.
"""
import asyncio
import time
import json
from datetime import datetime
from typing import Dict, List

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
    return datetime.utcnow().isoformat() + "Z"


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

    await storage.update_scan(scan_id, status="running")
    _emit(scan_id, {"type": "scan_started", "domain": domain, "ts": _ts()})

    ns_dicts = []
    axfr_dicts = []
    dnssec_dict = None
    scoring = {}

    try:
        if domain in DEMO_DOMAINS:
            # ---------- Demo mode ----------
            result = await _run_demo(scan_id, domain, opts)
            ns_dicts = result["ns_records"]
            axfr_dicts = result["axfr_results"]
            dnssec_dict = result["dnssec_results"]
            scoring = {"score": result["score"], "grade": result["grade"], "findings": result["findings"]}
        else:
            # ---------- Stage 1: NS Discovery ----------
            _emit_stage(scan_id, "ns_discovery", "running")
            try:
                nameservers = await discover_nameservers(domain, settings.dns_resolver)
                ns_dicts = [ns.to_dict() for ns in nameservers]
                _emit_log(scan_id, f"Discovered {len(ns_dicts)} nameserver(s) for {domain}.")
                await storage.update_scan(scan_id, ns_records=ns_dicts)
                _emit_stage(scan_id, "ns_discovery", "done")
            except Exception as exc:
                _emit_stage(scan_id, "ns_discovery", "failed", str(exc))
                raise

            # ---------- Stage 2: Zone Transfer ----------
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
                        sev = "critical" if a["status"] == "vulnerable" else "info"
                        msg = (
                            f"⚠ AXFR ALLOWED on {a['nameserver']} ({a['ip']}) — {a.get('record_count','?')} records"
                            if a["status"] == "vulnerable"
                            else f"AXFR {a['status']} on {a['nameserver']} ({a['ip']})"
                        )
                        _emit_log(scan_id, msg, sev)
                    await storage.update_scan(scan_id, axfr_results=axfr_dicts)
                    _emit_stage(scan_id, "zone_transfer", "done")
                except Exception as exc:
                    _emit_stage(scan_id, "zone_transfer", "failed", str(exc))
                    raise
            else:
                _emit_stage(scan_id, "zone_transfer", "done")

            # ---------- Stage 3: DNSSEC ----------
            if opts["dnssec"]:
                _emit_stage(scan_id, "dnssec_validation", "running")
                try:
                    dnssec_result = await run_dnssec_checks(domain, settings.dns_resolver)
                    dnssec_dict = dnssec_result.to_dict()
                    enabled_str = "enabled" if dnssec_dict["enabled"] else "not enabled"
                    _emit_log(scan_id, f"DNSSEC is {enabled_str} for {domain}.")
                    await storage.update_scan(scan_id, dnssec_results=dnssec_dict)
                    _emit_stage(scan_id, "dnssec_validation", "done")
                except Exception as exc:
                    _emit_stage(scan_id, "dnssec_validation", "failed", str(exc))
                    raise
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
            raise

        # ---------- Stage 5: Reporting ----------
        _emit_stage(scan_id, "reporting", "running")
        duration = round(time.perf_counter() - t0, 1)
        await storage.update_scan(
            scan_id, status="done",
            finished_at=datetime.utcnow(),
            duration_seconds=duration,
        )
        _emit_stage(scan_id, "reporting", "done")
        _emit(scan_id, {
            "type": "scan_complete",
            "scan_id": scan_id,
            "score": scoring.get("score"),
            "grade": scoring.get("grade"),
            "ts": _ts(),
        })

    except Exception as exc:
        duration = round(time.perf_counter() - t0, 1)
        await storage.update_scan(
            scan_id, status="failed",
            error_message=str(exc),
            finished_at=datetime.utcnow(),
            duration_seconds=duration,
        )
        _emit(scan_id, {"type": "scan_failed", "error": str(exc), "ts": _ts()})
