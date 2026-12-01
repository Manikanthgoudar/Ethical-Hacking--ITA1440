"""
Zone Transfer (AXFR) Module
---------------------------
Attempts a DNS zone transfer against every nameserver IP. Flags any
server that allows the transfer as a Critical misconfiguration.

NOTE: Zone transfers (AXFR) are intentionally performed only against
nameservers the caller has authorised testing on. The caller must supply
explicit consent before this module is invoked (enforced by the API layer).
"""
import asyncio
import socket
import time
from dataclasses import dataclass, field
from typing import List, Optional

import dns.query
import dns.zone
import dns.exception
import dns.name


# Intentionally testable public zone (documented at digipinja.co.uk)
AXFR_TEST_HINT = "zonetransfer.me"


@dataclass
class AXFRResult:
    nameserver: str
    ip: str
    status: str          # "refused" | "timeout" | "vulnerable" | "error"
    record_count: Optional[int] = None
    record_preview: Optional[List[str]] = field(default=None)
    error_detail: Optional[str] = None
    duration_ms: Optional[float] = None

    def to_dict(self) -> dict:
        return {
            "nameserver": self.nameserver,
            "ip": self.ip,
            "status": self.status,
            "record_count": self.record_count,
            "record_preview": self.record_preview,
            "error_detail": self.error_detail,
            "duration_ms": self.duration_ms,
        }


def _attempt_axfr(
    domain: str, ip: str, ns_host: str, timeout: int, max_records: int
) -> AXFRResult:
    """Synchronous AXFR attempt against a single IP. Runs in a thread."""
    t0 = time.perf_counter()
    result = AXFRResult(nameserver=ns_host, ip=ip, status="error")

    try:
        zone = dns.zone.from_xfr(
            dns.query.xfr(ip, domain, timeout=timeout, lifetime=timeout + 2)
        )
        elapsed = round((time.perf_counter() - t0) * 1000, 1)
        result.status = "vulnerable"
        result.duration_ms = elapsed

        # Collect record names; cap at max_records for storage
        names = sorted(zone.nodes.keys())
        result.record_count = len(names)
        preview_lines: List[str] = []
        for name in names[: max_records]:
            node = zone.nodes[name]
            for rdataset in node.rdatasets:
                for rdata in rdataset:
                    preview_lines.append(
                        f"{name.to_text()}\t{rdataset.ttl}\t"
                        f"{dns.rdatatype.to_text(rdataset.rdtype)}\t{rdata.to_text()}"
                    )
            if len(preview_lines) >= max_records:
                break
        result.record_preview = preview_lines[:max_records]

    except dns.exception.FormError:
        # Server sent a REFUSED or malformed response
        elapsed = round((time.perf_counter() - t0) * 1000, 1)
        result.status = "refused"
        result.duration_ms = elapsed
    except (dns.query.TransferError, Exception) as exc:
        elapsed = round((time.perf_counter() - t0) * 1000, 1)
        msg = str(exc).lower()
        if "timed out" in msg or "timeout" in msg or "time" in msg:
            result.status = "timeout"
        elif "refused" in msg or "rcode" in msg:
            result.status = "refused"
        else:
            result.status = "error"
            result.error_detail = str(exc)
        result.duration_ms = elapsed

    return result


async def test_zone_transfers(
    domain: str,
    nameservers: list,  # List[NameserverInfo]
    timeout: int = 8,
    concurrency: int = 5,
    max_records: int = 50,
) -> List[AXFRResult]:
    """Test all reachable nameserver IPs for zone transfer exposure."""
    loop = asyncio.get_event_loop()
    sem = asyncio.Semaphore(concurrency)

    async def _bounded(ip: str, ns_host: str) -> AXFRResult:
        async with sem:
            return await loop.run_in_executor(
                None, _attempt_axfr, domain, ip, ns_host, timeout, max_records
            )

    tasks = []
    for ns in nameservers:
        for ip in (ns.ipv4 or []) + (ns.ipv6 or []):
            tasks.append(_bounded(ip, ns.hostname))

    if not tasks:
        return []

    results = await asyncio.gather(*tasks, return_exceptions=True)
    output: List[AXFRResult] = []
    for res in results:
        if isinstance(res, Exception):
            output.append(
                AXFRResult(nameserver="unknown", ip="unknown", status="error",
                           error_detail=str(res))
            )
        else:
            output.append(res)

    return output
