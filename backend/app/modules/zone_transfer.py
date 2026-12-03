"""
Zone Transfer (AXFR) Module
---------------------------
Attempts a DNS zone transfer (AXFR, TCP, RFC 5936) against every discovered
nameserver IP, and classifies the outcome precisely:

    success          - a complete zone transfer was retrieved (VULNERABLE)
    refused          - the server explicitly refused the transfer (SECURE)
    timeout          - no response within the configured timeout
    network_error    - connection or network failure
    invalid_response - a response arrived but was not a valid XFR stream

Only `success` (with a validated zone) marks the nameserver as vulnerable.
Timeouts and network errors are NEVER treated as confirmed vulnerabilities.

NOTE: Zone transfers are intentionally performed only against nameservers
the caller has authorised testing on (enforced by the API consent layer).
"""
import asyncio
import datetime
import socket
import time
from dataclasses import dataclass, field
from typing import List, Optional

import dns.query
import dns.zone
import dns.exception
import dns.rcode
import dns.rdatatype


@dataclass
class AXFRResult:
    nameserver: str
    ip: str
    status: str          # success|refused|timeout|network_error|invalid_response
    vulnerable: bool = False
    record_count: Optional[int] = None
    record_preview: Optional[List[str]] = field(default=None)
    query_type: str = "AXFR"
    transport: str = "TCP"
    timestamp: Optional[str] = None
    error_detail: Optional[str] = None
    duration_ms: Optional[float] = None

    def to_dict(self) -> dict:
        return {
            "nameserver": self.nameserver,
            "ip": self.ip,
            "status": self.status,
            "vulnerable": self.vulnerable,
            "record_count": self.record_count,
            "record_preview": self.record_preview,
            "query_type": self.query_type,
            "transport": self.transport,
            "timestamp": self.timestamp,
            "error_detail": self.error_detail,
            "duration_ms": self.duration_ms,
        }


def _collect_zone_records(zone: dns.zone.Zone, max_records: int) -> tuple:
    """Return (total_record_count, preview_lines) from an actual transferred zone."""
    total = 0
    preview_lines: List[str] = []
    for name, node in sorted(zone.nodes.items()):
        for rdataset in node.rdatasets:
            for rdata in rdataset:
                total += 1
                if len(preview_lines) < max_records:
                    preview_lines.append(
                        f"{name.to_text()}\t{rdataset.ttl}\t"
                        f"{dns.rdatatype.to_text(rdataset.rdtype)}\t{rdata.to_text()}"
                    )
    return total, preview_lines


def _attempt_axfr(
    domain: str, ip: str, ns_host: str, timeout: int, max_records: int
) -> AXFRResult:
    """Synchronous AXFR attempt against a single IP. Runs in a thread."""
    t0 = time.perf_counter()
    result = AXFRResult(
        nameserver=ns_host, ip=ip, status="network_error",
        timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
    )

    captured_messages: List[dns.message.Message] = []

    def _capture(msg):
        captured_messages.append(msg)
        return msg

    try:
        # dns.query.xfr uses TCP by default (AXFR requires TCP).
        xfr_gen = dns.query.xfr(
            ip, domain, timeout=timeout, lifetime=timeout + 2,
        )
        zone = dns.zone.from_xfr(xfr_gen)
        elapsed = round((time.perf_counter() - t0) * 1000, 1)
        result.duration_ms = elapsed

        # Validate that this is a completed zone transfer:
        # the zone must have a SOA record at the apex.
        soa = zone.get_rdataset("@", "SOA")
        if soa is None:
            result.status = "invalid_response"
            result.error_detail = "XFR stream accepted but zone has no SOA at apex — incomplete transfer."
            return result

        result.status = "success"
        result.vulnerable = True
        total, preview = _collect_zone_records(zone, max_records)
        result.record_count = total
        result.record_preview = preview

    except dns.query.TransferError as exc:
        elapsed = round((time.perf_counter() - t0) * 1000, 1)
        result.duration_ms = elapsed
        rcode_text = dns.rcode.to_text(getattr(exc, "rcode", None) or 0)
        if getattr(exc, "rcode", 0) == dns.rcode.REFUSED:
            result.status = "refused"
            result.error_detail = "Server explicitly refused the zone transfer (RCODE REFUSED)."
        else:
            result.status = "invalid_response"
            result.error_detail = f"Server responded with error rcode {rcode_text}."
    except dns.exception.Timeout:
        elapsed = round((time.perf_counter() - t0) * 1000, 1)
        result.duration_ms = elapsed
        result.status = "timeout"
        result.error_detail = f"No response within {timeout}s timeout."
    except (ConnectionRefusedError, ConnectionResetError) as exc:
        elapsed = round((time.perf_counter() - t0) * 1000, 1)
        result.duration_ms = elapsed
        result.status = "network_error"
        result.error_detail = f"Connection refused: {exc}"
    except socket.gaierror as exc:
        elapsed = round((time.perf_counter() - t0) * 1000, 1)
        result.duration_ms = elapsed
        result.status = "network_error"
        result.error_detail = f"Address resolution failure: {exc}"
    except dns.exception.FormError as exc:
        elapsed = round((time.perf_counter() - t0) * 1000, 1)
        result.duration_ms = elapsed
        result.status = "invalid_response"
        result.error_detail = f"Malformed XFR response: {exc}"
    except OSError as exc:
        elapsed = round((time.perf_counter() - t0) * 1000, 1)
        result.duration_ms = elapsed
        result.status = "network_error"
        result.error_detail = f"Network error: {exc}"

    return result


async def test_zone_transfers(
    domain: str,
    nameservers: list,  # List[NameserverInfo]
    timeout: int = 8,
    concurrency: int = 5,
    max_records: int = 50,
) -> List[AXFRResult]:
    """Test all resolvable nameserver IPs for zone transfer exposure."""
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
                AXFRResult(
                    nameserver="unknown", ip="unknown", status="network_error",
                    error_detail=str(res),
                    timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                )
            )
        else:
            output.append(res)

    return output
