"""
NS Discovery Module
-------------------
Resolves NS records for a domain, then resolves A/AAAA addresses for each
nameserver and probes each nameserver *directly* (authoritative query, RD=0)
to measure responsiveness.

Key correctness rules (see audit brief §3):
- A DNS REFUSED/NOTAUTH response proves the server IS reachable (it answered).
- A timeout does not prove the server is offline (it may block UDP).
- Reachability is NEVER inferred from AXFR results.

Separate status fields are recorded:
  dns_resolved     - could the nameserver hostname be resolved to A/AAAA?
  responsive        - did the nameserver answer ANY DNS query (any rcode)?
  soa_status       - outcome of the direct SOA query (ok|refused|notauth|...)
  soa_status_label - human-readable status, e.g. "SOA query refused"
  tcp_connect      - outcome of a TCP/53 connection test
"""
import asyncio
import socket
import time
from dataclasses import dataclass, field
from typing import List, Optional

import dns.message
import dns.query
import dns.rcode
import dns.resolver
import dns.exception


SOA_STATUS_LABELS = {
    "ok": "SOA query answered",
    "refused": "SOA query refused (server responded)",
    "notauth": "Server not authoritative for zone (responded)",
    "nxdomain": "NXDOMAIN from server (responded)",
    "noerror_no_answer": "NOERROR, no answer (responded)",
    "timeout": "Connection timed out",
    "network_error": "Network error",
}


@dataclass
class NameserverInfo:
    hostname: str
    ipv4: List[str] = field(default_factory=list)
    ipv6: List[str] = field(default_factory=list)
    dns_resolved: bool = False
    responsive: bool = False
    soa_status: Optional[str] = None
    soa_status_label: Optional[str] = None
    tcp_connect: Optional[str] = None  # "open" | "closed" | "timeout" | None
    response_time_ms: Optional[float] = None
    # Legacy alias for responsive; kept for API compatibility.
    reachable: bool = False
    error: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "hostname": self.hostname,
            "ipv4": self.ipv4,
            "ipv6": self.ipv6,
            "dns_resolved": self.dns_resolved,
            "responsive": self.responsive,
            "soa_status": self.soa_status,
            "soa_status_label": self.soa_status_label,
            "tcp_connect": self.tcp_connect,
            "response_time_ms": self.response_time_ms,
            "reachable": self.responsive,
            "error": self.error,
        }


def _make_resolver(nameserver: str) -> dns.resolver.Resolver:
    r = dns.resolver.Resolver(configure=False)
    r.nameservers = [nameserver]
    r.timeout = 5.0
    r.lifetime = 8.0
    return r


def _resolve_ns_records(domain: str, resolver_ip: str) -> List[str]:
    r = _make_resolver(resolver_ip)
    try:
        answer = r.resolve(domain, "NS")
        return sorted([rdata.target.to_text().rstrip(".") for rdata in answer])
    except dns.resolver.NXDOMAIN:
        raise ValueError(f"Domain '{domain}' does not exist (NXDOMAIN).")
    except dns.resolver.NoAnswer:
        raise ValueError(f"No NS records found for '{domain}'.")
    except dns.exception.Timeout:
        raise ValueError(f"DNS resolver timed out resolving NS for '{domain}'.")
    except Exception as exc:
        raise ValueError(f"NS lookup failed: {exc}")


def _probe_authoritative(ip: str, domain: str) -> dict:
    """
    Send an SOA query for *domain* directly to *ip* with RD=0.
    ANY response (including REFUSED / NOTAUTH) proves responsiveness.
    Returns {responsive, soa_status, soa_status_label, response_time_ms, error}.
    """
    out = {
        "responsive": False,
        "soa_status": None,
        "soa_status_label": None,
        "response_time_ms": None,
        "error": None,
    }
    q = dns.message.make_query(domain, "SOA")
    q.flags &= ~dns.flags.RD  # authoritative query, no recursion desired

    try:
        t0 = time.perf_counter()
        resp = dns.query.udp(q, ip, timeout=5.0)
        out["response_time_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    except dns.exception.Timeout:
        # UDP timed out — try TCP before giving up (some servers block UDP)
        try:
            t0 = time.perf_counter()
            resp = dns.query.tcp(q, ip, timeout=5.0)
            out["response_time_ms"] = round((time.perf_counter() - t0) * 1000, 1)
            out["tcp_connect"] = "open"
        except dns.exception.Timeout:
            out["soa_status"] = "timeout"
            out["soa_status_label"] = SOA_STATUS_LABELS["timeout"]
            out["error"] = "No response to SOA query over UDP or TCP within timeout."
            return out
        except OSError as exc:
            out["soa_status"] = "network_error"
            out["soa_status_label"] = SOA_STATUS_LABELS["network_error"]
            out["error"] = f"Network error: {exc}"
            return out
    except OSError as exc:
        out["soa_status"] = "network_error"
        out["soa_status_label"] = SOA_STATUS_LABELS["network_error"]
        out["error"] = f"Network error: {exc}"
        return out

    # We got a DNS response — the server is responsive, whatever the rcode.
    out["responsive"] = True
    rcode = dns.rcode.to_text(resp.rcode())
    if resp.rcode() == dns.rcode.NOERROR:
        if resp.answer or resp.authority:
            out["soa_status"] = "ok"
            out["soa_status_label"] = SOA_STATUS_LABELS["ok"]
        else:
            out["soa_status"] = "noerror_no_answer"
            out["soa_status_label"] = SOA_STATUS_LABELS["noerror_no_answer"]
    elif resp.rcode() == dns.rcode.REFUSED:
        out["soa_status"] = "refused"
        out["soa_status_label"] = SOA_STATUS_LABELS["refused"]
    elif resp.rcode() == dns.rcode.NOTAUTH:
        out["soa_status"] = "notauth"
        out["soa_status_label"] = SOA_STATUS_LABELS["notauth"]
    elif resp.rcode() == dns.rcode.NXDOMAIN:
        out["soa_status"] = "nxdomain"
        out["soa_status_label"] = SOA_STATUS_LABELS["nxdomain"]
    else:
        out["soa_status"] = f"rcode_{rcode.lower()}"
        out["soa_status_label"] = f"Server responded with rcode {rcode}"
    return out


def _probe_tcp_connect(ip: str) -> str:
    """Test TCP/53 connectivity. Returns open|closed|timeout."""
    try:
        sock = socket.create_connection((ip, 53), timeout=4.0)
        sock.close()
        return "open"
    except socket.timeout:
        return "timeout"
    except (ConnectionRefusedError, OSError):
        return "closed"


def _probe_nameserver(ns_host: str, resolver_ip: str, domain: str) -> NameserverInfo:
    """Resolve A/AAAA for a nameserver and probe it directly for the domain's SOA."""
    info = NameserverInfo(hostname=ns_host)
    r_sys = _make_resolver(resolver_ip)

    # Resolve A
    try:
        ans = r_sys.resolve(ns_host, "A")
        info.ipv4 = [str(rdata) for rdata in ans]
    except Exception:
        pass

    # Resolve AAAA
    try:
        ans = r_sys.resolve(ns_host, "AAAA")
        info.ipv6 = [str(rdata) for rdata in ans]
    except Exception:
        pass

    all_ips = info.ipv4 + info.ipv6
    if not all_ips:
        info.dns_resolved = False
        info.error = "Could not resolve nameserver IP address"
        return info

    info.dns_resolved = True

    # Direct authoritative probe against each IP (first responsive wins).
    last_error = None
    for ip in all_ips:
        probe = _probe_authoritative(ip, domain)
        if probe["responsive"]:
            info.responsive = True
            info.reachable = True
            info.soa_status = probe["soa_status"]
            info.soa_status_label = probe["soa_status_label"]
            info.response_time_ms = probe["response_time_ms"]
            if probe.get("tcp_connect"):
                info.tcp_connect = probe["tcp_connect"]
            return info
        last_error = probe.get("error")

    # No IP answered a DNS query — record TCP connectivity as extra evidence.
    info.tcp_connect = _probe_tcp_connect(info.ipv4[0] if info.ipv4 else info.ipv6[0])
    info.error = last_error or "No DNS response from any nameserver address"
    return info


async def discover_nameservers(domain: str, resolver_ip: str) -> List[NameserverInfo]:
    """Async entry point: discover and probe all nameservers for *domain*."""
    loop = asyncio.get_event_loop()

    ns_hosts = await loop.run_in_executor(
        None, _resolve_ns_records, domain, resolver_ip
    )

    tasks = [
        loop.run_in_executor(None, _probe_nameserver, ns_host, resolver_ip, domain)
        for ns_host in ns_hosts
    ]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    nameservers: List[NameserverInfo] = []
    for ns_host, res in zip(ns_hosts, results):
        if isinstance(res, Exception):
            nameservers.append(
                NameserverInfo(hostname=ns_host, error=str(res))
            )
        else:
            nameservers.append(res)

    return nameservers
