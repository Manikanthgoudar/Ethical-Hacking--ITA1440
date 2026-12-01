"""
NS Discovery Module
-------------------
Resolves NS records for a domain, then resolves A/AAAA addresses for each
nameserver and measures round-trip time.
"""
import asyncio
import time
from dataclasses import dataclass, field
from typing import List, Optional

import dns.resolver
import dns.exception


@dataclass
class NameserverInfo:
    hostname: str
    ipv4: List[str] = field(default_factory=list)
    ipv6: List[str] = field(default_factory=list)
    response_time_ms: Optional[float] = None
    reachable: bool = False
    error: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "hostname": self.hostname,
            "ipv4": self.ipv4,
            "ipv6": self.ipv6,
            "response_time_ms": self.response_time_ms,
            "reachable": self.reachable,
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


def _probe_nameserver(ns_host: str, resolver_ip: str) -> NameserverInfo:
    """Resolve A/AAAA for a nameserver and do a probe SOA query to measure RTT."""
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
        info.error = "Could not resolve IP address"
        return info

    # RTT probe: query SOA at the first IP
    probe_ip = info.ipv4[0] if info.ipv4 else info.ipv6[0]
    r_probe = _make_resolver(probe_ip)
    # We need the domain here — but we only have ns_host.
    # We'll try resolving the nameserver's own SOA for a lightweight probe.
    try:
        t0 = time.perf_counter()
        r_probe.resolve(ns_host, "SOA")
        info.response_time_ms = round((time.perf_counter() - t0) * 1000, 1)
        info.reachable = True
    except dns.exception.Timeout:
        info.error = "Probe timed out"
    except dns.resolver.NoAnswer:
        # NoAnswer still means the server responded
        info.response_time_ms = round((time.perf_counter() - t0) * 1000, 1)
        info.reachable = True
    except dns.resolver.NXDOMAIN:
        info.response_time_ms = round((time.perf_counter() - t0) * 1000, 1)
        info.reachable = True
    except Exception as exc:
        info.error = str(exc)

    return info


async def discover_nameservers(domain: str, resolver_ip: str) -> List[NameserverInfo]:
    """Async entry point: discover and probe all nameservers for *domain*."""
    loop = asyncio.get_event_loop()

    ns_hosts = await loop.run_in_executor(
        None, _resolve_ns_records, domain, resolver_ip
    )

    tasks = [
        loop.run_in_executor(None, _probe_nameserver, ns_host, resolver_ip)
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
