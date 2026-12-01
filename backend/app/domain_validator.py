"""
Domain validation and SSRF-prevention utilities.
Rejects IPs, localhost, RFC1918 ranges, link-local and malformed names.
"""
import ipaddress
import re
from typing import Tuple
from urllib.parse import urlparse


# Regex for valid domain label (per RFC 1123)
_LABEL_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")

# Private / special IP ranges to block SSRF
_BLOCKED_RANGES = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),  # link-local
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]


def sanitise(raw: str) -> str:
    """Strip protocol prefix, trailing slashes and paths from raw input."""
    s = raw.strip().lower()
    # Strip scheme
    if "://" in s:
        parsed = urlparse(s if "://" in s else f"https://{s}")
        s = parsed.netloc or parsed.path
    # Strip path, query, fragment
    s = s.split("/")[0].split("?")[0].split("#")[0]
    # Strip port
    if ":" in s and not s.startswith("["):
        s = s.rsplit(":", 1)[0]
    return s


def validate(domain: str) -> Tuple[bool, str]:
    """
    Returns (True, cleaned_domain) or (False, error_message).
    """
    cleaned = sanitise(domain)

    if not cleaned:
        return False, "Domain cannot be empty."

    # Reject bare IPs
    try:
        addr = ipaddress.ip_address(cleaned)
        return False, "IP addresses are not accepted — enter a domain name."
    except ValueError:
        pass

    # Validate labels
    labels = cleaned.rstrip(".").split(".")
    if len(labels) < 2:
        return False, "Domain must include at least one label and a TLD (e.g. example.com)."

    for label in labels:
        if not _LABEL_RE.match(label):
            return False, f"Invalid domain label: '{label}'."

    if len(cleaned) > 253:
        return False, "Domain name exceeds maximum length (253 chars)."

    # Block internal targets
    import socket
    try:
        for _, _, _, _, sockaddr in socket.getaddrinfo(cleaned, None):
            ip = sockaddr[0]
            addr = ipaddress.ip_address(ip)
            for blocked in _BLOCKED_RANGES:
                if addr in blocked:
                    return False, f"Scanning internal/private address ranges is not permitted ({ip})."
    except socket.gaierror:
        pass  # Domain not resolvable yet — that's okay at validation time

    return True, cleaned
