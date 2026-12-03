"""
Demo / Mock Scan Data
---------------------
Fixture data for DEMO MODE ONLY. These results are produced without any
live DNS queries and are stored with scan_mode='demo' so the UI can label
them. The live pipeline (engine.run_scan) never touches this module.

Based on 'vulnerable.example' (fictional) and 'example.com' (safe fixture).
"""
from datetime import datetime, timezone


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def mock_scan_pipeline(domain: str, opts: dict) -> dict:
    """Return a complete demo scan result (fixture data, clearly marked)."""
    if domain == "vulnerable.example":
        return _vulnerable_example_fixture()
    return _example_com_fixture()


def _vulnerable_example_fixture() -> dict:
    ns_records = [
        {
            "hostname": "ns1.vulnerable.example",
            "ipv4": ["198.51.100.10"],
            "ipv6": [],
            "dns_resolved": True,
            "responsive": True,
            "soa_status": "ok",
            "soa_status_label": "SOA query answered",
            "tcp_connect": "open",
            "response_time_ms": 42.1,
            "reachable": True,
            "error": None,
        },
        {
            "hostname": "ns2.vulnerable.example",
            "ipv4": ["198.51.100.11"],
            "ipv6": [],
            "dns_resolved": True,
            "responsive": True,
            "soa_status": "ok",
            "soa_status_label": "SOA query answered",
            "tcp_connect": "open",
            "response_time_ms": 48.3,
            "reachable": True,
            "error": None,
        },
    ]
    axfr_results = [
        {
            "nameserver": "ns1.vulnerable.example",
            "ip": "198.51.100.10",
            "status": "success",
            "vulnerable": True,
            "record_count": 127,
            "record_preview": [
                "@\t3600\tSOA\tns1.vulnerable.example. hostmaster.vulnerable.example. 2024010101 3600 900 604800 300",
                "@\t3600\tNS\tns1.vulnerable.example.",
                "@\t3600\tNS\tns2.vulnerable.example.",
                "@\t3600\tA\t198.51.100.1",
                "www\t3600\tA\t198.51.100.1",
                "mail\t3600\tA\t198.51.100.5",
                "ftp\t3600\tA\t198.51.100.6",
                "dev\t3600\tA\t10.0.0.10",
                "staging\t3600\tA\t10.0.0.11",
                "vpn\t3600\tA\t198.51.100.20",
                "db\t3600\tA\t10.0.0.100",
                "admin\t3600\tA\t198.51.100.30",
                "api\t3600\tA\t198.51.100.1",
                "legacy\t3600\tA\t198.51.100.50",
                "test\t3600\tA\t10.0.0.200",
            ],
            "query_type": "AXFR",
            "transport": "TCP",
            "timestamp": _now(),
            "error_detail": None,
            "duration_ms": 312.4,
        },
        {
            "nameserver": "ns2.vulnerable.example",
            "ip": "198.51.100.11",
            "status": "refused",
            "vulnerable": False,
            "record_count": None,
            "record_preview": None,
            "query_type": "AXFR",
            "transport": "TCP",
            "timestamp": _now(),
            "error_detail": "Server explicitly refused the zone transfer (RCODE REFUSED).",
            "duration_ms": 51.2,
        },
    ]
    dnssec_results = {
        "validation_status": "bogus",
        "validation_status_label": "DNSSEC validation fails (bogus)",
        "validation_reason": "Expired RRSIG signature(s).",
        "enabled": True,
        "dnskey_present": True,
        "ds_present_at_parent": True,
        "ds_status": "present",
        "ds_error": None,
        "ds_matched_dnskey": True,
        "rrsig_present": True,
        "signature_valid": False,
        "nsec_nsec3_present": False,
        "nsec_type": None,
        "chain_of_trust": [
            {"level": "Root (.)", "signed": True, "status": "pass", "note": "Root zone is signed (KSK-2017, RFC 4035 §5.2 anchor)"},
            {"level": "TLD (EXAMPLE)", "signed": True, "status": "pass", "note": "DNSKEY records present for .example (signed TLD)"},
            {"level": "Domain (vulnerable.example)", "signed": True, "status": "fail",
             "note": "Chain broken: expired signatures"},
        ],
        "ksk_info": [
            {"algorithm": "RSASHA1", "algorithm_number": 5, "key_tag": 12345,
             "key_size_bits": 1024, "flags": 257, "type": "KSK", "record": "DNSKEY"},
        ],
        "zsk_info": [
            {"algorithm": "RSASHA1", "algorithm_number": 5, "key_tag": 12346,
             "key_size_bits": 512, "flags": 256, "type": "ZSK", "record": "DNSKEY"},
        ],
        "rrsig_expired": [
            {"key_tag": 12346, "expiration": "2024-01-01T00:00:00+00:00",
             "type_covered": "A", "algorithm": "RSASHA1", "algorithm_number": 5,
             "inception": "2023-01-01T00:00:00+00:00"},
        ],
        "rrsig_not_yet_valid": [],
        "algorithm_issues": [
            {"key_tag": 12345, "algorithm": "RSASHA1", "algorithm_number": 5, "record": "DNSKEY",
             "issue": "Deprecated algorithm — replace with RSASHA256, ECDSAP256SHA256 or ED25519 (RFC 8624)",
             "severity": "medium",
             "evidence": "DNSKEY key tag 12345, algorithm 5 (RSASHA1)"},
            {"key_tag": 12346, "algorithm": "RSASHA1", "algorithm_number": 5, "record": "DNSKEY",
             "issue": "Weak key size (512 bits < 1024 bits minimum)", "severity": "low",
             "evidence": "DNSKEY key tag 12346, 512-bit key"},
        ],
        "resolver": {"type": "demo-fixture", "ip": None, "validation": "Demo data — no live DNS queries were performed."},
        "ad_bit": False,
        "errors": [],
    }
    from .risk_scorer import score_results
    scoring = score_results(
        "vulnerable.example", ns_records, axfr_results, dnssec_results, True, True
    )
    return {
        "ns_records": ns_records,
        "axfr_results": axfr_results,
        "dnssec_results": dnssec_results,
        **scoring,
    }


def _example_com_fixture() -> dict:
    ns_records = [
        {"hostname": "a.iana-servers.net", "ipv4": ["199.43.135.53"], "ipv6": ["2001:500:8f::53"],
         "dns_resolved": True, "responsive": True, "soa_status": "ok",
         "soa_status_label": "SOA query answered", "tcp_connect": "open",
         "response_time_ms": 15.2, "reachable": True, "error": None},
        {"hostname": "b.iana-servers.net", "ipv4": ["199.43.133.53"], "ipv6": ["2001:500:8d::53"],
         "dns_resolved": True, "responsive": True, "soa_status": "ok",
         "soa_status_label": "SOA query answered", "tcp_connect": "open",
         "response_time_ms": 16.8, "reachable": True, "error": None},
    ]
    axfr_results = [
        {"nameserver": "a.iana-servers.net", "ip": "199.43.135.53",
         "status": "refused", "vulnerable": False, "record_count": None,
         "record_preview": None, "query_type": "AXFR", "transport": "TCP",
         "timestamp": _now(),
         "error_detail": "Server explicitly refused the zone transfer (RCODE REFUSED).",
         "duration_ms": 44.1},
        {"nameserver": "b.iana-servers.net", "ip": "199.43.133.53",
         "status": "refused", "vulnerable": False, "record_count": None,
         "record_preview": None, "query_type": "AXFR", "transport": "TCP",
         "timestamp": _now(),
         "error_detail": "Server explicitly refused the zone transfer (RCODE REFUSED).",
         "duration_ms": 46.7},
    ]
    dnssec_results = {
        "validation_status": "insecure",
        "validation_status_label": "Delegation is unsigned (no DNSSEC)",
        "validation_reason": "Neither DNSKEY nor DS records were found: the zone is not signed.",
        "enabled": False,
        "dnskey_present": False,
        "ds_present_at_parent": False,
        "ds_status": "missing",
        "ds_error": None,
        "ds_matched_dnskey": None,
        "rrsig_present": False,
        "signature_valid": None,
        "nsec_nsec3_present": False,
        "nsec_type": None,
        "chain_of_trust": [
            {"level": "Root (.)", "signed": True, "status": "pass", "note": "Root zone is signed (KSK-2017, RFC 4035 §5.2 anchor)"},
            {"level": "TLD (COM)", "signed": True, "status": "pass", "note": "DNSKEY records present for .com (signed TLD)"},
            {"level": "Domain (example.com)", "signed": False, "status": "warn", "note": "Zone not signed (no DNSKEY, no DS)"},
        ],
        "ksk_info": [],
        "zsk_info": [],
        "rrsig_expired": [],
        "rrsig_not_yet_valid": [],
        "signature_valid": None,
        "algorithm_issues": [],
        "resolver": {"type": "demo-fixture", "ip": None, "validation": "Demo data — no live DNS queries were performed."},
        "ad_bit": False,
        "errors": ["No DNSKEY records found for the domain (unsigned zone)."],
    }
    from .risk_scorer import score_results
    scoring = score_results("example.com", ns_records, axfr_results, dnssec_results, True, True)
    return {
        "ns_records": ns_records,
        "axfr_results": axfr_results,
        "dnssec_results": dnssec_results,
        **scoring,
    }
