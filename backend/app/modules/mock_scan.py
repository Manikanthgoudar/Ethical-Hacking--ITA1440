"""
Demo / Mock Scan Data
---------------------
Provides realistic fixture data for demonstration without hitting live DNS.
Based on 'vulnerable.example' (fictional) and 'example.com' (safe read-only fixture).

NOTE: zonetransfer.me is a real, intentionally public AXFR test domain
maintained by DigiNinja (rob@digininja.org). We reference it in the UI hints
but do NOT scan it automatically — users must enter it manually.
"""
from datetime import datetime, timezone


def mock_scan_pipeline(domain: str, opts: dict) -> dict:
    """Return a complete fake scan result for demo purposes."""
    if domain == "vulnerable.example":
        return _vulnerable_example_fixture()
    return _example_com_fixture()


def _vulnerable_example_fixture() -> dict:
    ns_records = [
        {
            "hostname": "ns1.vulnerable.example",
            "ipv4": ["198.51.100.10"],
            "ipv6": [],
            "response_time_ms": 42.1,
            "reachable": True,
            "error": None,
        },
        {
            "hostname": "ns2.vulnerable.example",
            "ipv4": ["198.51.100.11"],
            "ipv6": [],
            "response_time_ms": 48.3,
            "reachable": True,
            "error": None,
        },
    ]
    axfr_results = [
        {
            "nameserver": "ns1.vulnerable.example",
            "ip": "198.51.100.10",
            "status": "vulnerable",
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
            "error_detail": None,
            "duration_ms": 312.4,
        },
        {
            "nameserver": "ns2.vulnerable.example",
            "ip": "198.51.100.11",
            "status": "refused",
            "record_count": None,
            "record_preview": None,
            "error_detail": None,
            "duration_ms": 51.2,
        },
    ]
    dnssec_results = {
        "enabled": True,
        "dnskey_present": True,
        "ds_present_at_parent": True,
        "chain_of_trust": [
            {"level": "Root (.)", "signed": True, "status": "pass", "note": "Root zone is signed (KSK-2017)"},
            {"level": "TLD (EXAMPLE)", "signed": True, "status": "pass", "note": "TLD DNSKEY present"},
            {"level": "Domain (vulnerable.example)", "signed": True, "status": "warn",
             "note": "Signed but using deprecated algorithm RSASHA1"},
        ],
        "ksk_info": [
            {"algorithm": "RSASHA1", "algorithm_number": 5, "key_tag": 12345,
             "key_size_bits": 1024, "flags": 257, "type": "KSK"},
        ],
        "zsk_info": [
            {"algorithm": "RSASHA1", "algorithm_number": 5, "key_tag": 12346,
             "key_size_bits": 512, "flags": 256, "type": "ZSK"},
        ],
        "rrsig_expired": [
            {"key_tag": 12346, "expiration": "2024-01-01T00:00:00+00:00", "type_covered": "A"},
        ],
        "rrsig_not_yet_valid": [],
        "signature_valid": True,
        "algorithm_issues": [
            {"key_tag": 12345, "algorithm": "RSASHA1", "algorithm_number": 5,
             "issue": "Deprecated algorithm — replace with RSASHA256, ECDSAP256SHA256 or ED25519 (RFC 8624)",
             "severity": "medium"},
            {"key_tag": 12346, "algorithm": "RSASHA1", "algorithm_number": 5,
             "issue": "Weak key size (512 bits < 1024 bits minimum)", "severity": "low"},
        ],
        "nsec_nsec3_present": False,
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
         "response_time_ms": 15.2, "reachable": True, "error": None},
        {"hostname": "b.iana-servers.net", "ipv4": ["199.43.133.53"], "ipv6": ["2001:500:8d::53"],
         "response_time_ms": 16.8, "reachable": True, "error": None},
    ]
    axfr_results = [
        {"nameserver": "a.iana-servers.net", "ip": "199.43.135.53",
         "status": "refused", "record_count": None,
         "record_preview": None, "error_detail": None, "duration_ms": 44.1},
        {"nameserver": "b.iana-servers.net", "ip": "199.43.133.53",
         "status": "refused", "record_count": None,
         "record_preview": None, "error_detail": None, "duration_ms": 46.7},
    ]
    dnssec_results = {
        "enabled": False,
        "dnskey_present": False,
        "ds_present_at_parent": False,
        "chain_of_trust": [
            {"level": "Root (.)", "signed": True, "status": "pass", "note": "Root zone is signed (KSK-2017)"},
            {"level": "TLD (COM)", "signed": True, "status": "pass", "note": "TLD DNSKEY present"},
            {"level": "Domain (example.com)", "signed": False, "status": "fail",
             "note": "Not signed / broken chain"},
        ],
        "ksk_info": [],
        "zsk_info": [],
        "rrsig_expired": [],
        "rrsig_not_yet_valid": [],
        "signature_valid": False,
        "algorithm_issues": [],
        "nsec_nsec3_present": False,
        "errors": ["No DNSKEY records found for the domain."],
    }
    from .risk_scorer import score_results
    scoring = score_results("example.com", ns_records, axfr_results, dnssec_results, True, True)
    return {
        "ns_records": ns_records,
        "axfr_results": axfr_results,
        "dnssec_results": dnssec_results,
        **scoring,
    }
