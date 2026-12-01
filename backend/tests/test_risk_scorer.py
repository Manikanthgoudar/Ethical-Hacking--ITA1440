"""Unit tests for the risk scorer module."""
import pytest
from app.modules.risk_scorer import score_results, _grade, SEVERITY_SCORES


class TestGrade:
    def test_a_grade(self):
        assert _grade(95) == "A"

    def test_b_grade(self):
        assert _grade(80) == "B"

    def test_c_grade(self):
        assert _grade(65) == "C"

    def test_d_grade(self):
        assert _grade(50) == "D"

    def test_f_grade(self):
        assert _grade(30) == "F"

    def test_exact_boundary(self):
        assert _grade(90) == "A"
        assert _grade(89) == "B"
        assert _grade(75) == "B"
        assert _grade(74) == "C"


class TestScoreResults:
    NS_OK = [
        {
            "hostname": "ns1.example.com",
            "ipv4": ["1.2.3.4"],
            "ipv6": [],
            "reachable": True,
            "error": None,
        },
        {
            "hostname": "ns2.example.com",
            "ipv4": ["5.6.7.8"],
            "ipv6": [],
            "reachable": True,
            "error": None,
        },
    ]

    def _score(self, ns=None, axfr=None, dnssec=None, zt=True, ds=True):
        return score_results(
            "example.com",
            ns if ns is not None else self.NS_OK,
            axfr or [],
            dnssec,
            zt, ds,
        )

    def test_perfect_score_no_issues(self):
        dnssec = {
            "enabled": True,
            "dnskey_present": True,
            "ds_present_at_parent": True,
            "signature_valid": True,
            "rrsig_expired": [],
            "rrsig_not_yet_valid": [],
            "algorithm_issues": [],
            "nsec_nsec3_present": True,
        }
        result = self._score(dnssec=dnssec)
        assert result["score"] == 100.0
        assert result["grade"] == "A"
        assert result["findings"] == []

    def test_open_axfr_gives_critical_finding(self):
        axfr = [
            {
                "nameserver": "ns1.example.com",
                "ip": "1.2.3.4",
                "status": "vulnerable",
                "record_count": 50,
                "record_preview": [],
            }
        ]
        result = self._score(axfr=axfr)
        sevs = [f["severity"] for f in result["findings"]]
        assert "critical" in sevs
        assert result["score"] <= 60.0

    def test_dnssec_not_enabled_gives_medium_finding(self):
        dnssec = {
            "enabled": False,
            "dnskey_present": False,
            "ds_present_at_parent": False,
            "signature_valid": False,
            "rrsig_expired": [],
            "rrsig_not_yet_valid": [],
            "algorithm_issues": [],
            "nsec_nsec3_present": False,
        }
        result = self._score(dnssec=dnssec)
        sevs = [f["severity"] for f in result["findings"]]
        assert "medium" in sevs

    def test_single_ns_gives_low_finding(self):
        single_ns = [{"hostname": "ns1.x.com", "ipv4": ["1.1.1.1"], "ipv6": [],
                      "reachable": True, "error": None}]
        result = self._score(ns=single_ns)
        titles = [f["title"] for f in result["findings"]]
        assert any("Single Nameserver" in t for t in titles)

    def test_no_ns_gives_critical_finding(self):
        result = self._score(ns=[])
        sevs = [f["severity"] for f in result["findings"]]
        assert "critical" in sevs

    def test_same_subnet_gives_medium_finding(self):
        same_subnet_ns = [
            {"hostname": "ns1.x.com", "ipv4": ["1.2.3.4"], "ipv6": [], "reachable": True, "error": None},
            {"hostname": "ns2.x.com", "ipv4": ["1.2.3.5"], "ipv6": [], "reachable": True, "error": None},
        ]
        result = self._score(ns=same_subnet_ns)
        titles = [f["title"] for f in result["findings"]]
        assert any("Same" in t or "Subnet" in t for t in titles)

    def test_expired_rrsig_gives_high_finding(self):
        dnssec = {
            "enabled": True,
            "dnskey_present": True,
            "ds_present_at_parent": True,
            "signature_valid": True,
            "rrsig_expired": [{"key_tag": 1, "expiration": "2020-01-01T00:00:00+00:00",
                                "type_covered": "A"}],
            "rrsig_not_yet_valid": [],
            "algorithm_issues": [],
            "nsec_nsec3_present": True,
        }
        result = self._score(dnssec=dnssec)
        sevs = [f["severity"] for f in result["findings"]]
        assert "high" in sevs

    def test_findings_all_have_required_fields(self):
        axfr = [{"nameserver": "ns1.x.com", "ip": "1.2.3.4",
                 "status": "vulnerable", "record_count": 10, "record_preview": []}]
        result = self._score(axfr=axfr)
        required = {"id", "title", "severity", "affected", "evidence", "explanation", "remediation"}
        for f in result["findings"]:
            assert required.issubset(f.keys()), f"Finding missing fields: {f}"

    def test_score_clamped_at_zero(self):
        # Multiple critical findings should floor at 0
        axfr = [
            {"nameserver": f"ns{i}.x.com", "ip": f"1.1.1.{i}",
             "status": "vulnerable", "record_count": 10, "record_preview": []}
            for i in range(10)
        ]
        result = self._score(axfr=axfr)
        assert result["score"] >= 0.0
