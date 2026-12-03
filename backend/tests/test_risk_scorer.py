"""Unit tests for the risk scorer module."""
import pytest
from app.modules.risk_scorer import (
    score_results, _grade, SEVERITY_SCORES, AXFR_REPEAT_DEDUCTION,
)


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


def ns(hostname="ns1.example.com", ipv4=None, responsive=True):
    return {
        "hostname": hostname,
        "ipv4": ipv4 or ["1.2.3.4"],
        "ipv6": [],
        "dns_resolved": True,
        "responsive": responsive,
        "reachable": responsive,
        "soa_status": "ok" if responsive else "timeout",
        "soa_status_label": "SOA query answered" if responsive else "Connection timed out",
        "tcp_connect": "open" if responsive else "timeout",
        "error": None if responsive else "No response",
    }


GOOD_DNSSEC = {
    "validation_status": "secure",
    "enabled": True,
    "dnskey_present": True,
    "ds_present_at_parent": True,
    "ds_status": "present",
    "ds_matched_dnskey": True,
    "rrsig_present": True,
    "signature_valid": True,
    "rrsig_expired": [],
    "rrsig_not_yet_valid": [],
    "algorithm_issues": [],
    "nsec_nsec3_present": True,
    "nsec_type": "NSEC",
}


class TestScoreResults:
    NS_OK = [ns("ns1.example.com"), ns("ns2.example.com", ["5.6.7.8"])]

    def _score(self, d=None, ns=None, axfr=None, dnssec=None, zt=True, ds=True):
        d = d if d is not None else {
            "domain": "example.com",
            "ns_records": ns if ns is not None else self.NS_OK,
            "axfr_results": axfr or [],
            "dnssec_results": dnssec,
            "opt_zone_transfer": zt,
            "opt_dnssec": ds,
        }
        return score_results(
            d["domain"], d["ns_records"], d["axfr_results"],
            d["dnssec_results"], d["opt_zone_transfer"], d["opt_dnssec"],
        )

    def test_perfect_score_no_issues(self):
        result = self._score(dnssec=dict(GOOD_DNSSEC))
        assert result["score"] == 100.0
        assert result["grade"] == "A"
        assert result["findings"] == []

    def test_open_axfr_gives_critical_finding(self):
        axfr = [
            {
                "nameserver": "ns1.example.com",
                "ip": "1.2.3.4",
                "status": "success",
                "vulnerable": True,
                "record_count": 50,
                "record_preview": [],
            }
        ]
        result = self._score(axfr=axfr)
        sevs = [f["severity"] for f in result["findings"]]
        assert "critical" in sevs
        assert result["score"] == 100.0 - SEVERITY_SCORES["critical"]

    def test_second_vulnerable_ns_deduplicated(self):
        axfr = [
            {"nameserver": f"ns{i}.example.com", "ip": f"1.1.1.{i}",
             "status": "success", "vulnerable": True, "record_count": 10, "record_preview": []}
            for i in range(2)
        ]
        result = self._score(axfr=axfr)
        expected = 100 - (SEVERITY_SCORES["critical"] + AXFR_REPEAT_DEDUCTION)
        assert result["score"] == expected

    def test_axfr_timeout_not_counted_as_vulnerability(self):
        axfr = [
            {"nameserver": "ns1.example.com", "ip": "1.2.3.4",
             "status": "timeout", "vulnerable": False, "record_count": None},
        ]
        result = self._score(axfr=axfr)
        assert all(f["severity"] != "critical" for f in result["findings"])
        assert result["score"] == 100.0

    def test_dnssec_not_enabled_gives_medium_finding(self):
        dnssec = dict(GOOD_DNSSEC, enabled=False, dnskey_present=False,
                      ds_status="missing", ds_present_at_parent=False,
                      ds_matched_dnskey=None, rrsig_present=False,
                      signature_valid=None, nsec_nsec3_present=False, nsec_type=None)
        result = self._score(dnssec=dnssec)
        sevs = [f["severity"] for f in result["findings"]]
        assert "medium" in sevs

    def test_single_ns_gives_low_finding(self):
        result = self._score(ns=[ns()])
        titles = [f["title"] for f in result["findings"]]
        assert any("Single Nameserver" in t for t in titles)

    def test_no_ns_gives_critical_finding(self):
        result = self._score(ns=[])
        sevs = [f["severity"] for f in result["findings"]]
        assert "critical" in sevs

    def test_same_subnet_gives_medium_finding(self):
        same_subnet_ns = [ns("ns1.x.com", ["1.2.3.4"]), ns("ns2.x.com", ["1.2.3.5"])]
        result = self._score(ns=same_subnet_ns)
        titles = [f["title"] for f in result["findings"]]
        assert any("Same" in t or "Subnet" in t for t in titles)

    def test_expired_rrsig_gives_single_high_deduction(self):
        dnssec = dict(
            GOOD_DNSSEC, validation_status="bogus", signature_valid=False,
            rrsig_expired=[
                {"key_tag": 1, "expiration": "2020-01-01T00:00:00+00:00",
                 "type_covered": "A", "algorithm": "RSASHA256", "algorithm_number": 8,
                 "inception": "2019-01-01T00:00:00+00:00"},
                {"key_tag": 2, "expiration": "2020-01-02T00:00:00+00:00",
                 "type_covered": "NS", "algorithm": "RSASHA256", "algorithm_number": 8,
                 "inception": "2019-01-01T00:00:00+00:00"},
            ],
        )
        result = self._score(dnssec=dnssec)
        sevs = [f["severity"] for f in result["findings"]]
        assert "high" in sevs
        # Two expired sigs -> ONE deduction of 20 (de-duplicated)
        assert result["score"] == 100.0 - SEVERITY_SCORES["high"]

    def test_unresponsive_ns_is_incomplete_not_vulnerability(self):
        unresponsive = ns("dead.example.com", ["9.9.9.9"], responsive=False)
        result = self._score(ns=[ns(), unresponsive, ns("ns3.example.com", ["5.5.5.5"])])
        dead = [f for f in result["findings"] if f["affected"] == "dead.example.com"]
        assert dead, "expected an incomplete finding for the dead NS"
        assert dead[0]["finding_type"] == "incomplete"
        # Incomplete assessments carry zero deduction
        assert result["score"] == 100.0

    def test_ipv6_ns_with_operator_precedence_regression(self):
        # Regression: `(not reachable and ipv4) or ipv6` previously flagged
        # every IPv6-capable NS as unresponsive.
        ns6 = dict(ns("ns6.example.com", ["1.1.1.1"], responsive=True))
        ns6["ipv6"] = ["2001:db8::1"]
        result = self._score(ns=[ns(), ns6, ns("ns3.example.com", ["5.5.5.5"])])
        assert all(f["finding_type"] != "incomplete" for f in result["findings"])
        assert result["score"] == 100.0

    def test_ds_mismatch_gives_high_finding(self):
        dnssec = dict(GOOD_DNSSEC, validation_status="bogus",
                      signature_valid=False, ds_matched_dnskey=False)
        result = self._score(dnssec=dnssec)
        sevs = [f["severity"] for f in result["findings"]]
        assert "high" in sevs

    def test_ds_missing_gives_high_finding(self):
        dnssec = dict(GOOD_DNSSEC, validation_status="insecure",
                      ds_status="missing", ds_present_at_parent=False)
        result = self._score(dnssec=dnssec)
        titles = [f["title"] for f in result["findings"]]
        assert any("DS Record Missing" in t for t in titles)

    def test_deprecated_algorithm_gives_finding(self):
        dnssec = dict(
            GOOD_DNSSEC,
            algorithm_issues=[{
                "key_tag": 12345, "algorithm": "RSASHA1", "algorithm_number": 5,
                "record": "DNSKEY", "severity": "medium",
                "issue": "DNSKEY (key tag 12345) uses deprecated algorithm 5 (RSASHA1)",
                "evidence": "DNSKEY key tag 12345, algorithm 5 (RSASHA1)",
            }],
        )
        result = self._score(dnssec=dnssec)
        titles = [f["title"] for f in result["findings"]]
        assert any("Deprecated DNSSEC Algorithm: RSASHA1" in t for t in titles)

    def test_findings_all_have_required_fields(self):
        axfr = [{"nameserver": "ns1.x.com", "ip": "1.2.3.4",
                 "status": "success", "vulnerable": True, "record_count": 10, "record_preview": []}]
        result = self._score(axfr=axfr)
        required = {"id", "title", "severity", "finding_type", "affected",
                    "evidence", "explanation", "remediation"}
        for f in result["findings"]:
            assert required.issubset(f.keys()), f"Finding missing fields: {f}"

    def test_score_clamped_at_zero(self):
        axfr = [
            {"nameserver": f"ns{i}.x.com", "ip": f"1.1.1.{i}",
             "status": "success", "vulnerable": True, "record_count": 10, "record_preview": []}
            for i in range(10)
        ]
        result = self._score(axfr=axfr)
        assert result["score"] >= 0.0

    def test_score_never_exceeds_100(self):
        result = self._score(dnssec=dict(GOOD_DNSSEC))
        assert result["score"] <= 100.0
