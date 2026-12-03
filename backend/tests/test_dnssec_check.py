"""
Tests for DNSSEC validation:
- presence of records vs. cryptographic validation
- missing DS vs. lookup errors
- expired vs. missing RRSIGs
- chain-of-trust status
- deprecated algorithm detection
"""
import base64
from types import SimpleNamespace

import dns.dnssec
import dns.flags
import dns.name
import dns.rcode
import dns.resolver
import dns.rrset
import pytest

from app.modules import dnssec_check as dc


KEY_B64 = base64.b64encode(b"\x01" * 128).decode()
DOMAIN = "example.com"
DOMAIN_NAME = dns.name.from_text(DOMAIN)


class FakeAnswer:
    def __init__(self, rrset, ad=False):
        self.rrset = rrset
        resp = SimpleNamespace(flags=(dns.flags.AD if ad else 0))
        self.response = resp


class FakeResolver:
    """Canned resolver: {(qname, rdtype): answer | exception}"""

    def __init__(self, table):
        self._table = table

    def resolve(self, qname, rdtype):
        key = (str(qname).rstrip("."), rdtype)
        val = self._table.get(key, "NoAnswer")
        if val == "NoAnswer":
            raise dns.resolver.NoAnswer()
        if isinstance(val, Exception):
            raise val
        return val


def _dnskey_rrset():
    return dns.rrset.from_text(
        DOMAIN + ".", 3600, "IN", "DNSKEY",
        f"257 3 8 {KEY_B64}",   # KSK, RSASHA256
        f"256 3 8 {KEY_B64}",   # ZSK
    )


def _rrset(qname, rdtype, *rdata):
    return dns.rrset.from_text(qname + ".", 3600, "IN", rdtype, *rdata)


def _matching_ds_rrset(dnskey_rrset):
    for rdata in dnskey_rrset:
        if rdata.flags & 0x0001:
            ds = dns.dnssec.make_ds(DOMAIN_NAME, rdata, 2)
            return _rrset(DOMAIN, "DS", str(ds))
    raise AssertionError("no KSK")


def _valid_rrsig_rrset():
    # RRSIG field order: type alg labels origttl EXPIRATION INCEPTION keytag signer sig
    # expiration 2035-01-01, inception 2025-01-01 → currently valid
    return _rrset(
        DOMAIN, "RRSIG",
        "SOA 8 2 3600 20350101000000 20250101000000 12345 example.com. " + KEY_B64,
    )


def _expired_rrsig_rrset():
    # expiration 2025-01-01 → expired relative to the test run date
    return _rrset(
        DOMAIN, "RRSIG",
        "SOA 8 2 3600 20250101000000 20240101000000 12345 example.com. " + KEY_B64,
    )


def run_checks(table):
    fake = FakeResolver(table)
    orig = dc._make_resolver
    dc._make_resolver = lambda ip: fake
    try:
        return dc._run_dnssec_checks(DOMAIN, "8.8.8.8").to_dict()
    finally:
        dc._make_resolver = orig


def base_table(dnskey=None, ds=None, rrsig=None, nsec3param=None):
    t = {}
    if dnskey is not None:
        t[(DOMAIN, "DNSKEY")] = FakeAnswer(dnskey)
    if ds is not None:
        t[(DOMAIN, "DS")] = FakeAnswer(ds)
    if rrsig is not None:
        t[(DOMAIN, "RRSIG")] = FakeAnswer(rrsig)
    if nsec3param is not None:
        t[(DOMAIN, "NSEC3PARAM")] = FakeAnswer(nsec3param)
    # TLD signed
    t[("com", "DNSKEY")] = FakeAnswer(_rrset("com", "DNSKEY", f"257 3 13 {KEY_B64}"))
    return t


class TestDNSSECStatus:
    def test_unsigned_zone_is_insecure(self):
        result = run_checks(base_table())
        assert result["dnskey_present"] is False
        assert result["ds_status"] == "missing"
        assert result["validation_status"] == "insecure"

    def test_signed_zone_missing_ds_is_insecure(self):
        dnskey = _dnskey_rrset()
        result = run_checks(base_table(dnskey=dnskey))
        assert result["dnskey_present"] is True
        assert result["ds_status"] == "missing"
        assert result["validation_status"] == "insecure"
        assert "unsigned" in result["validation_status_label"].lower()

    def test_valid_chain_is_secure(self):
        dnskey = _dnskey_rrset()
        ds = _matching_ds_rrset(dnskey)
        rrsig = _valid_rrsig_rrset()
        result = run_checks(base_table(dnskey=dnskey, ds=ds, rrsig=rrsig))
        assert result["validation_status"] == "secure"
        assert result["signature_valid"] is True
        assert result["ds_matched_dnskey"] is True
        assert result["rrsig_present"] is True
        assert result["rrsig_expired"] == []
        assert result["chain_of_trust"][-1]["status"] == "pass"

    def test_expired_rrsig_is_bogus(self):
        dnskey = _dnskey_rrset()
        ds = _matching_ds_rrset(dnskey)
        rrsig = _expired_rrsig_rrset()
        result = run_checks(base_table(dnskey=dnskey, ds=ds, rrsig=rrsig))
        assert result["validation_status"] == "bogus"
        assert result["signature_valid"] is False
        assert len(result["rrsig_expired"]) == 1
        assert result["rrsig_expired"][0]["type_covered"] == "SOA"
        assert result["chain_of_trust"][-1]["status"] == "fail"

    def test_ds_mismatch_is_bogus(self):
        dnskey = _dnskey_rrset()
        # DS with wrong digest (from a different key)
        other = dns.rrset.from_text("other.com.", 3600, "IN", "DNSKEY", f"257 3 8 {base64.b64encode(b'x'*128).decode()}")
        ds = None
        for rdata in other:
            ds = dns.dnssec.make_ds(dns.name.from_text("other.com"), rdata, 2)
        ds_rrset = _rrset(DOMAIN, "DS", str(ds))
        result = run_checks(base_table(dnskey=dnskey, ds=ds_rrset,
                                       rrsig=_valid_rrsig_rrset()))
        assert result["ds_matched_dnskey"] is False
        assert result["validation_status"] == "bogus"

    def test_missing_rrsig_is_indeterminate_not_pass(self):
        dnskey = _dnskey_rrset()
        ds = _matching_ds_rrset(dnskey)
        result = run_checks(base_table(dnskey=dnskey, ds=ds))
        assert result["rrsig_present"] is False
        assert result["validation_status"] == "indeterminate"
        assert any("No RRSIG" in e for e in result["errors"])

    def test_dnskey_timeout_is_error(self):
        table = base_table()
        table[(DOMAIN, "DNSKEY")] = dc.dns.exception.Timeout()
        table[(DOMAIN, "DS")] = dc.dns.exception.Timeout()
        result = run_checks(table)
        assert result["validation_status"] == "error"

    def test_ds_lookup_error_is_indeterminate(self):
        dnskey = _dnskey_rrset()
        table = base_table(dnskey=dnskey)
        table[(DOMAIN, "DS")] = dc.dns.exception.Timeout()
        result = run_checks(table)
        assert result["ds_status"] == "error"
        assert result["validation_status"] == "indeterminate"


class TestAlgorithmDetection:
    def test_rsasha1_flagged_with_evidence(self):
        # ZSK with deprecated RSASHA1 (alg 5)
        dnskey = dns.rrset.from_text(
            DOMAIN + ".", 3600, "IN", "DNSKEY",
            f"257 3 8 {KEY_B64}",
            f"256 3 5 {KEY_B64}",
        )
        ds = _matching_ds_rrset(dnskey)
        result = run_checks(base_table(dnskey=dnskey, ds=ds))
        assert result["algorithm_issues"], "expected an algorithm issue for RSASHA1"
        issue = result["algorithm_issues"][0]
        assert issue["algorithm_number"] == 5
        assert issue["algorithm"] == "RSASHA1"
        assert "DNSKEY" in issue["evidence"]
        assert issue["record"] == "DNSKEY"

    def test_rsasha256_not_flagged(self):
        dnskey = _dnskey_rrset()
        result = run_checks(base_table(dnskey=dnskey))
        assert result["algorithm_issues"] == []


class TestNSEC:
    def test_nsec3param_detected(self):
        dnskey = _dnskey_rrset()
        nsec3param = _rrset(DOMAIN, "NSEC3PARAM", "1 0 10 ABCDEF")
        result = run_checks(base_table(dnskey=dnskey, nsec3param=nsec3param))
        assert result["nsec_nsec3_present"] is True
        assert result["nsec_type"] == "NSEC3"

    def test_nsec_detected(self):
        dnskey = _dnskey_rrset()
        table = base_table(dnskey=dnskey)
        table[(DOMAIN, "NSEC")] = FakeAnswer(
            _rrset(DOMAIN, "NSEC", "a.example.com. A RRSIG NSEC")
        )
        result = run_checks(table)
        assert result["nsec_type"] == "NSEC"
