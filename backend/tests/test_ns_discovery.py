"""
Tests for nameserver discovery and reachability semantics.

Rules under test (audit brief §3):
- A REFUSED response proves the nameserver is responsive.
- A timeout does NOT prove the nameserver is offline by itself, but when
  both UDP and TCP time out, the NS is recorded unresponsive with a
  'Connection timed out' label.
- Reachability is never inferred from AXFR.
"""
import dns.message
import dns.rcode
import pytest

from app.modules import ns_discovery


def _response(rcode=dns.rcode.NOERROR, answer=True):
    resp = dns.message.make_response(dns.message.make_query("example.com", "SOA"))
    resp.set_rcode(rcode)
    if answer:
        resp.answer.append(dns.rrset.from_text("example.com.", 300, "IN", "SOA",
                                               "ns1.example.com. host.example.com. 1 2 3 4 5"))
    return resp


class TestProbeAuthoritative:
    def test_refused_means_responsive(self, monkeypatch):
        monkeypatch.setattr(
            ns_discovery.dns.query, "udp",
            lambda q, ip, timeout: _response(dns.rcode.REFUSED, answer=False),
        )
        out = ns_discovery._probe_authoritative("192.0.2.1", "example.com")
        assert out["responsive"] is True
        assert out["soa_status"] == "refused"
        assert "refused" in out["soa_status_label"].lower()

    def test_noerror_with_answer_is_ok(self, monkeypatch):
        monkeypatch.setattr(
            ns_discovery.dns.query, "udp",
            lambda q, ip, timeout: _response(dns.rcode.NOERROR),
        )
        out = ns_discovery._probe_authoritative("192.0.2.1", "example.com")
        assert out["responsive"] is True
        assert out["soa_status"] == "ok"

    def test_udp_timeout_tcp_success(self, monkeypatch):
        def udp_boom(q, ip, timeout):
            raise ns_discovery.dns.exception.Timeout()

        def tcp_ok(q, ip, timeout):
            return _response(dns.rcode.NOERROR)

        monkeypatch.setattr(ns_discovery.dns.query, "udp", udp_boom)
        monkeypatch.setattr(ns_discovery.dns.query, "tcp", tcp_ok)
        out = ns_discovery._probe_authoritative("192.0.2.1", "example.com")
        assert out["responsive"] is True
        assert out["tcp_connect"] == "open"

    def test_all_timeouts_marks_unresponsive(self, monkeypatch):
        def boom(q, ip, timeout):
            raise ns_discovery.dns.exception.Timeout()

        monkeypatch.setattr(ns_discovery.dns.query, "udp", boom)
        monkeypatch.setattr(ns_discovery.dns.query, "tcp", boom)
        out = ns_discovery._probe_authoritative("192.0.2.1", "example.com")
        assert out["responsive"] is False
        assert out["soa_status"] == "timeout"
        assert out["soa_status_label"] == "Connection timed out"

    def test_network_error_marks_unresponsive(self, monkeypatch):
        def udp_boom(q, ip, timeout):
            raise ConnectionRefusedError("refused")

        monkeypatch.setattr(ns_discovery.dns.query, "udp", udp_boom)
        out = ns_discovery._probe_authoritative("192.0.2.1", "example.com")
        assert out["responsive"] is False
        assert out["soa_status"] == "network_error"


class TestProbeNameserver:
    def _fake_resolver(self, monkeypatch, ipv4):
        class FakeAns:
            def __init__(self, items):
                self._items = items

            def __iter__(self):
                return iter(self._items)

        def a_rdata(ip):
            return type("A", (), {"__str__": lambda s: ip})()

        class FakeResolver:
            def resolve(self, qname, rdtype):
                if rdtype == "A":
                    return FakeAns([a_rdata(ipv4)] if ipv4 else [])
                if rdtype == "AAAA":
                    return FakeAns([])
                if rdtype == "NS":
                    return FakeAns([type("NS", (), {"target": type("T", (), {"to_text": lambda s: "ns1.example.com."})()})])
                raise ns_discovery.dns.resolver.NoAnswer()

        monkeypatch.setattr(ns_discovery, "_make_resolver", lambda ip: FakeResolver())

    def test_responsive_ns_recorded(self, monkeypatch):
        self._fake_resolver(monkeypatch, "192.0.2.53")
        monkeypatch.setattr(
            ns_discovery.dns.query, "udp",
            lambda q, ip, timeout: _response(dns.rcode.NOERROR),
        )
        info = ns_discovery._probe_nameserver("ns1.example.com", "8.8.8.8", "example.com")
        assert info.responsive is True
        assert info.ipv4 == ["192.0.2.53"]
        assert info.soa_status == "ok"
        assert info.reachable is True

    def test_unresolved_ip_is_not_responsive(self, monkeypatch):
        self._fake_resolver(monkeypatch, None)
        info = ns_discovery._probe_nameserver("ns1.example.com", "8.8.8.8", "example.com")
        assert info.responsive is False
        assert info.dns_resolved is False
        assert info.error == "Could not resolve nameserver IP address"
