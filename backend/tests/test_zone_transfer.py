"""
Tests for AXFR classification:
success / refused / timeout / network_error / invalid_response.

Only a successful, validated zone transfer marks a nameserver vulnerable.
"""
import dns.message
import dns.query
import dns.rcode
import dns.rrset
import dns.zone
import pytest

from app.modules import zone_transfer as zt


def _make_zone():
    """Build a small real zone and an xfr generator yielding its records."""
    zone_text = """
@ 3600 IN SOA ns1.example.com. host.example.com. 1 3600 600 86400 300
@ 3600 IN NS ns1.example.com.
ns1 3600 IN A 192.0.2.53
www 3600 IN A 192.0.2.10
"""
    from io import StringIO
    zone = dns.zone.from_text(zone_text, origin="example.com.", check_origin=False)
    return zone


class TestAttemptAXFR:
    def test_success_marks_vulnerable(self, monkeypatch):
        zone = _make_zone()

        def fake_xfr(*args, **kwargs):
            # Simulate a successful transfer stream: dnspython's from_xfr
            # consumes the generator; we monkeypatch from_xfr instead.
            raise AssertionError("not used")

        monkeypatch.setattr(zt.dns.query, "xfr", lambda *a, **k: iter(["unused"]))
        monkeypatch.setattr(zt.dns.zone, "from_xfr", lambda gen: zone)
        result = zt._attempt_axfr("example.com", "192.0.2.53", "ns1.example.com", 3, 50)
        assert result.status == "success"
        assert result.vulnerable is True
        assert result.record_count == 4  # SOA + NS + A + A
        assert len(result.record_preview) == 4
        assert result.query_type == "AXFR"
        assert result.transport == "TCP"
        assert result.timestamp is not None

    def test_refused_is_not_vulnerable(self, monkeypatch):
        def raise_transfer_error(*a, **k):
            raise dns.query.TransferError(dns.rcode.REFUSED)

        monkeypatch.setattr(zt.dns.query, "xfr", raise_transfer_error)
        result = zt._attempt_axfr("example.com", "192.0.2.53", "ns1.example.com", 3, 50)
        assert result.status == "refused"
        assert result.vulnerable is False
        assert "REFUSED" in result.error_detail

    def test_timeout_is_not_vulnerable(self, monkeypatch):
        def raise_timeout(*a, **k):
            raise zt.dns.exception.Timeout()

        monkeypatch.setattr(zt.dns.query, "xfr", raise_timeout)
        result = zt._attempt_axfr("example.com", "192.0.2.53", "ns1.example.com", 3, 50)
        assert result.status == "timeout"
        assert result.vulnerable is False

    def test_connection_refused_is_network_error(self, monkeypatch):
        def raise_conn(*a, **k):
            raise ConnectionRefusedError("connect refused")

        monkeypatch.setattr(zt.dns.query, "xfr", raise_conn)
        result = zt._attempt_axfr("example.com", "192.0.2.53", "ns1.example.com", 3, 50)
        assert result.status == "network_error"
        assert result.vulnerable is False

    def test_zone_without_soa_is_invalid_response(self, monkeypatch):
        from io import StringIO
        bad_zone = dns.zone.from_text(
            "@ 3600 IN NS ns1.example.com.\nns1 3600 IN A 192.0.2.53\n",
            origin="example.com.", check_origin=False,
        )
        monkeypatch.setattr(zt.dns.query, "xfr", lambda *a, **k: iter(["unused"]))
        monkeypatch.setattr(zt.dns.zone, "from_xfr", lambda gen: bad_zone)
        result = zt._attempt_axfr("example.com", "192.0.2.53", "ns1.example.com", 3, 50)
        assert result.status == "invalid_response"
        assert result.vulnerable is False
        assert result.error_detail is not None

    def test_form_error_is_invalid_response(self, monkeypatch):
        def raise_form(*a, **k):
            raise zt.dns.exception.FormError("bad xfr")

        monkeypatch.setattr(zt.dns.query, "xfr", raise_form)
        result = zt._attempt_axfr("example.com", "192.0.2.53", "ns1.example.com", 3, 50)
        assert result.status == "invalid_response"
        assert result.vulnerable is False
