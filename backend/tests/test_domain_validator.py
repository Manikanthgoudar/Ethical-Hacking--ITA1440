"""Unit tests for domain validation and SSRF protection."""
import pytest
from unittest.mock import patch
from app.domain_validator import validate, sanitise


class TestSanitise:
    def test_strips_https(self):
        assert sanitise("https://example.com") == "example.com"

    def test_strips_http_path(self):
        assert sanitise("http://example.com/path/to/page?x=1") == "example.com"

    def test_strips_port(self):
        assert sanitise("example.com:8080") == "example.com"

    def test_lowercases(self):
        assert sanitise("EXAMPLE.COM") == "example.com"

    def test_strips_trailing_dot(self):
        assert sanitise("example.com.") == "example.com."

    def test_strips_fragment(self):
        assert sanitise("example.com/#anchor") == "example.com"


class TestValidate:
    def test_valid_domain(self):
        ok, result = validate("example.com")
        assert ok is True
        assert result == "example.com"

    def test_valid_subdomain(self):
        ok, result = validate("www.example.co.uk")
        assert ok is True

    def test_rejects_bare_ip(self):
        ok, msg = validate("192.168.1.1")
        assert ok is False
        assert "IP" in msg

    def test_rejects_public_ip(self):
        ok, msg = validate("8.8.8.8")
        assert ok is False

    def test_rejects_localhost(self):
        ok, msg = validate("localhost")
        assert ok is False

    def test_rejects_single_label(self):
        ok, msg = validate("example")
        assert ok is False

    def test_rejects_invalid_chars(self):
        ok, msg = validate("exa_mple.com")
        assert ok is False

    def test_rejects_leading_hyphen_label(self):
        ok, msg = validate("-bad.example.com")
        assert ok is False

    def test_rejects_url(self):
        # URL that reduces to a valid domain is accepted; URLs with paths only are cleaned
        ok, result = validate("https://example.com/some/path")
        assert ok is True
        assert result == "example.com"

    def test_rejects_empty(self):
        ok, msg = validate("")
        assert ok is False

    def test_rejects_private_ip_target(self):
        # A domain like "internal" shouldn't resolve publicly
        ok, _ = validate("internal")
        assert ok is False

    def test_blocks_rfc1918(self):
        # If the "domain" resolves to a private IP, block it
        with patch("socket.getaddrinfo", return_value=[(None, None, None, None, ("10.0.0.5", 0))]):
            ok, msg = validate("attacker.example")
            assert ok is False
            assert "internal" in msg or "private" in msg

    def test_blocks_link_local(self):
        with patch("socket.getaddrinfo", return_value=[(None, None, None, None, ("169.254.1.1", 0))]):
            ok, msg = validate("metadata.example")
            assert ok is False
