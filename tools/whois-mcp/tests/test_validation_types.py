"""Tests for WHOIS MCP validation types.

Tests use TypeAdapter.validate_python() to simulate FastMCP's validation path.
"""

import pytest
from pydantic import TypeAdapter, ValidationError

from whois_mcp.validation_types import ASNStr, DomainStr, IPAddressStr, PrefixStr

# --- DomainStr ---

domain_adapter = TypeAdapter(DomainStr)


class TestDomainStr:
    """DomainStr: registered domain extraction via tldextract."""

    @pytest.mark.parametrize(
        "input_val, expected",
        [
            ("example.com", "example.com"),
            ("EXAMPLE.COM", "example.com"),
            ("Example.Com", "example.com"),
            # Strip protocol
            ("https://example.com", "example.com"),
            ("http://example.com", "example.com"),
            ("HTTP://EXAMPLE.COM", "example.com"),
            ("Https://example.com", "example.com"),
            ("hTTp://Example.Com/page", "example.com"),
            # Strip path
            ("https://example.com/path/to/page", "example.com"),
            ("example.com/", "example.com"),
            # Strip www
            ("www.example.com", "example.com"),
            ("WWW.example.com", "example.com"),
            # Strip subdomains
            ("mail.example.com", "example.com"),
            ("sub.domain.example.com", "example.com"),
            # Multi-level TLDs
            ("example.co.uk", "example.co.uk"),
            ("mail.suspicious-domain.co.uk", "suspicious-domain.co.uk"),
            ("www.example.com.au", "example.com.au"),
            # Full URL with everything
            ("https://www.example.com/path", "example.com"),
            # Port numbers stripped by tldextract
            ("example.com:8080", "example.com"),
            # IDN domains
            ("münchen.de", "münchen.de"),
            # Whitespace stripping
            ("  example.com  ", "example.com"),
        ],
    )
    def test_valid_domains(self, input_val: str, expected: str) -> None:
        assert domain_adapter.validate_python(input_val) == expected

    @pytest.mark.parametrize(
        "input_val, expected_fragment",
        [
            ("", "cannot be empty"),
            ("   ", "cannot be empty"),
            ("notadomain", "No recognisable TLD"),
            ("http://", "cannot be empty"),
            (".com", "No registered domain"),
        ],
    )
    def test_invalid_domains(self, input_val: str, expected_fragment: str) -> None:
        with pytest.raises(ValidationError, match=expected_fragment):
            domain_adapter.validate_python(input_val)


# --- IPAddressStr ---

ip_adapter = TypeAdapter(IPAddressStr)


class TestIPAddressStr:
    """IPAddressStr: IPv4/IPv6 with private/loopback/link-local rejection."""

    @pytest.mark.parametrize(
        "input_val, expected",
        [
            # Public IPv4
            ("1.1.1.1", "1.1.1.1"),
            ("8.8.8.8", "8.8.8.8"),
            ("185.220.101.1", "185.220.101.1"),
            # Public IPv6
            ("2606:4700::1111", "2606:4700::1111"),
            ("2001:4860:4860::8888", "2001:4860:4860::8888"),
            # IPv4-mapped IPv6 → normalised to IPv4
            ("::ffff:1.1.1.1", "1.1.1.1"),
            ("::ffff:8.8.8.8", "8.8.8.8"),
            # Whitespace stripping
            ("  1.1.1.1  ", "1.1.1.1"),
        ],
    )
    def test_valid_ips(self, input_val: str, expected: str) -> None:
        assert ip_adapter.validate_python(input_val) == expected

    def test_reject_cidr_prefix(self) -> None:
        with pytest.raises(ValidationError, match="CIDR prefix"):
            ip_adapter.validate_python("1.1.1.0/24")

    def test_reject_invalid_format(self) -> None:
        with pytest.raises(ValidationError, match="Invalid IP address"):
            ip_adapter.validate_python("not-an-ip")

    # IPv4 loopback
    def test_reject_ipv4_loopback(self) -> None:
        with pytest.raises(ValidationError, match="loopback address"):
            ip_adapter.validate_python("127.0.0.1")

    def test_reject_ipv4_loopback_range(self) -> None:
        with pytest.raises(ValidationError, match="loopback address"):
            ip_adapter.validate_python("127.255.0.1")

    # IPv6 loopback
    def test_reject_ipv6_loopback(self) -> None:
        with pytest.raises(ValidationError, match="IPv6 loopback"):
            ip_adapter.validate_python("::1")

    # IPv4 link-local
    def test_reject_ipv4_link_local(self) -> None:
        with pytest.raises(
            ValidationError, match="link-local address assigned when DHCP"
        ):
            ip_adapter.validate_python("169.254.1.1")

    # IPv6 link-local
    def test_reject_ipv6_link_local(self) -> None:
        with pytest.raises(ValidationError, match="IPv6 link-local"):
            ip_adapter.validate_python("fe80::1")

    # IPv4 private (RFC1918)
    @pytest.mark.parametrize(
        "ip",
        ["10.0.0.1", "172.16.0.1", "192.168.1.1"],
    )
    def test_reject_ipv4_private(self, ip: str) -> None:
        with pytest.raises(ValidationError, match="private.*RFC1918"):
            ip_adapter.validate_python(ip)

    # IPv6 ULA
    def test_reject_ipv6_ula(self) -> None:
        with pytest.raises(ValidationError, match="Unique Local Address"):
            ip_adapter.validate_python("fd00::1")

    # IPv4-mapped IPv6 loopback should be caught after normalization
    def test_reject_ipv4_mapped_loopback(self) -> None:
        with pytest.raises(ValidationError, match="loopback"):
            ip_adapter.validate_python("::ffff:127.0.0.1")

    # IPv4-mapped IPv6 private should be caught after normalization
    def test_reject_ipv4_mapped_private(self) -> None:
        with pytest.raises(ValidationError, match="private"):
            ip_adapter.validate_python("::ffff:10.0.0.1")


# --- ASNStr ---

asn_adapter = TypeAdapter(ASNStr)


class TestASNStr:
    """ASNStr: AS number normalization, returns int at runtime."""

    @pytest.mark.parametrize(
        "input_val, expected",
        [
            ("15169", 15169),
            ("AS15169", 15169),
            ("as15169", 15169),
            ("As15169", 15169),
            ("1", 1),
            ("4294967295", 4294967295),
            ("  AS15169  ", 15169),
        ],
    )
    def test_valid_asns(self, input_val: str, expected: int) -> None:
        result = asn_adapter.validate_python(input_val)
        assert result == expected
        assert isinstance(result, int)

    @pytest.mark.parametrize(
        "input_val, expected_fragment",
        [
            ("AS", "cannot be empty"),
            ("", "cannot be empty"),
            ("ASabc", "Invalid ASN"),
            ("AS0", "outside the valid range"),
            ("AS4294967296", "outside the valid range"),
            ("AS-1", "outside the valid range"),
        ],
    )
    def test_invalid_asns(self, input_val: str, expected_fragment: str) -> None:
        with pytest.raises(ValidationError, match=expected_fragment):
            asn_adapter.validate_python(input_val)


# --- PrefixStr ---

prefix_adapter = TypeAdapter(PrefixStr)


class TestPrefixStr:
    """PrefixStr: CIDR notation with strict=False normalization."""

    @pytest.mark.parametrize(
        "input_val, expected",
        [
            ("1.1.1.0/24", "1.1.1.0/24"),
            ("2001:4860::/32", "2001:4860::/32"),
            # Host bits zeroed (strict=False)
            ("1.1.1.5/24", "1.1.1.0/24"),
            ("2606:4700::1111/32", "2606:4700::/32"),
            # Private prefixes are allowed (rejected at RDAP level, not validation)
            ("10.0.0.0/8", "10.0.0.0/8"),
            ("192.168.0.0/16", "192.168.0.0/16"),
            # Whitespace stripping
            ("  1.1.1.0/24  ", "1.1.1.0/24"),
        ],
    )
    def test_valid_prefixes(self, input_val: str, expected: str) -> None:
        assert prefix_adapter.validate_python(input_val) == expected

    @pytest.mark.parametrize(
        "input_val, expected_fragment",
        [
            ("not-a-prefix", "Invalid CIDR prefix"),
            ("1.1.1.1", "Invalid CIDR prefix"),
            ("127.0.0.0/8", "loopback prefix"),
            ("169.254.0.0/16", "link-local prefix"),
            ("fe80::/10", "link-local prefix"),
            ("::1/128", "loopback prefix"),
        ],
    )
    def test_invalid_prefixes(self, input_val: str, expected_fragment: str) -> None:
        with pytest.raises(ValidationError, match=expected_fragment):
            prefix_adapter.validate_python(input_val)
