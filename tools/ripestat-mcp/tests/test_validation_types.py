"""Tests for RIPEStat MCP validation types.

Uses TypeAdapter to validate each Annotated type directly,
matching the project convention.
"""

import pytest
from pydantic import TypeAdapter, ValidationError

from ripestat_mcp.validation_types import (
    ASNStr,
    DomainStr,
    IPAddressStr,
    PrefixStr,
    ResourceStr,
)

# ---------------------------------------------------------------------------
# ASNStr
# ---------------------------------------------------------------------------

asn_adapter = TypeAdapter(ASNStr)


class TestASNStr:
    """Tests for ASN validation and normalization."""

    def test_plain_number(self) -> None:
        assert asn_adapter.validate_python("15169") == "15169"

    def test_as_prefix_uppercase(self) -> None:
        assert asn_adapter.validate_python("AS15169") == "15169"

    def test_as_prefix_lowercase(self) -> None:
        assert asn_adapter.validate_python("as3333") == "3333"

    def test_as_prefix_mixedcase(self) -> None:
        assert asn_adapter.validate_python("As13335") == "13335"

    def test_whitespace_stripped(self) -> None:
        assert asn_adapter.validate_python("  AS15169  ") == "15169"

    def test_min_asn(self) -> None:
        assert asn_adapter.validate_python("1") == "1"

    def test_max_asn(self) -> None:
        assert asn_adapter.validate_python("4294967295") == "4294967295"

    def test_zero_rejected(self) -> None:
        with pytest.raises(ValidationError):
            asn_adapter.validate_python("0")

    def test_negative_rejected(self) -> None:
        with pytest.raises(ValidationError):
            asn_adapter.validate_python("-1")

    def test_too_large_rejected(self) -> None:
        with pytest.raises(ValidationError):
            asn_adapter.validate_python("4294967296")

    def test_non_numeric_rejected(self) -> None:
        with pytest.raises(ValidationError):
            asn_adapter.validate_python("ASfoo")

    def test_empty_rejected(self) -> None:
        with pytest.raises(ValidationError):
            asn_adapter.validate_python("")

    def test_as_only_rejected(self) -> None:
        with pytest.raises(ValidationError):
            asn_adapter.validate_python("AS")


# ---------------------------------------------------------------------------
# IPAddressStr
# ---------------------------------------------------------------------------

ip_adapter = TypeAdapter(IPAddressStr)


class TestIPAddressStr:
    """Tests for IP address validation."""

    def test_valid_ipv4(self) -> None:
        assert ip_adapter.validate_python("8.8.8.8") == "8.8.8.8"

    def test_valid_ipv6(self) -> None:
        result = ip_adapter.validate_python("2001:4860:4860::8888")
        assert result == "2001:4860:4860::8888"

    def test_whitespace_stripped(self) -> None:
        assert ip_adapter.validate_python("  8.8.8.8  ") == "8.8.8.8"

    def test_ipv4_mapped_ipv6_normalized(self) -> None:
        assert ip_adapter.validate_python("::ffff:8.8.8.8") == "8.8.8.8"

    def test_private_ipv4_rejected(self) -> None:
        with pytest.raises(ValidationError):
            ip_adapter.validate_python("192.168.1.1")

    def test_private_10_rejected(self) -> None:
        with pytest.raises(ValidationError):
            ip_adapter.validate_python("10.0.0.1")

    def test_loopback_rejected(self) -> None:
        with pytest.raises(ValidationError):
            ip_adapter.validate_python("127.0.0.1")

    def test_link_local_rejected(self) -> None:
        with pytest.raises(ValidationError):
            ip_adapter.validate_python("169.254.0.1")

    def test_cidr_rejected(self) -> None:
        with pytest.raises(ValidationError):
            ip_adapter.validate_python("8.8.8.0/24")

    def test_garbage_rejected(self) -> None:
        with pytest.raises(ValidationError):
            ip_adapter.validate_python("not-an-ip")

    def test_ipv6_loopback_rejected(self) -> None:
        with pytest.raises(ValidationError):
            ip_adapter.validate_python("::1")

    def test_ipv6_link_local_rejected(self) -> None:
        with pytest.raises(ValidationError):
            ip_adapter.validate_python("fe80::1")

    def test_ipv6_private_rejected(self) -> None:
        with pytest.raises(ValidationError):
            ip_adapter.validate_python("fd00::1")

    def test_unspecified_rejected(self) -> None:
        with pytest.raises(ValidationError, match="private"):
            ip_adapter.validate_python("0.0.0.0")

    def test_multicast_rejected(self) -> None:
        with pytest.raises(ValidationError, match="multicast"):
            ip_adapter.validate_python("224.0.0.1")

    def test_documentation_rejected(self) -> None:
        with pytest.raises(ValidationError, match="private"):
            ip_adapter.validate_python("192.0.2.1")

    def test_cgnat_rejected(self) -> None:
        """CGNAT (100.64.0.0/10) is not globally routable."""
        with pytest.raises(ValidationError, match="not a globally routable"):
            ip_adapter.validate_python("100.64.0.1")


# ---------------------------------------------------------------------------
# PrefixStr
# ---------------------------------------------------------------------------

prefix_adapter = TypeAdapter(PrefixStr)


class TestPrefixStr:
    """Tests for CIDR prefix validation and normalization."""

    def test_valid_ipv4_prefix(self) -> None:
        assert prefix_adapter.validate_python("1.1.1.0/24") == "1.1.1.0/24"

    def test_valid_ipv6_prefix(self) -> None:
        assert prefix_adapter.validate_python("2001:4860::/32") == "2001:4860::/32"

    def test_host_bits_normalized(self) -> None:
        """strict=False normalizes host bits."""
        assert prefix_adapter.validate_python("1.1.1.1/24") == "1.1.1.0/24"

    def test_whitespace_stripped(self) -> None:
        assert prefix_adapter.validate_python("  1.1.1.0/24  ") == "1.1.1.0/24"

    def test_private_allowed(self) -> None:
        """Private ranges allowed — empty results are valid investigative info."""
        assert prefix_adapter.validate_python("192.168.0.0/16") == "192.168.0.0/16"

    def test_no_slash_rejected(self) -> None:
        with pytest.raises(ValidationError):
            prefix_adapter.validate_python("8.8.8.8")

    def test_garbage_rejected(self) -> None:
        with pytest.raises(ValidationError):
            prefix_adapter.validate_python("not-a-prefix/24")


# ---------------------------------------------------------------------------
# DomainStr
# ---------------------------------------------------------------------------

domain_adapter = TypeAdapter(DomainStr)


class TestDomainStr:
    """Tests for domain name validation."""

    def test_valid_domain(self) -> None:
        assert domain_adapter.validate_python("example.com") == "example.com"

    def test_subdomain(self) -> None:
        assert domain_adapter.validate_python("www.example.com") == "www.example.com"

    def test_uppercase_lowered(self) -> None:
        assert domain_adapter.validate_python("EXAMPLE.COM") == "example.com"

    def test_whitespace_stripped(self) -> None:
        assert domain_adapter.validate_python("  example.com  ") == "example.com"

    def test_empty_rejected(self) -> None:
        with pytest.raises(ValidationError):
            domain_adapter.validate_python("")

    def test_spaces_rejected(self) -> None:
        with pytest.raises(ValidationError):
            domain_adapter.validate_python("exam ple.com")

    def test_tab_rejected(self) -> None:
        with pytest.raises(ValidationError):
            domain_adapter.validate_python("exam\tple.com")

    def test_newline_rejected(self) -> None:
        with pytest.raises(ValidationError):
            domain_adapter.validate_python("exam\nple.com")

    def test_no_dot_rejected(self) -> None:
        with pytest.raises(ValidationError):
            domain_adapter.validate_python("localhost")


# ---------------------------------------------------------------------------
# ResourceStr
# ---------------------------------------------------------------------------

resource_adapter = TypeAdapter(ResourceStr)


class TestResourceStr:
    """Tests for generic resource validation (sequential sub-validators)."""

    def test_asn_accepted(self) -> None:
        assert resource_adapter.validate_python("AS15169") == "15169"

    def test_ip_accepted(self) -> None:
        assert resource_adapter.validate_python("8.8.8.8") == "8.8.8.8"

    def test_prefix_accepted(self) -> None:
        assert resource_adapter.validate_python("1.1.1.0/24") == "1.1.1.0/24"

    def test_domain_accepted(self) -> None:
        assert resource_adapter.validate_python("example.com") == "example.com"

    def test_garbage_rejected(self) -> None:
        with pytest.raises(ValidationError):
            resource_adapter.validate_python("!!!invalid!!!")

    def test_empty_rejected(self) -> None:
        with pytest.raises(ValidationError):
            resource_adapter.validate_python("")

    def test_asn_priority_over_domain(self) -> None:
        """ASN is tried first, so 'AS15169' resolves as ASN, not domain."""
        result = resource_adapter.validate_python("AS15169")
        assert result == "15169"

    def test_private_ip_falls_through_to_prefix(self) -> None:
        """Private IPs are rejected by IP validator but '10.0.0.0/8' is a valid prefix."""
        result = resource_adapter.validate_python("10.0.0.0/8")
        assert result == "10.0.0.0/8"

    def test_private_ip_not_accepted_as_domain(self) -> None:
        """Bare private IPs re-raise actionable error, not generic fallthrough."""
        with pytest.raises(ValidationError, match="private"):
            resource_adapter.validate_python("10.0.0.1")

    def test_loopback_ip_not_accepted_as_domain(self) -> None:
        """Loopback IPs re-raise actionable error, not generic fallthrough."""
        with pytest.raises(ValidationError, match="loopback"):
            resource_adapter.validate_python("127.0.0.1")

    def test_invalid_prefix_not_accepted_as_domain(self) -> None:
        """Invalid CIDR like 8.8.8.0/33 must not fall through to domain."""
        with pytest.raises(ValidationError, match="CIDR"):
            resource_adapter.validate_python("8.8.8.0/33")

    def test_path_like_not_accepted_as_domain(self) -> None:
        """Strings with '/' like 'example.com/path' rejected as invalid prefix."""
        with pytest.raises(ValidationError, match="CIDR"):
            resource_adapter.validate_python("example.com/path")

    def test_invalid_asn_preserves_error(self) -> None:
        """AS0 is clearly ASN-shaped — re-raise ASN error, not generic."""
        with pytest.raises(ValidationError, match="outside the valid range"):
            resource_adapter.validate_python("AS0")

    def test_out_of_range_asn_preserves_error(self) -> None:
        """AS4294967296 exceeds max — re-raise ASN error."""
        with pytest.raises(ValidationError, match="outside the valid range"):
            resource_adapter.validate_python("AS4294967296")

    def test_numeric_only_preserves_asn_error(self) -> None:
        """All-digit '0' is ASN-shaped — re-raise ASN error."""
        with pytest.raises(ValidationError, match="outside the valid range"):
            resource_adapter.validate_python("0")

    def test_invalid_dotted_quad_not_accepted_as_domain(self) -> None:
        """Invalid IPv4-like '999.999.999.999' must not become a domain."""
        with pytest.raises(ValidationError, match="Invalid IP"):
            resource_adapter.validate_python("999.999.999.999")
