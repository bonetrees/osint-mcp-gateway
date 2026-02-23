"""Tests for validation_types.py — all 8 Annotated types."""

import pytest
from pydantic import TypeAdapter, ValidationError

from dns_osint_mcp.validation_types import (
    ClampedTestCount,
    ClampedWorkers,
    DomainList,
    DomainStr,
    IPList,
    IPv4Str,
    RecordTypeStr,
    ResolverTypeStr,
)


# ---------------------------------------------------------------------------
# DomainStr
# ---------------------------------------------------------------------------
class TestDomainStr:
    ta = TypeAdapter(DomainStr)

    @pytest.mark.parametrize(
        "value",
        [
            "example.com",
            "sub.domain.co.uk",
            "xn--nxasmq6b.example.com",  # punycode
            "example.com.",  # trailing dot (FQDN)
            "a.b",  # minimal two-label domain
            "123.456.com",  # numeric labels are valid
        ],
    )
    def test_valid(self, value):
        result = self.ta.validate_python(value)
        assert isinstance(result, str)
        assert not result.endswith(".")

    @pytest.mark.parametrize(
        "value",
        [
            "localhost",  # bare TLD / single label
            "example .com",  # space
            "",  # empty
            "..",  # double dot only
            "-example.com",  # leading hyphen
            "example-.com",  # trailing hyphen
            "example..com",  # empty label (double dot)
            "example\n.com",  # embedded newline
            "example\r.com",  # embedded carriage return
            "example.com..",  # multiple trailing dots
        ],
    )
    def test_invalid(self, value):
        with pytest.raises(ValidationError):
            self.ta.validate_python(value)

    def test_ip_like_domain_accepted(self):
        """Permissive validator accepts IP-like strings (4 numeric labels)."""
        result = self.ta.validate_python("192.168.1.1")
        assert result == "192.168.1.1"

    def test_normalization_uppercase(self):
        assert self.ta.validate_python("EXAMPLE.COM") == "example.com"

    def test_normalization_trailing_dot(self):
        assert self.ta.validate_python("example.com.") == "example.com"

    def test_normalization_combined(self):
        assert self.ta.validate_python("  EXAMPLE.COM.  ") == "example.com"


# ---------------------------------------------------------------------------
# IPv4Str
# ---------------------------------------------------------------------------
class TestIPv4Str:
    ta = TypeAdapter(IPv4Str)

    @pytest.mark.parametrize(
        "value",
        [
            "8.8.8.8",
            "0.0.0.0",
            "255.255.255.255",
            "192.168.1.1",
            "10.0.0.1",
        ],
    )
    def test_valid(self, value):
        assert self.ta.validate_python(value) == value

    @pytest.mark.parametrize(
        "value",
        [
            "256.0.0.1",  # octet > 255
            "1.2.3",  # wrong count
            "1.2.3.4.5",  # too many octets
            "a.b.c.d",  # non-numeric
            "2001:db8::1",  # IPv6
            "",  # empty
            "010.0.0.1",  # leading zeros (octal ambiguity)
            "192.168.001.1",  # leading zeros
            "1.2.3. 4",  # embedded whitespace in octet
            "1.2.3.+4",  # sign character in octet
        ],
    )
    def test_invalid(self, value):
        with pytest.raises(ValidationError):
            self.ta.validate_python(value)

    def test_strips_whitespace(self):
        assert self.ta.validate_python("  8.8.8.8  ") == "8.8.8.8"


# ---------------------------------------------------------------------------
# RecordTypeStr
# ---------------------------------------------------------------------------
class TestRecordTypeStr:
    ta = TypeAdapter(RecordTypeStr)

    @pytest.mark.parametrize(
        "value",
        ["A", "AAAA", "MX", "TXT", "NS", "SOA", "CNAME", "CAA", "SRV", "PTR"],
    )
    def test_all_valid_uppercase(self, value):
        assert self.ta.validate_python(value) == value

    @pytest.mark.parametrize(
        "value",
        ["a", "aaaa", "mx", "txt", "ns", "soa", "cname", "caa", "srv", "ptr"],
    )
    def test_all_valid_lowercase(self, value):
        assert self.ta.validate_python(value) == value.upper()

    @pytest.mark.parametrize(
        "value",
        ["DNSSEC", "SPF", "ANY", "", "AXFR"],
    )
    def test_invalid(self, value):
        with pytest.raises(ValidationError):
            self.ta.validate_python(value)

    def test_normalization(self):
        assert self.ta.validate_python("mx") == "MX"
        assert self.ta.validate_python("  Txt  ") == "TXT"


# ---------------------------------------------------------------------------
# ResolverTypeStr
# ---------------------------------------------------------------------------
class TestResolverTypeStr:
    ta = TypeAdapter(ResolverTypeStr)

    @pytest.mark.parametrize(
        "value",
        ["system", "public", "google", "cloudflare", "quad9", "opendns"],
    )
    def test_all_valid(self, value):
        assert self.ta.validate_python(value) == value

    @pytest.mark.parametrize(
        "value",
        ["SYSTEM", "Google", "CLOUDFLARE"],
    )
    def test_normalization(self, value):
        assert self.ta.validate_python(value) == value.lower()

    @pytest.mark.parametrize(
        "value",
        ["custom", "adguard", "", "1.1.1.1"],
    )
    def test_invalid(self, value):
        with pytest.raises(ValidationError):
            self.ta.validate_python(value)


# ---------------------------------------------------------------------------
# ClampedWorkers
# ---------------------------------------------------------------------------
class TestClampedWorkers:
    ta = TypeAdapter(ClampedWorkers)

    def test_clamp_zero(self):
        assert self.ta.validate_python(0) == 1

    def test_clamp_negative(self):
        assert self.ta.validate_python(-5) == 1

    def test_clamp_over_max(self):
        assert self.ta.validate_python(100) == 50

    def test_within_range(self):
        assert self.ta.validate_python(10) == 10

    def test_boundary_low(self):
        assert self.ta.validate_python(1) == 1

    def test_boundary_high(self):
        assert self.ta.validate_python(50) == 50


# ---------------------------------------------------------------------------
# ClampedTestCount
# ---------------------------------------------------------------------------
class TestClampedTestCount:
    ta = TypeAdapter(ClampedTestCount)

    def test_clamp_zero(self):
        assert self.ta.validate_python(0) == 1

    def test_clamp_over_max(self):
        assert self.ta.validate_python(15) == 10

    def test_within_range(self):
        assert self.ta.validate_python(5) == 5

    def test_boundary_low(self):
        assert self.ta.validate_python(1) == 1

    def test_boundary_high(self):
        assert self.ta.validate_python(10) == 10


# ---------------------------------------------------------------------------
# DomainList
# ---------------------------------------------------------------------------
class TestDomainList:
    ta = TypeAdapter(DomainList)

    def test_empty_list(self):
        assert self.ta.validate_python([]) == []

    def test_at_limit(self):
        domains = [f"d{i}.example.com" for i in range(500)]
        assert len(self.ta.validate_python(domains)) == 500

    def test_over_limit(self):
        domains = [f"d{i}.example.com" for i in range(501)]
        with pytest.raises(ValidationError):
            self.ta.validate_python(domains)

    def test_no_individual_validation(self):
        """Individual items are NOT validated — that's the tool's job."""
        result = self.ta.validate_python(["not-a-domain", "also bad"])
        assert len(result) == 2


# ---------------------------------------------------------------------------
# IPList
# ---------------------------------------------------------------------------
class TestIPList:
    ta = TypeAdapter(IPList)

    def test_empty_list(self):
        assert self.ta.validate_python([]) == []

    def test_at_limit(self):
        ips = [f"10.0.{i // 256}.{i % 256}" for i in range(500)]
        assert len(self.ta.validate_python(ips)) == 500

    def test_over_limit(self):
        ips = [f"10.0.{i // 256}.{i % 256}" for i in range(501)]
        with pytest.raises(ValidationError):
            self.ta.validate_python(ips)

    def test_no_individual_validation(self):
        """Individual items are NOT validated — that's the tool's job."""
        result = self.ta.validate_python(["not-an-ip", "also bad"])
        assert len(result) == 2
