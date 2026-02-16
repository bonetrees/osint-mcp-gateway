"""Tests for shodan_mcp.validation_types module.

Uses Pydantic TypeAdapter to simulate how FastMCP validates tool inputs.
Each TypeAdapter.validate_python() call mirrors what happens when FastMCP
receives a tool call and validates its arguments against the annotated types.
"""

import pytest
from pydantic import TypeAdapter, ValidationError

from shodan_mcp.validation_types import IPv4Str, QueryStr, ClampedLimit


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

ipv4_ta = TypeAdapter(IPv4Str)
query_ta = TypeAdapter(QueryStr)
limit_ta = TypeAdapter(ClampedLimit)


# ---------------------------------------------------------------------------
# IPv4Str
# ---------------------------------------------------------------------------


class TestIPv4Str:
    """Tests for the IPv4Str validated type."""

    def test_valid_ipv4(self):
        assert ipv4_ta.validate_python("8.8.8.8") == "8.8.8.8"

    def test_valid_ipv4_localhost(self):
        assert ipv4_ta.validate_python("127.0.0.1") == "127.0.0.1"

    def test_valid_ipv4_private(self):
        assert ipv4_ta.validate_python("192.168.1.1") == "192.168.1.1"

    def test_valid_ipv4_zeros(self):
        assert ipv4_ta.validate_python("0.0.0.0") == "0.0.0.0"

    def test_valid_ipv4_broadcast(self):
        assert ipv4_ta.validate_python("255.255.255.255") == "255.255.255.255"

    def test_empty_string_rejected(self):
        with pytest.raises(ValidationError, match="IP address is required"):
            ipv4_ta.validate_python("")

    def test_invalid_octet_out_of_range(self):
        with pytest.raises(ValidationError, match="Invalid IPv4 address format"):
            ipv4_ta.validate_python("999.999.999.999")

    def test_invalid_too_few_octets(self):
        with pytest.raises(ValidationError, match="Invalid IPv4 address format"):
            ipv4_ta.validate_python("192.168.1")

    def test_invalid_too_many_octets(self):
        with pytest.raises(ValidationError, match="Invalid IPv4 address format"):
            ipv4_ta.validate_python("192.168.1.1.1")

    def test_invalid_non_numeric(self):
        with pytest.raises(ValidationError, match="Invalid IPv4 address format"):
            ipv4_ta.validate_python("not.an.ip.addr")

    def test_ipv6_rejected(self):
        with pytest.raises(ValidationError, match="Invalid IPv4 address format"):
            ipv4_ta.validate_python("::1")

    def test_ipv6_full_rejected(self):
        with pytest.raises(ValidationError, match="Invalid IPv4 address format"):
            ipv4_ta.validate_python("2001:0db8:85a3:0000:0000:8a2e:0370:7334")

    def test_invalid_with_port(self):
        with pytest.raises(ValidationError, match="Invalid IPv4 address format"):
            ipv4_ta.validate_python("8.8.8.8:53")

    def test_invalid_with_leading_spaces(self):
        with pytest.raises(ValidationError, match="Invalid IPv4 address format"):
            ipv4_ta.validate_python(" 8.8.8.8")

    def test_error_message_includes_input(self):
        with pytest.raises(ValidationError, match="bad-ip"):
            ipv4_ta.validate_python("bad-ip")


# ---------------------------------------------------------------------------
# QueryStr
# ---------------------------------------------------------------------------


class TestQueryStr:
    """Tests for the QueryStr validated type."""

    def test_valid_query(self):
        assert query_ta.validate_python("apache port:80") == "apache port:80"

    def test_valid_single_word(self):
        assert query_ta.validate_python("nginx") == "nginx"

    def test_valid_with_special_chars(self):
        assert (
            query_ta.validate_python("product:apache country:US")
            == "product:apache country:US"
        )

    def test_empty_string_rejected(self):
        with pytest.raises(ValidationError, match="Search query is required"):
            query_ta.validate_python("")

    def test_whitespace_only_rejected(self):
        with pytest.raises(ValidationError, match="Search query is required"):
            query_ta.validate_python("   ")

    def test_tabs_only_rejected(self):
        with pytest.raises(ValidationError, match="Search query is required"):
            query_ta.validate_python("\t\t")

    def test_newlines_only_rejected(self):
        with pytest.raises(ValidationError, match="Search query is required"):
            query_ta.validate_python("\n\n")

    def test_valid_query_with_surrounding_whitespace(self):
        assert query_ta.validate_python("  apache  ") == "  apache  "

    def test_query_at_max_length(self):
        query = "a" * 1000
        assert query_ta.validate_python(query) == query

    def test_query_exceeds_max_length(self):
        query = "a" * 1001
        with pytest.raises(ValidationError, match="too long"):
            query_ta.validate_python(query)

    def test_query_length_in_error_message(self):
        query = "a" * 1001
        with pytest.raises(ValidationError, match="1001"):
            query_ta.validate_python(query)


# ---------------------------------------------------------------------------
# ClampedLimit
# ---------------------------------------------------------------------------


class TestClampedLimit:
    """Tests for the ClampedLimit validated type."""

    def test_value_in_range(self):
        assert limit_ta.validate_python(50) == 50

    def test_minimum_boundary(self):
        assert limit_ta.validate_python(1) == 1

    def test_maximum_boundary(self):
        assert limit_ta.validate_python(100) == 100

    def test_below_minimum_clamped(self):
        assert limit_ta.validate_python(0) == 1

    def test_negative_clamped_to_min(self):
        assert limit_ta.validate_python(-5) == 1

    def test_above_maximum_clamped(self):
        assert limit_ta.validate_python(150) == 100

    def test_large_value_clamped(self):
        assert limit_ta.validate_python(999999) == 100

    def test_string_coerced_to_int(self):
        """Pydantic coerces string integers natively."""
        assert limit_ta.validate_python("25") == 25

    def test_string_coerced_then_clamped(self):
        """Pydantic coerces '200' to 200, then AfterValidator clamps to 100."""
        assert limit_ta.validate_python("200") == 100
