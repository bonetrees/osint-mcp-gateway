"""Tests for shodan_mcp.validators module."""

import pytest

from shodan_mcp.validators import (
    validate_ip,
    validate_query,
    validate_limit,
    coerce_bool,
    coerce_int,
)


class TestValidateIp:
    """Tests for validate_ip."""

    def test_valid_ipv4(self):
        assert validate_ip("8.8.8.8") == (True, None)

    def test_valid_ipv4_localhost(self):
        assert validate_ip("127.0.0.1") == (True, None)

    def test_valid_ipv4_private(self):
        assert validate_ip("192.168.1.1") == (True, None)

    def test_valid_ipv4_zeros(self):
        assert validate_ip("0.0.0.0") == (True, None)

    def test_valid_ipv4_broadcast(self):
        assert validate_ip("255.255.255.255") == (True, None)

    def test_none_returns_required_error(self):
        is_valid, error = validate_ip(None)
        assert is_valid is False
        assert error == "IP address is required"

    def test_empty_string_returns_required_error(self):
        is_valid, error = validate_ip("")
        assert is_valid is False
        assert error == "IP address is required"

    def test_invalid_octet_out_of_range(self):
        is_valid, error = validate_ip("999.999.999.999")
        assert is_valid is False
        assert "Invalid IPv4 address format" in error

    def test_invalid_too_few_octets(self):
        is_valid, error = validate_ip("192.168.1")
        assert is_valid is False
        assert "Invalid IPv4 address format" in error

    def test_invalid_too_many_octets(self):
        is_valid, error = validate_ip("192.168.1.1.1")
        assert is_valid is False
        assert "Invalid IPv4 address format" in error

    def test_invalid_non_numeric(self):
        is_valid, error = validate_ip("not.an.ip.addr")
        assert is_valid is False
        assert "Invalid IPv4 address format" in error

    def test_ipv6_rejected(self):
        is_valid, error = validate_ip("::1")
        assert is_valid is False
        assert "Invalid IPv4 address format" in error

    def test_ipv6_full_rejected(self):
        is_valid, error = validate_ip("2001:0db8:85a3:0000:0000:8a2e:0370:7334")
        assert is_valid is False
        assert "Invalid IPv4 address format" in error

    def test_invalid_with_port(self):
        is_valid, error = validate_ip("8.8.8.8:53")
        assert is_valid is False
        assert "Invalid IPv4 address format" in error

    def test_invalid_with_leading_spaces(self):
        is_valid, error = validate_ip(" 8.8.8.8")
        assert is_valid is False
        assert "Invalid IPv4 address format" in error

    def test_error_message_includes_input(self):
        _, error = validate_ip("bad-ip")
        assert "bad-ip" in error


class TestValidateQuery:
    """Tests for validate_query."""

    def test_valid_query(self):
        assert validate_query("apache port:80") == (True, None)

    def test_valid_single_word(self):
        assert validate_query("nginx") == (True, None)

    def test_valid_with_special_chars(self):
        assert validate_query("product:apache country:US") == (True, None)

    def test_none_returns_required_error(self):
        is_valid, error = validate_query(None)
        assert is_valid is False
        assert error == "Search query is required"

    def test_empty_string_returns_required_error(self):
        is_valid, error = validate_query("")
        assert is_valid is False
        assert error == "Search query is required"

    def test_whitespace_only_returns_required_error(self):
        is_valid, error = validate_query("   ")
        assert is_valid is False
        assert error == "Search query is required"

    def test_tabs_only_returns_required_error(self):
        is_valid, error = validate_query("\t\t")
        assert is_valid is False
        assert error == "Search query is required"

    def test_newlines_only_returns_required_error(self):
        is_valid, error = validate_query("\n\n")
        assert is_valid is False
        assert error == "Search query is required"

    def test_valid_query_with_surrounding_whitespace(self):
        assert validate_query("  apache  ") == (True, None)

    def test_non_string_int_returns_type_error(self):
        is_valid, error = validate_query(123)
        assert is_valid is False
        assert error == "Search query must be a string"

    def test_non_string_list_returns_type_error(self):
        is_valid, error = validate_query(["apache"])
        assert is_valid is False
        assert error == "Search query must be a string"

    def test_query_at_max_length(self):
        query = "a" * 1000
        assert validate_query(query) == (True, None)

    def test_query_exceeds_max_length(self):
        query = "a" * 1001
        is_valid, error = validate_query(query)
        assert is_valid is False
        assert "too long" in error
        assert "1001" in error
        assert "1000" in error

    def test_query_custom_max_length(self):
        query = "a" * 50
        assert validate_query(query, max_length=50) == (True, None)
        is_valid, error = validate_query(query, max_length=49)
        assert is_valid is False
        assert "too long" in error


class TestValidateLimit:
    """Tests for validate_limit."""

    def test_none_returns_default(self):
        assert validate_limit(None) == 10

    def test_value_in_range(self):
        assert validate_limit(50) == 50

    def test_minimum_boundary(self):
        assert validate_limit(1) == 1

    def test_maximum_boundary(self):
        assert validate_limit(100) == 100

    def test_below_minimum_clamped(self):
        assert validate_limit(0) == 1

    def test_negative_clamped_to_min(self):
        assert validate_limit(-5) == 1

    def test_above_maximum_clamped(self):
        assert validate_limit(150) == 100

    def test_custom_min_max(self):
        assert validate_limit(25, min_val=1, max_val=50) == 25

    def test_custom_min_max_clamp_above(self):
        assert validate_limit(75, min_val=1, max_val=50) == 50

    def test_custom_min_max_clamp_below(self):
        assert validate_limit(0, min_val=5, max_val=50) == 5

    def test_exact_min_val(self):
        assert validate_limit(5, min_val=5, max_val=50) == 5

    def test_exact_max_val(self):
        assert validate_limit(50, min_val=5, max_val=50) == 50

    def test_large_value_clamped(self):
        assert validate_limit(999999) == 100


class TestCoerceBool:
    """Tests for coerce_bool."""

    def test_bool_true_passthrough(self):
        assert coerce_bool(True, "flag") is True

    def test_bool_false_passthrough(self):
        assert coerce_bool(False, "flag") is False

    def test_string_true(self):
        assert coerce_bool("true", "flag") is True

    def test_string_false(self):
        assert coerce_bool("false", "flag") is False

    def test_string_yes_no(self):
        assert coerce_bool("yes", "flag") is True
        assert coerce_bool("no", "flag") is False

    def test_string_one_zero(self):
        assert coerce_bool("1", "flag") is True
        assert coerce_bool("0", "flag") is False

    def test_string_case_insensitive(self):
        assert coerce_bool("TRUE", "flag") is True
        assert coerce_bool("False", "flag") is False

    def test_string_with_whitespace(self):
        assert coerce_bool("  true  ", "flag") is True

    def test_int_one(self):
        assert coerce_bool(1, "flag") is True

    def test_int_zero(self):
        assert coerce_bool(0, "flag") is False

    def test_int_other_raises(self):
        with pytest.raises(ValueError, match="flag"):
            coerce_bool(2, "flag")

    def test_invalid_string_raises(self):
        with pytest.raises(ValueError, match="flag"):
            coerce_bool("maybe", "flag")

    def test_none_raises(self):
        with pytest.raises(ValueError, match="flag"):
            coerce_bool(None, "flag")

    def test_list_raises(self):
        with pytest.raises(ValueError, match="flag"):
            coerce_bool([], "flag")


class TestCoerceInt:
    """Tests for coerce_int."""

    def test_int_passthrough(self):
        assert coerce_int(10, "limit") == 10

    def test_string_number(self):
        assert coerce_int("25", "limit") == 25

    def test_string_negative(self):
        assert coerce_int("-1", "limit") == -1

    def test_invalid_string_raises(self):
        with pytest.raises(ValueError, match="limit"):
            coerce_int("abc", "limit")

    def test_bool_rejected(self):
        with pytest.raises(TypeError, match="limit"):
            coerce_int(True, "limit")

    def test_none_raises(self):
        with pytest.raises(TypeError, match="limit"):
            coerce_int(None, "limit")

    def test_float_raises(self):
        with pytest.raises(TypeError, match="limit"):
            coerce_int(3.14, "limit")
