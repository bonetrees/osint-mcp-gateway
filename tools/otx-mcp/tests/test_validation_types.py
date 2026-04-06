"""Tests for OTX MCP validation types.

Uses ``TypeAdapter.validate_python()`` to simulate how FastMCP validates
tool parameters before the tool function executes.
"""

import pytest
from pydantic import TypeAdapter, ValidationError

from otx_mcp.validation_types import (
    PulseIdStr,
    TLPStr,
    ISODatetimeStr,
    IndicatorLimit,
    SearchLimit,
    SubscriptionLimit,
)


# ---------------------------------------------------------------------------
# PulseIdStr
# ---------------------------------------------------------------------------

_pulse_id_adapter = TypeAdapter(PulseIdStr)


class TestPulseIdStr:
    """Tests for PulseIdStr validation."""

    def test_valid_24_char_hex(self) -> None:
        result = _pulse_id_adapter.validate_python("58f15111d3bb0b0b8ac54662")
        assert result == "58f15111d3bb0b0b8ac54662"

    def test_valid_24_char_alphanumeric(self) -> None:
        result = _pulse_id_adapter.validate_python("AbCdEf1234567890AbCdEf12")
        assert result == "AbCdEf1234567890AbCdEf12"

    def test_strips_whitespace(self) -> None:
        result = _pulse_id_adapter.validate_python("  58f15111d3bb0b0b8ac54662  ")
        assert result == "58f15111d3bb0b0b8ac54662"

    def test_too_short(self) -> None:
        with pytest.raises(ValidationError, match="Invalid pulse ID"):
            _pulse_id_adapter.validate_python("58f15111d3bb0b")

    def test_too_long(self) -> None:
        with pytest.raises(ValidationError, match="Invalid pulse ID"):
            _pulse_id_adapter.validate_python("58f15111d3bb0b0b8ac546621")

    def test_invalid_chars(self) -> None:
        with pytest.raises(ValidationError, match="Invalid pulse ID"):
            _pulse_id_adapter.validate_python("58f15111d3bb0b0b8ac5466!")

    def test_empty(self) -> None:
        with pytest.raises(ValidationError, match="Invalid pulse ID"):
            _pulse_id_adapter.validate_python("")


# ---------------------------------------------------------------------------
# TLPStr
# ---------------------------------------------------------------------------

_tlp_adapter = TypeAdapter(TLPStr)


class TestTLPStr:
    """Tests for TLPStr validation."""

    @pytest.mark.parametrize("value", ["white", "green", "amber", "red"])
    def test_valid_lowercase(self, value: str) -> None:
        assert _tlp_adapter.validate_python(value) == value

    @pytest.mark.parametrize(
        "value,expected",
        [("WHITE", "white"), ("Green", "green"), ("AMBER", "amber"), ("Red", "red")],
    )
    def test_case_insensitive(self, value: str, expected: str) -> None:
        assert _tlp_adapter.validate_python(value) == expected

    def test_strips_whitespace(self) -> None:
        assert _tlp_adapter.validate_python("  green  ") == "green"

    def test_invalid(self) -> None:
        with pytest.raises(ValidationError, match="Invalid TLP"):
            _tlp_adapter.validate_python("blue")

    def test_empty(self) -> None:
        with pytest.raises(ValidationError, match="Invalid TLP"):
            _tlp_adapter.validate_python("")


# ---------------------------------------------------------------------------
# ISODatetimeStr
# ---------------------------------------------------------------------------

_iso_adapter = TypeAdapter(ISODatetimeStr)


class TestISODatetimeStr:
    """Tests for ISODatetimeStr validation."""

    def test_full_datetime(self) -> None:
        result = _iso_adapter.validate_python("2025-01-15T00:00:00")
        assert result == "2025-01-15T00:00:00"

    def test_date_only(self) -> None:
        result = _iso_adapter.validate_python("2025-01-15")
        assert result == "2025-01-15"

    def test_with_timezone(self) -> None:
        result = _iso_adapter.validate_python("2025-01-15T12:30:00+00:00")
        assert result == "2025-01-15T12:30:00+00:00"

    def test_strips_whitespace(self) -> None:
        result = _iso_adapter.validate_python("  2025-01-15T00:00:00  ")
        assert result == "2025-01-15T00:00:00"

    def test_invalid_format(self) -> None:
        with pytest.raises(ValidationError, match="Invalid datetime"):
            _iso_adapter.validate_python("not-a-date")

    def test_empty(self) -> None:
        with pytest.raises(ValidationError, match="Invalid datetime"):
            _iso_adapter.validate_python("")


# ---------------------------------------------------------------------------
# ClampedLimit types
# ---------------------------------------------------------------------------

_indicator_limit_adapter = TypeAdapter(IndicatorLimit)
_search_limit_adapter = TypeAdapter(SearchLimit)
_subscription_limit_adapter = TypeAdapter(SubscriptionLimit)


class TestIndicatorLimit:
    """Tests for IndicatorLimit [1, 500]."""

    def test_within_range(self) -> None:
        assert _indicator_limit_adapter.validate_python(100) == 100

    def test_at_min(self) -> None:
        assert _indicator_limit_adapter.validate_python(1) == 1

    def test_at_max(self) -> None:
        assert _indicator_limit_adapter.validate_python(500) == 500

    def test_below_min(self) -> None:
        assert _indicator_limit_adapter.validate_python(0) == 1

    def test_above_max(self) -> None:
        assert _indicator_limit_adapter.validate_python(1000) == 500

    def test_negative(self) -> None:
        assert _indicator_limit_adapter.validate_python(-5) == 1


class TestSearchLimit:
    """Tests for SearchLimit [1, 25]."""

    def test_within_range(self) -> None:
        assert _search_limit_adapter.validate_python(10) == 10

    def test_at_min(self) -> None:
        assert _search_limit_adapter.validate_python(1) == 1

    def test_at_max(self) -> None:
        assert _search_limit_adapter.validate_python(25) == 25

    def test_below_min(self) -> None:
        assert _search_limit_adapter.validate_python(0) == 1

    def test_above_max(self) -> None:
        assert _search_limit_adapter.validate_python(100) == 25


class TestSubscriptionLimit:
    """Tests for SubscriptionLimit [1, 50]."""

    def test_within_range(self) -> None:
        assert _subscription_limit_adapter.validate_python(20) == 20

    def test_at_min(self) -> None:
        assert _subscription_limit_adapter.validate_python(1) == 1

    def test_at_max(self) -> None:
        assert _subscription_limit_adapter.validate_python(50) == 50

    def test_below_min(self) -> None:
        assert _subscription_limit_adapter.validate_python(0) == 1

    def test_above_max(self) -> None:
        assert _subscription_limit_adapter.validate_python(100) == 50
