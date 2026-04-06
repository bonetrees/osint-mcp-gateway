"""Pydantic-based validation types for OTX MCP tool parameters.

Types:
    PulseIdStr       — validated 24-character alphanumeric pulse ID
    TLPStr           — validated TLP level (white/green/amber/red)
    ISODatetimeStr   — validated ISO 8601 datetime string
    IndicatorLimit   — integer silently clamped to [1, 500]
    SearchLimit      — integer silently clamped to [1, 25]
    SubscriptionLimit — integer silently clamped to [1, 50]
"""

import re
from datetime import datetime
from typing import Annotated

from pydantic import AfterValidator


# ---------------------------------------------------------------------------
# PulseIdStr
# ---------------------------------------------------------------------------

_PULSE_ID_RE = re.compile(r"^[0-9a-zA-Z]{24}$")


def validate_pulse_id(value: str) -> str:
    """Validate that *value* is a 24-character alphanumeric pulse ID.

    Args:
        value: String to validate.

    Returns:
        The stripped string if valid.

    Raises:
        ValueError: If *value* is not a valid pulse ID.
    """
    value = value.strip()
    if not _PULSE_ID_RE.match(value):
        raise ValueError(
            f"Invalid pulse ID: '{value}'. Must be a 24-character "
            "alphanumeric string (e.g., '58f15111d3bb0b0b8ac54662')"
        )
    return value


PulseIdStr = Annotated[str, AfterValidator(validate_pulse_id)]
"""A string that must be a valid 24-character alphanumeric OTX pulse ID."""


# ---------------------------------------------------------------------------
# TLPStr
# ---------------------------------------------------------------------------

_VALID_TLP = {"white", "green", "amber", "red"}


def validate_tlp(value: str) -> str:
    """Validate that *value* is a valid TLP level.

    Case-insensitive; lowercased on output.

    Args:
        value: String to validate.

    Returns:
        The lowercased TLP string.

    Raises:
        ValueError: If *value* is not a valid TLP level.
    """
    value = value.strip().lower()
    if value not in _VALID_TLP:
        raise ValueError(
            f"Invalid TLP: '{value}'. Must be one of: white, green, amber, red"
        )
    return value


TLPStr = Annotated[str, AfterValidator(validate_tlp)]
"""A string that must be a valid TLP level (white/green/amber/red)."""


# ---------------------------------------------------------------------------
# ISODatetimeStr
# ---------------------------------------------------------------------------


def validate_iso_datetime(value: str) -> str:
    """Validate that *value* is a valid ISO 8601 datetime string.

    Parses via ``datetime.fromisoformat()`` to validate, but returns
    the original string — the SDK accepts ISO strings directly.

    Args:
        value: String to validate.

    Returns:
        The stripped string if valid.

    Raises:
        ValueError: If *value* is not a valid ISO 8601 datetime.
    """
    value = value.strip()
    try:
        datetime.fromisoformat(value)
    except (ValueError, TypeError) as exc:
        raise ValueError(
            f"Invalid datetime: '{value}'. Must be ISO 8601 format "
            "(e.g., '2025-01-15T00:00:00')"
        ) from exc
    return value


ISODatetimeStr = Annotated[str, AfterValidator(validate_iso_datetime)]
"""A string that must be a valid ISO 8601 datetime."""


# ---------------------------------------------------------------------------
# ClampedLimit factory
# ---------------------------------------------------------------------------


def clamped_limit(min_val: int, max_val: int) -> type[int]:
    """Create a Pydantic Annotated type that clamps an int to [min_val, max_val].

    Values outside the range are silently adjusted to the nearest bound.

    Args:
        min_val: Minimum allowed value.
        max_val: Maximum allowed value.

    Returns:
        An ``Annotated[int, AfterValidator(...)]`` type.
    """

    def _clamp(v: int) -> int:
        return max(min_val, min(v, max_val))

    return Annotated[int, AfterValidator(_clamp)]


IndicatorLimit = clamped_limit(1, 500)
"""An integer silently clamped to [1, 500] — for pulse_indicators."""

SearchLimit = clamped_limit(1, 25)
"""An integer silently clamped to [1, 25] — for search_pulses, my_pulses."""

SubscriptionLimit = clamped_limit(1, 50)
"""An integer silently clamped to [1, 50] — for subscribed_pulses."""
