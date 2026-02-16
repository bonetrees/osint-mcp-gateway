"""Pydantic-based validation types for Shodan MCP tool parameters.

This module defines reusable ``Annotated`` types that FastMCP applies
automatically when tool functions declare them in their signatures.
Validation runs *before* the tool body executes — invalid inputs never
reach business logic.

Types:
    IPv4Str  — validated IPv4 address string
    QueryStr — non-empty search query string (max 1000 chars)
    ClampedLimit — integer silently clamped to [1, 100]
"""

import ipaddress
from typing import Annotated

from pydantic import AfterValidator


# ---------------------------------------------------------------------------
# IPv4Str
# ---------------------------------------------------------------------------


def validate_ipv4(value: str) -> str:
    """Validate that *value* is a well-formed IPv4 address.

    Args:
        value: String to validate.

    Returns:
        The original string, unchanged, if valid.

    Raises:
        ValueError: If *value* is not a valid IPv4 address.
    """
    if not value:
        raise ValueError("IP address is required")
    try:
        ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        raise ValueError(f"Invalid IPv4 address format: {value}") from None
    return value


IPv4Str = Annotated[str, AfterValidator(validate_ipv4)]
"""A string that must be a valid IPv4 address."""


# ---------------------------------------------------------------------------
# QueryStr
# ---------------------------------------------------------------------------

_QUERY_MAX_LENGTH: int = 1000


def validate_query(value: str) -> str:
    """Validate a Shodan search query string.

    Args:
        value: Query string to validate.

    Returns:
        The original string, unchanged, if valid.

    Raises:
        ValueError: If *value* is empty, whitespace-only, or too long.
    """
    if not value or not value.strip():
        raise ValueError("Search query is required")
    if len(value) > _QUERY_MAX_LENGTH:
        raise ValueError(
            f"Search query too long ({len(value)} characters, max {_QUERY_MAX_LENGTH})"
        )
    return value


QueryStr = Annotated[str, AfterValidator(validate_query)]
"""A non-empty search query string (max 1000 characters)."""


# ---------------------------------------------------------------------------
# ClampedLimit
# ---------------------------------------------------------------------------

_LIMIT_MIN: int = 1
_LIMIT_MAX: int = 100
_LIMIT_DEFAULT: int = 10


def clamp_limit(value: int) -> int:
    """Clamp *value* to ``[1, 100]``.

    Values outside the range are silently adjusted to the nearest bound.

    Args:
        value: Limit value to clamp.

    Returns:
        Clamped integer within [1, 100].
    """
    return max(_LIMIT_MIN, min(value, _LIMIT_MAX))


ClampedLimit = Annotated[int, AfterValidator(clamp_limit)]
"""An integer silently clamped to [1, 100]."""
