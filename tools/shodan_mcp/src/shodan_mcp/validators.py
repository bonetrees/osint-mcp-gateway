"""Input validation utilities for Shodan tools.

This module provides validation functions for tool parameters. All validators
return a tuple of (is_valid, error_message) where error_message is None if valid.
This makes it easy to check validity and get user-friendly error messages.
"""

import ipaddress
from typing import Tuple, Optional


def validate_ip(ip: Optional[str]) -> Tuple[bool, Optional[str]]:
    """Validate IPv4 address format.

    Checks that the provided string is a valid IPv4 address. This uses Python's
    ipaddress module to perform RFC-compliant validation.

    Args:
        ip: IP address string to validate (can be None)

    Returns:
        Tuple of (is_valid, error_message) where error_message is None if valid

    Examples:
        >>> validate_ip("8.8.8.8")
        (True, None)
        >>> validate_ip("999.999.999.999")
        (False, "Invalid IPv4 address format: 999.999.999.999")
        >>> validate_ip(None)
        (False, "IP address is required")
        >>> validate_ip("")
        (False, "IP address is required")
    """
    if not ip:
        return (False, "IP address is required")

    try:
        # Validate it's a valid IPv4 address
        ipaddress.IPv4Address(ip)
        return (True, None)
    except ipaddress.AddressValueError:
        return (False, f"Invalid IPv4 address format: {ip}")


def validate_query(
    query: Optional[str], max_length: int = 1000
) -> Tuple[bool, Optional[str]]:
    """Validate search query string.

    Checks that a search query has been provided, is not empty or whitespace-only,
    and does not exceed the maximum length.

    Args:
        query: Search query to validate (can be None)
        max_length: Maximum allowed query length in characters (default: 1000)

    Returns:
        Tuple of (is_valid, error_message) where error_message is None if valid

    Examples:
        >>> validate_query("apache port:80")
        (True, None)
        >>> validate_query("   ")
        (False, "Search query is required")
        >>> validate_query("")
        (False, "Search query is required")
        >>> validate_query(None)
        (False, "Search query is required")
        >>> validate_query("a" * 1001)
        (False, "Search query too long (1001 characters, max 1000)")
    """
    if query is None:
        return (False, "Search query is required")

    if not isinstance(query, str):
        return (False, "Search query must be a string")

    if not query.strip():
        return (False, "Search query is required")

    if len(query) > max_length:
        return (
            False,
            f"Search query too long ({len(query)} characters, max {max_length})",
        )

    return (True, None)


_TRUTHY_STRINGS = {"true", "1", "yes", "y"}
_FALSY_STRINGS = {"false", "0", "no", "n"}


def coerce_bool(value: object, name: str) -> bool:
    """Coerce an MCP argument to a boolean.

    Handles bool, int (0/1), and common string representations.
    Raises ValueError for anything that cannot be unambiguously converted.

    Args:
        value: The value to coerce
        name: Argument name, used in error messages

    Returns:
        The coerced boolean value

    Examples:
        >>> coerce_bool(True, "flag")
        True
        >>> coerce_bool("false", "flag")
        False
        >>> coerce_bool(1, "flag")
        True
    """
    if isinstance(value, bool):
        return value

    if isinstance(value, str):
        normalised = value.strip().lower()
        if normalised in _TRUTHY_STRINGS:
            return True
        if normalised in _FALSY_STRINGS:
            return False
        raise ValueError(
            f"Invalid value for '{name}': {value!r}. "
            "Expected 'true'/'false', 'yes'/'no', or '1'/'0'."
        )

    if isinstance(value, int):
        if value in (0, 1):
            return bool(value)
        raise ValueError(
            f"Invalid integer for '{name}': {value!r}. Only 0 or 1 are allowed."
        )

    raise ValueError(
        f"Invalid type for '{name}': {type(value).__name__}. "
        "Expected bool, str, or int."
    )


def coerce_int(value: object, name: str) -> int:
    """Coerce an MCP argument to an integer.

    Handles int and string representations. Rejects all other types (including bool).
    Raises ValueError for invalid strings and TypeError for unsupported types.

    Args:
        value: The value to coerce
        name: Argument name, used in error messages

    Returns:
        The coerced integer value

    Examples:
        >>> coerce_int(10, "limit")
        10
        >>> coerce_int("25", "limit")
        25
    """
    if isinstance(value, bool):
        raise TypeError(f"Invalid type for '{name}': bool is not a valid integer.")

    if isinstance(value, int):
        return value

    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            raise ValueError(
                f"Invalid value for '{name}': {value!r}. Expected an integer."
            ) from None

    raise TypeError(
        f"Invalid type for '{name}': {type(value).__name__}. Expected int or str."
    )


def validate_limit(limit: Optional[int], min_val: int = 1, max_val: int = 100) -> int:
    """Validate and clamp limit value to acceptable range.

    Ensures that result limits fall within acceptable bounds. Values outside
    the range are automatically clamped to the nearest valid value. This prevents
    API errors and excessive resource usage.

    Args:
        limit: Limit value to validate (can be None)
        min_val: Minimum allowed value (default: 1)
        max_val: Maximum allowed value (default: 100)

    Returns:
        Clamped limit value within [min_val, max_val]. Returns 10 if limit is None.

    Examples:
        >>> validate_limit(50)
        50
        >>> validate_limit(150)
        100
        >>> validate_limit(0)
        1
        >>> validate_limit(-5)
        1
        >>> validate_limit(None)
        10
        >>> validate_limit(25, min_val=1, max_val=50)
        25
    """
    if limit is None:
        return 10  # Default limit

    # Clamp to valid range
    return max(min_val, min(limit, max_val))
