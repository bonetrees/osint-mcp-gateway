"""Pydantic-based validation types for VirusTotal MCP tool parameters.

This module defines reusable ``Annotated`` types that FastMCP applies
automatically when tool functions declare them in their signatures.
Validation runs *before* the tool body executes — invalid inputs never
reach business logic.

Types:
    FileHashStr    — validated SHA-256, SHA-1, or MD5 hash string
    DomainStr      — validated domain name string
    IPv4Str        — validated IPv4 address string
    URLStr         — validated URL string (http/https)
    SearchQueryStr — non-empty search query string (max 1000 chars)
    SearchLimit       — integer silently clamped to [1, 300]
    RelationshipLimit — integer silently clamped to [1, 200]
"""

import re
from typing import Annotated

from pydantic import AfterValidator

from .logging_config import setup_logging

logger = setup_logging("vt-mcp.validation")


# ---------------------------------------------------------------------------
# FileHashStr
# ---------------------------------------------------------------------------

_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_SHA1_RE = re.compile(r"[0-9a-f]{40}")
_MD5_RE = re.compile(r"[0-9a-f]{32}")


def validate_file_hash(value: str) -> str:
    """Validate that *value* is a well-formed SHA-256, SHA-1, or MD5 hash.

    Strips whitespace and lowercases before validation.

    Args:
        value: String to validate.

    Returns:
        The normalized (stripped, lowercased) hash string.

    Raises:
        ValueError: If *value* is not a valid file hash.
    """
    value = value.strip().lower()
    if _SHA256_RE.fullmatch(value):
        return value
    if _SHA1_RE.fullmatch(value):
        return value
    if _MD5_RE.fullmatch(value):
        return value
    raise ValueError(
        f"Invalid file hash: '{value}'. Expected SHA-256 (64 hex chars), "
        f"SHA-1 (40 hex chars), or MD5 (32 hex chars)."
    )


FileHashStr = Annotated[str, AfterValidator(validate_file_hash)]
"""A string that must be a valid SHA-256, SHA-1, or MD5 hash."""


# ---------------------------------------------------------------------------
# DomainStr
# ---------------------------------------------------------------------------

_DOMAIN_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}")


def validate_domain(value: str) -> str:
    """Validate that *value* is a well-formed domain name.

    Strips whitespace and lowercases before validation.

    Args:
        value: String to validate.

    Returns:
        The normalized (stripped, lowercased) domain string.

    Raises:
        ValueError: If *value* is not a valid domain name.
    """
    value = value.strip().lower()
    if not _DOMAIN_RE.fullmatch(value):
        raise ValueError(f"Invalid domain: '{value}'")
    return value


DomainStr = Annotated[str, AfterValidator(validate_domain)]
"""A string that must be a valid domain name."""


# ---------------------------------------------------------------------------
# IPv4Str
# ---------------------------------------------------------------------------


def validate_ipv4(value: str) -> str:
    """Validate that *value* is a well-formed IPv4 address.

    Uses manual octet parsing (not ``ipaddress`` module) per project convention.

    Args:
        value: String to validate.

    Returns:
        The stripped string if valid.

    Raises:
        ValueError: If *value* is not a valid IPv4 address.
    """
    value = value.strip()
    parts = value.split(".")
    if len(parts) != 4:
        raise ValueError(f"Invalid IPv4 address: '{value}'")
    for part in parts:
        if not part.isdigit():
            raise ValueError(f"Invalid IPv4 address: '{value}'")
        if len(part) > 1 and part[0] == "0":
            raise ValueError(
                f"Invalid IPv4 address: '{value}' (leading zeros not allowed)"
            )
        num = int(part)
        if not 0 <= num <= 255:
            raise ValueError(f"Invalid IPv4 address: '{value}'")
    return value


IPv4Str = Annotated[str, AfterValidator(validate_ipv4)]
"""A string that must be a valid IPv4 address."""


# ---------------------------------------------------------------------------
# URLStr
# ---------------------------------------------------------------------------

_URL_RE = re.compile(r"https?://[^\s]+", re.IGNORECASE)


def validate_url(value: str) -> str:
    """Validate that *value* has an ``http://`` or ``https://`` scheme.

    Args:
        value: String to validate.

    Returns:
        The stripped string if valid.

    Raises:
        ValueError: If *value* is not a valid HTTP(S) URL.
    """
    value = value.strip()
    if not _URL_RE.fullmatch(value):
        raise ValueError(f"Invalid URL: '{value}'. Must start with http:// or https://")
    return value


URLStr = Annotated[str, AfterValidator(validate_url)]
"""A string that must be a valid HTTP or HTTPS URL."""


# ---------------------------------------------------------------------------
# SearchQueryStr
# ---------------------------------------------------------------------------

_QUERY_MAX_LENGTH: int = 1000


def validate_search_query(value: str) -> str:
    """Validate a VirusTotal Intelligence search query string.

    Strips whitespace; rejects empty, whitespace-only, or over-length queries.

    Args:
        value: Query string to validate.

    Returns:
        The stripped string if valid.

    Raises:
        ValueError: If *value* is empty, whitespace-only, or too long.
    """
    value = value.strip()
    if not value:
        raise ValueError("Search query cannot be empty")
    if len(value) > _QUERY_MAX_LENGTH:
        raise ValueError(
            f"Search query too long ({len(value)} chars, max {_QUERY_MAX_LENGTH})"
        )
    return value


SearchQueryStr = Annotated[str, AfterValidator(validate_search_query)]
"""A non-empty search query string (max 1000 characters)."""


# ---------------------------------------------------------------------------
# SearchLimit
# ---------------------------------------------------------------------------

_LIMIT_MIN: int = 1
_LIMIT_MAX: int = 300
LIMIT_DEFAULT: int = 10


def clamp_search_limit(value: int) -> int:
    """Clamp *value* to ``[1, 300]``.

    Values outside the range are silently adjusted to the nearest bound.

    Args:
        value: Limit value to clamp.

    Returns:
        Clamped integer within [1, 300].
    """
    return max(_LIMIT_MIN, min(value, _LIMIT_MAX))


SearchLimit = Annotated[int, AfterValidator(clamp_search_limit)]
"""An integer silently clamped to [1, 300]."""


# ---------------------------------------------------------------------------
# RelationshipLimit
# ---------------------------------------------------------------------------

_REL_LIMIT_MIN: int = 1
_REL_LIMIT_MAX: int = 200
REL_LIMIT_DEFAULT: int = 50


def clamp_relationship_limit(value: int) -> int:
    """Clamp *value* to ``[1, 200]``.

    Values outside the range are adjusted to the nearest bound and
    a DEBUG message is logged.

    Args:
        value: Limit value to clamp.

    Returns:
        Clamped integer within [1, 200].
    """
    clamped = max(_REL_LIMIT_MIN, min(value, _REL_LIMIT_MAX))
    if clamped != value:
        logger.debug("Relationship limit %d clamped to %d", value, clamped)
    return clamped


RelationshipLimit = Annotated[int, AfterValidator(clamp_relationship_limit)]
"""An integer silently clamped to [1, 200]."""
