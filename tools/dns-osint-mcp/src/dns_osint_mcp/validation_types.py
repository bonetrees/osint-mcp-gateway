"""
Validation types for DNS OSINT MCP server tool parameters.

Provides 8 Annotated types using Pydantic AfterValidator for use as
FastMCP tool parameter types. Validators normalize input (lowercase,
strip, clamp) and raise ValueError on invalid input.
"""

from typing import Annotated

from pydantic import AfterValidator

# Boundary constants
_WORKERS_MIN = 1
_WORKERS_MAX = 50
_TEST_COUNT_MIN = 1
_TEST_COUNT_MAX = 10
_LIST_MAX_SIZE = 500


def validate_domain(value: str) -> str:
    """Permissive domain validation for DNS tools.

    Strips trailing dots (FQDN notation), lowercases, rejects obviously invalid
    input. Does NOT enforce full RFC 1035 — DNS tools should accept what real
    resolvers accept, including edge cases like numeric TLDs and long labels.
    """
    value = value.strip().lower().rstrip(".")
    if not value:
        raise ValueError("Domain cannot be empty")
    if any(c.isspace() for c in value):
        raise ValueError(f"Domain contains whitespace: '{value}'")
    if ".." in value:
        raise ValueError(f"Domain contains empty label: '{value}'")
    labels = value.split(".")
    if len(labels) < 2:
        raise ValueError(f"Domain must have at least two labels: '{value}'")
    for label in labels:
        if not label:
            raise ValueError(f"Domain contains empty label: '{value}'")
        if len(label) > 63:
            raise ValueError(f"Label exceeds 63 characters: '{label}'")
        if label.startswith("-") or label.endswith("-"):
            raise ValueError(f"Label starts or ends with hyphen: '{label}'")
    return value


def validate_ipv4(value: str) -> str:
    """Validate IPv4 address format (4 octets, each 0-255, no leading zeros)."""
    value = value.strip()
    parts = value.split(".")
    if len(parts) != 4:
        raise ValueError(f"Invalid IPv4 address: '{value}'")
    for part in parts:
        if not part or not part.isascii() or not part.isdigit():
            raise ValueError(f"Invalid IPv4 address: '{value}'")
        if len(part) > 1 and part[0] == "0":
            raise ValueError(f"Invalid IPv4 address (leading zeros): '{value}'")
        num = int(part)
        if not 0 <= num <= 255:
            raise ValueError(f"Invalid IPv4 address: '{value}'")
    return value


def validate_record_type(value: str) -> str:
    """Validate and normalize DNS record type to uppercase."""
    value = value.strip().upper()
    supported = ["A", "AAAA", "MX", "TXT", "NS", "SOA", "CNAME", "CAA", "SRV", "PTR"]
    if value not in supported:
        raise ValueError(
            f"Unsupported record type: '{value}'. Supported: {', '.join(supported)}"
        )
    return value


def validate_resolver_type(value: str) -> str:
    """Validate and normalize resolver type to lowercase."""
    value = value.strip().lower()
    supported = ["system", "public", "google", "cloudflare", "quad9", "opendns"]
    if value not in supported:
        raise ValueError(
            f"Unsupported resolver type: '{value}'. Supported: {', '.join(supported)}"
        )
    return value


def clamp_max_workers(value: int) -> int:
    """Clamp max_workers to [_WORKERS_MIN, _WORKERS_MAX]."""
    return max(_WORKERS_MIN, min(_WORKERS_MAX, value))


def clamp_test_count(value: int) -> int:
    """Clamp test_count to [_TEST_COUNT_MIN, _TEST_COUNT_MAX]."""
    return max(_TEST_COUNT_MIN, min(_TEST_COUNT_MAX, value))


def validate_domain_list(value: list[str]) -> list[str]:
    """Validate and cap bulk domain lists. Individual domains are NOT validated
    here — per-item validation happens in the tool body to allow partial success."""
    if len(value) > _LIST_MAX_SIZE:
        raise ValueError(
            f"Too many domains: {len(value)}. Maximum {_LIST_MAX_SIZE} per request."
        )
    return value


def validate_ip_list(value: list[str]) -> list[str]:
    """Validate and cap bulk IP lists. Individual IPs are NOT validated
    here — per-item validation happens in the tool body to allow partial success."""
    if len(value) > _LIST_MAX_SIZE:
        raise ValueError(
            f"Too many IPs: {len(value)}. Maximum {_LIST_MAX_SIZE} per request."
        )
    return value


# Annotated types for tool parameters
DomainStr = Annotated[str, AfterValidator(validate_domain)]
IPv4Str = Annotated[str, AfterValidator(validate_ipv4)]
RecordTypeStr = Annotated[str, AfterValidator(validate_record_type)]
ResolverTypeStr = Annotated[str, AfterValidator(validate_resolver_type)]
ClampedWorkers = Annotated[int, AfterValidator(clamp_max_workers)]
ClampedTestCount = Annotated[int, AfterValidator(clamp_test_count)]
DomainList = Annotated[list[str], AfterValidator(validate_domain_list)]
IPList = Annotated[list[str], AfterValidator(validate_ip_list)]
