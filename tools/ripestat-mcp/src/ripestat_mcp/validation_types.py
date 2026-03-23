"""Pydantic Annotated types for RIPEStat MCP tool parameter validation.

Types defined here are used in @mcp.tool() function signatures. FastMCP
applies Pydantic validation automatically before the tool function runs.

Five types:
- ASNStr: AS number normalization (strips prefix, validates numeric)
- IPAddressStr: IPv4/IPv6 with private/loopback/link-local rejection
- PrefixStr: CIDR notation with strict=False normalization, allows private
- DomainStr: non-empty, contains dot, no spaces
- ResourceStr: sequential sub-validator: ASN → IP → prefix → domain
"""

import ipaddress
import re
from typing import Annotated

from pydantic import AfterValidator


def validate_asn(value: str) -> str:
    """Validate and normalise ASN input. Returns numeric string.

    Strips AS/as prefix case-insensitively, validates numeric remainder,
    rejects values outside valid ASN range (1-4294967295).
    """
    value = value.strip()

    # Strip AS/as prefix
    upper = value.upper()
    if upper.startswith("AS"):
        value = value[2:]

    if not value:
        raise ValueError(
            "ASN cannot be empty. Provide a number like '15169' or 'AS15169'."
        )

    try:
        asn = int(value)
    except ValueError:
        raise ValueError(
            f"Invalid ASN: '{value}'. Provide a number like '15169' or 'AS15169'."
        ) from None

    if asn < 1 or asn > 4294967295:
        raise ValueError(f"ASN {asn} is outside the valid range (1–4294967295).")

    return str(asn)


def validate_ip_address(value: str) -> str:
    """Validate IPv4 or IPv6 address. Rejects private, loopback, link-local.

    Normalisation steps:
    1. Reject strings containing '/' (CIDR prefixes)
    2. Parse with ipaddress.ip_address()
    3. Normalise IPv4-mapped IPv6 to IPv4
    4. Reject loopback, link-local, and private/ULA addresses
    """
    value = value.strip()

    if "/" in value:
        raise ValueError(
            "Input contains '/' — this looks like a CIDR prefix. "
            "Use a prefix-based tool instead."
        )

    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError(f"Invalid IP address: '{value}'") from None

    # Normalise IPv4-mapped IPv6 to IPv4
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if ip.is_loopback:
        raise ValueError(
            f"{ip} is a loopback address — it refers to the local machine, "
            "not a public resource."
        )

    if ip.is_link_local:
        raise ValueError(
            f"{ip} is a link-local address — no public data exists for it."
        )

    if ip.is_multicast:
        raise ValueError(
            f"{ip} is a multicast address — " "no public routing data exists for it."
        )

    if ip.is_private:
        raise ValueError(
            f"{ip} is a private address with no public routing data. "
            "If found in logs, this likely refers to internal infrastructure."
        )

    if not ip.is_global:
        raise ValueError(
            f"{ip} is not a globally routable address — "
            "no public data exists for it."
        )

    return str(ip)


def validate_prefix(value: str) -> str:
    """Validate CIDR prefix notation. Accepts IPv4 and IPv6.

    Uses strict=False to allow host bits (e.g. 1.1.1.1/24 → 1.1.1.0/24).
    Allows private ranges — empty results are valid investigative info.
    """
    value = value.strip()

    if "/" not in value:
        raise ValueError(
            f"Invalid CIDR prefix: '{value}'. "
            "Provide notation like '1.1.1.0/24' or '2001:4860::/32'."
        )

    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        raise ValueError(
            f"Invalid CIDR prefix: '{value}'. "
            "Provide notation like '1.1.1.0/24' or '2001:4860::/32'."
        ) from None

    return str(network)


def validate_domain(value: str) -> str:
    """Validate domain name. Non-empty, contains dot, no spaces."""
    value = value.strip().lower()

    if not value:
        raise ValueError("Domain cannot be empty.")

    if any(c.isspace() for c in value):
        raise ValueError(f"Domain contains whitespace: '{value}'.")

    if "." not in value:
        raise ValueError(
            f"Invalid domain: '{value}'. Provide a FQDN like 'example.com'."
        )

    return value


def validate_resource(value: str) -> str:
    """Validate a generic resource identifier.

    Tries sub-validators sequentially: ASN → IP → prefix → domain.
    Accepts first match, rejects if none.
    """
    value = value.strip()

    # Try ASN — if the input is clearly ASN-shaped (starts with AS or is
    # all digits), treat the ASN error as authoritative rather than falling
    # through and losing the actionable message.
    try:
        return validate_asn(value)
    except ValueError:
        upper = value.upper()
        if upper.startswith("AS") or value.isdigit():
            raise

    # Try IP (public only — validate_ip_address rejects private/loopback/link-local)
    ip_error: ValueError | None = None
    try:
        return validate_ip_address(value)
    except ValueError as exc:
        ip_error = exc

    # Try prefix — if value contains '/' it was intended as a prefix,
    # so re-raise the prefix error rather than falling through to domain.
    try:
        return validate_prefix(value)
    except ValueError:
        if "/" in value:
            raise

    # Check if value is a syntactically valid IP that was rejected for
    # policy reasons (private/loopback/link-local). If so, re-raise the
    # actionable error instead of the generic fallthrough message.
    is_ip = True
    try:
        ipaddress.ip_address(value)
    except ValueError:
        is_ip = False

    if is_ip:
        assert ip_error is not None
        raise ip_error

    # Reject dotted-quad patterns that look like invalid IPs (e.g.,
    # "999.999.999.999") — they failed ip_address() but would pass
    # domain validation since they contain dots and no whitespace.
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", value):
        raise ValueError(f"Invalid IP address: '{value}'")

    # Not an IP or prefix-like — safe to try domain
    try:
        return validate_domain(value)
    except ValueError:
        pass

    raise ValueError(
        f"Cannot identify resource type for '{value}'. "
        "Provide an ASN (e.g., 'AS15169'), IP (e.g., '8.8.8.8'), "
        "prefix (e.g., '1.1.1.0/24'), or domain (e.g., 'example.com')."
    )


# Annotated types for tool parameters
ASNStr = Annotated[str, AfterValidator(validate_asn)]
IPAddressStr = Annotated[str, AfterValidator(validate_ip_address)]
PrefixStr = Annotated[str, AfterValidator(validate_prefix)]
DomainStr = Annotated[str, AfterValidator(validate_domain)]
ResourceStr = Annotated[str, AfterValidator(validate_resource)]
