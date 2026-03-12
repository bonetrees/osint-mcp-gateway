"""Pydantic Annotated types for WHOIS MCP tool parameter validation.

Types defined here are used in @mcp.tool() function signatures. FastMCP
applies Pydantic validation automatically before the tool function runs.

Four types:
- DomainStr: registered domain extraction via tldextract
- IPAddressStr: IPv4/IPv6 with private/loopback/link-local rejection
- ASNStr: AS number normalization (returns int at runtime)
- PrefixStr: CIDR notation with strict=False normalization
"""

import ipaddress
from typing import Annotated

import tldextract
from pydantic import AfterValidator

# Module-level extractor: uses bundled PSL snapshot, no disk cache writes.
# Safe for read-only container filesystems and offline/CI environments.
_extractor = tldextract.TLDExtract(cache_dir=False)


def validate_domain(value: str) -> str:
    """Extract registered domain from input using tldextract.

    Normalisation steps:
    1. Strip leading http:// or https://
    2. Strip trailing slashes and path components
    3. Strip leading www. prefix
    4. Extract registered domain via tldextract (handles multi-level TLDs)
    5. Reject if no valid TLD suffix remains
    6. Accept internationalised domain names (IDN) in unicode form
    """
    value = value.strip()

    # Strip protocol (case-insensitive)
    lower = value.lower()
    if lower.startswith("https://"):
        value = value[len("https://") :]
    elif lower.startswith("http://"):
        value = value[len("http://") :]

    # Strip path and trailing slashes
    if "/" in value:
        value = value.split("/", 1)[0]
    value = value.rstrip("/")

    # Strip www. prefix
    if value.lower().startswith("www."):
        value = value[4:]

    if not value:
        raise ValueError("Domain cannot be empty")

    # Use tldextract to identify registered domain + TLD
    extracted = _extractor(value)

    if not extracted.suffix:
        raise ValueError(
            f"No recognisable TLD in '{value}'. Provide a valid domain like 'example.com'."
        )

    if not extracted.domain:
        raise ValueError(
            f"No registered domain found in '{value}'. Provide a valid domain like 'example.com'."
        )

    # Reconstruct registered domain (domain + suffix only, no subdomain)
    registered = f"{extracted.domain}.{extracted.suffix}"
    return registered.lower()


def validate_ip_address(value: str) -> str:
    """Validate IPv4 or IPv6 address. Rejects private, loopback, link-local.

    Normalisation steps:
    1. Reject strings containing '/' (CIDR prefixes)
    2. Parse with ipaddress.ip_address()
    3. Normalise IPv4-mapped IPv6 to IPv4
    4. Reject loopback, link-local, and private/ULA addresses with actionable messages
    """
    value = value.strip()

    if "/" in value:
        raise ValueError(
            "Input contains '/' — this looks like a CIDR prefix. "
            "Use the prefix lookup tool instead."
        )

    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError(f"Invalid IP address: '{value}'") from None

    # Normalise IPv4-mapped IPv6 to IPv4
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    # Reject loopback, link-local, and private/ULA addresses
    if ip.is_loopback:
        if isinstance(ip, ipaddress.IPv4Address):
            raise ValueError(
                f"{ip} is a loopback address — it refers to the local machine, "
                "not a public resource."
            )
        raise ValueError(
            f"{ip} is the IPv6 loopback address — it refers to the local machine, "
            "not a public resource."
        )

    if ip.is_link_local:
        if isinstance(ip, ipaddress.IPv4Address):
            raise ValueError(
                f"{ip} is a link-local address assigned when DHCP fails — "
                "no public WHOIS record exists."
            )
        raise ValueError(
            f"{ip} is an IPv6 link-local address used for local network "
            "communication — no public WHOIS record exists."
        )

    if ip.is_private:
        if isinstance(ip, ipaddress.IPv4Address):
            raise ValueError(
                f"{ip} is a private (RFC1918) address with no public WHOIS record. "
                "If found in server configuration or log files, this likely refers "
                "to internal infrastructure behind a NAT."
            )
        raise ValueError(
            f"{ip} is a Unique Local Address (IPv6 equivalent of RFC1918 private "
            "space) with no public WHOIS record. If found in configuration, this "
            "refers to private infrastructure."
        )

    return str(ip)


def validate_asn(value: str) -> int:
    """Validate and normalise ASN input. Returns int at runtime.

    Strips AS/as prefix case-insensitively, parses as integer,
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

    return asn


def validate_prefix(value: str) -> str:
    """Validate CIDR prefix notation. Accepts IPv4 and IPv6.

    Uses strict=False to allow host bits (e.g. 1.1.1.1/24 → 1.1.1.0/24).
    Rejects loopback and link-local prefixes.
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

    if network.is_loopback:
        raise ValueError(
            f"{network} is a loopback prefix — no public WHOIS record exists."
        )

    if network.is_link_local:
        raise ValueError(
            f"{network} is a link-local prefix — no public WHOIS record exists."
        )

    return str(network)


# Annotated types for tool parameters
DomainStr = Annotated[str, AfterValidator(validate_domain)]
IPAddressStr = Annotated[str, AfterValidator(validate_ip_address)]
ASNStr = Annotated[str, AfterValidator(validate_asn)]
PrefixStr = Annotated[str, AfterValidator(validate_prefix)]
