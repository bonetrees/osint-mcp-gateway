# pylint: disable=duplicate-code
"""WHOIS IP address registration lookup via RDAP.

Queries RDAP for IP address registration data including network range,
RIR, organization, and contact information.
"""

from typing import Annotated

import whoisit.errors
from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import IPAddressStr

logger = setup_logging("whois-mcp.tools.ip")


def _curate_ip(raw: dict) -> dict:
    """Extract LLM-relevant fields from a whoisit IP RDAP response.

    Args:
        raw: Raw dict returned by ``whoisit.ip()``.

    Returns:
        Curated dict with 13 fields for LLM consumption.
    """
    # Network is an IPv4Network/IPv6Network object — convert to string
    network = raw.get("network")

    # Organization: first registrant or administrative entity
    entities = raw.get("entities") or {}
    org_name = None
    for role in ("registrant", "administrative"):
        role_entities = entities.get(role) or []
        if role_entities:
            org_name = role_entities[0].get("name")
            if org_name:
                break

    # Abuse contact
    abuse = (entities.get("abuse") or [{}])[0]
    abuse_email = abuse.get("email")

    # Date serialization
    reg_date = raw.get("registration_date")
    last_changed = raw.get("last_changed_date")

    return {
        "ip": raw.get("handle"),
        "name": raw.get("name"),
        "rir": raw.get("rir"),
        "network": str(network) if network else None,
        "ip_version": raw.get("ip_version"),
        "registration_date": reg_date.isoformat() if reg_date else None,
        "last_changed_date": last_changed.isoformat() if last_changed else None,
        "status": raw.get("status"),
        "org": org_name,
        "country": raw.get("country"),
        "description": raw.get("description"),
        "abuse_email": abuse_email,
        "terms_of_service": raw.get("terms_of_service"),
    }


@mcp.tool(
    name="ip",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"whois", "ip", "registration"},
)
async def whois_ip(
    ctx: Context,
    ip: Annotated[
        IPAddressStr,
        Field(description="IPv4 or IPv6 address to look up (e.g. 8.8.8.8)."),
    ],
) -> dict:
    """IP address WHOIS / registration lookup via RDAP — owner, network block, RIR, abuse contact.

    Use this when you have an IP address (IPv4 or IPv6) and want to know
    who owns it, which network block / CIDR it belongs to, the responsible
    Regional Internet Registry (RIR), and the abuse contact for reporting.

    Common phrasings this answers:
    - "who owns this IP" / "who owns this IP address"
    - "WHOIS / RDAP lookup for an IP"
    - "IP registration / network ownership"
    - "abuse contact for an IP"
    - "what network / CIDR is this IP in"
    - "which RIR (ARIN, RIPE, APNIC, LACNIC, AFRINIC) registered this IP"

    Examples:
        - "who owns 8.8.8.8" -> network registration and organization
        - "what network is 1.1.1.1 part of" -> CIDR block and RIR
        - "find abuse contact for a suspicious IP" -> abuse_email field

    Tips:
        - accepts both IPv4 and IPv6 addresses
        - private / loopback / link-local addresses are rejected
        - for CIDR prefix lookups with BGP routing data, use the prefix tool
        - pivot to the ASN tool with the RIR or org for broader context
    """
    client = get_client(ctx)
    try:
        raw = await client.ip(ip)
    except whoisit.errors.UnsupportedError as exc:
        raise ToolError(f"No RDAP service available for '{ip}': {exc}") from exc
    except whoisit.errors.QueryError as exc:
        status = getattr(exc, "status_code", None)
        if status == 404:
            raise ToolError(f"IP '{ip}' not found in RDAP") from exc
        if status == 429:
            raise ToolError(
                f"Rate limited by RDAP server for '{ip}' — try again shortly"
            ) from exc
        raise ToolError(f"RDAP query failed for '{ip}': {exc}") from exc
    except TimeoutError as exc:
        raise ToolError(
            f"RDAP lookup timed out for '{ip}' " f"(timeout: {client.timeout}s)"
        ) from exc
    return _curate_ip(raw)
