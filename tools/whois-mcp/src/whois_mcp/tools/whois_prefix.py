# pylint: disable=duplicate-code
"""WHOIS prefix registration and routing lookup via RDAP + RIPEstat.

Queries RDAP for CIDR prefix registration data and RIPEstat for BGP
routing visibility. Both queries run concurrently; RIPEstat failure
is non-fatal (partial data returned).
"""

import asyncio
from typing import Annotated

import httpx
import whoisit.errors
from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import PrefixStr

logger = setup_logging("whois-mcp.tools.prefix")


def _curate_prefix(rdap_result: dict, ripestat_result: dict | None) -> dict:
    """Extract LLM-relevant fields from RDAP + RIPEstat responses.

    Args:
        rdap_result: Raw dict returned by ``whoisit.ip()`` for the prefix.
        ripestat_result: Parsed JSON from RIPEstat prefix-overview, or None
            if the RIPEstat call failed.

    Returns:
        Curated dict with 13 fields for LLM consumption.
    """
    # Network is an IPv4Network/IPv6Network object — convert to string
    network = rdap_result.get("network")

    # Organization: first registrant or administrative entity
    entities = rdap_result.get("entities") or {}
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
    reg_date = rdap_result.get("registration_date")
    last_changed = rdap_result.get("last_changed_date")

    # RIPEstat routing data
    announced = None
    announcing_asns = None
    if ripestat_result is not None:
        data = ripestat_result.get("data", {})
        announced = data.get("announced")
        asns = data.get("asns", [])
        announcing_asns = [a.get("asn") for a in asns if a.get("asn") is not None]

    return {
        "prefix": str(network) if network else None,
        "name": rdap_result.get("name"),
        "rir": rdap_result.get("rir"),
        "registration_date": reg_date.isoformat() if reg_date else None,
        "last_changed_date": last_changed.isoformat() if last_changed else None,
        "status": rdap_result.get("status"),
        "org": org_name,
        "country": rdap_result.get("country"),
        "abuse_email": abuse_email,
        "announced": announced,
        "announcing_asns": announcing_asns,
        "routing_error": None,
        "description": rdap_result.get("description"),
    }


def _raise_rdap_error(prefix: str, exc: BaseException, timeout: float) -> None:
    """Translate an RDAP exception into a ToolError."""
    if isinstance(exc, whoisit.errors.UnsupportedError):
        raise ToolError(f"No RDAP service available for '{prefix}': {exc}") from exc
    if isinstance(exc, whoisit.errors.QueryError):
        status = getattr(exc, "status_code", None)
        if status == 404:
            raise ToolError(f"Prefix '{prefix}' not found in RDAP") from exc
        if status == 429:
            raise ToolError(
                f"Rate limited by RDAP server for '{prefix}' — try again shortly"
            ) from exc
        raise ToolError(f"RDAP query failed for '{prefix}': {exc}") from exc
    if isinstance(exc, TimeoutError):
        raise ToolError(
            f"RDAP lookup timed out for '{prefix}' (timeout: {timeout}s)"
        ) from exc
    raise ToolError(f"RDAP query failed for '{prefix}': {exc}") from exc


@mcp.tool(
    name="prefix",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"whois", "prefix", "routing", "bgp"},
)
async def whois_prefix(
    ctx: Context,
    prefix: Annotated[
        PrefixStr,
        Field(description="CIDR prefix to look up (e.g. 1.1.1.0/24)."),
    ],
) -> dict:
    """CIDR prefix lookup — registration via RDAP plus BGP routing visibility from RIPEstat.

    Use this when you have a CIDR prefix (network range) and want both
    its registration data (RDAP) and its BGP routing visibility (which
    ASNs announce it, whether it's announced at all). Combines two
    sources concurrently.

    Common phrasings this answers:
    - "CIDR prefix routing and registration"
    - "who owns this CIDR prefix / network range"
    - "is this prefix announced in BGP"
    - "which ASNs announce this prefix"
    - "WHOIS / RDAP lookup for a prefix or CIDR block"

    Examples:
        - "who owns 1.1.1.0/24" -> registration and announcing ASNs
        - "is 192.0.2.0/24 announced in BGP" -> announced field
        - "what ASNs announce this prefix" -> announcing_asns list

    Tips:
        - accepts IPv4 and IPv6 CIDR notation (e.g. 2001:4860::/32)
        - host bits are normalized (1.1.1.1/24 -> 1.1.1.0/24)
        - if routing data is unavailable, registration data still returns
        - pivot to the ASN tool with announcing ASNs for operator details
    """
    client = get_client(ctx)

    # Run RDAP and RIPEstat concurrently
    rdap_coro = client.prefix_registration(prefix)
    ripestat_coro = client.prefix_routing(prefix)
    results = await asyncio.gather(rdap_coro, ripestat_coro, return_exceptions=True)

    rdap_result = results[0]
    ripestat_result = results[1]

    # Re-raise cancellation/interrupt — must not be swallowed
    for result in (rdap_result, ripestat_result):
        if isinstance(result, (KeyboardInterrupt, asyncio.CancelledError)):
            raise result

    # RDAP is the primary data source — failure is fatal
    if isinstance(rdap_result, BaseException):
        _raise_rdap_error(prefix, rdap_result, client.timeout)

    # RIPEstat failure is non-fatal — return partial data with routing_error
    routing_error = None
    if isinstance(ripestat_result, BaseException):
        logger.warning("RIPEstat query failed for '%s': %s", prefix, ripestat_result)
        if isinstance(ripestat_result, httpx.HTTPStatusError):
            routing_error = f"RIPEstat HTTP {ripestat_result.response.status_code}"
        elif isinstance(ripestat_result, (TimeoutError, httpx.TimeoutException)):
            routing_error = "RIPEstat request timed out"
        else:
            routing_error = f"RIPEstat error: {ripestat_result}"
        ripestat_result = None

    curated = _curate_prefix(rdap_result, ripestat_result)
    if routing_error:
        curated["routing_error"] = routing_error
    return curated
