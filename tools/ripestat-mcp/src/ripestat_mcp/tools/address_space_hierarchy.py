"""address_space_hierarchy — RIPE DB allocation hierarchy for an address range."""

import httpx
from fastmcp import Context
from fastmcp.exceptions import ToolError

from ..client import RIPEStatAPIError
from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import ResourceStr

logger = setup_logging("ripestat-mcp.tools.address_space_hierarchy")

_MAX_EXACT = 10
_MAX_LESS_SPECIFIC = 5
_MAX_MORE_SPECIFIC = 20


def _pick_inetnum(obj: dict) -> dict:
    """Extract key fields from a RIPE DB inetnum/inet6num object."""
    return {
        "inetnum": obj.get("inetnum") or obj.get("inet6num", ""),
        "netname": obj.get("netname", ""),
        "description": obj.get("descr", ""),
        "country": obj.get("country", ""),
        "status": obj.get("status", ""),
        "created": obj.get("created", ""),
        "last_modified": obj.get("last-modified", ""),
    }


def _curate_address_space_hierarchy(raw: dict) -> dict:
    """Extract allocation hierarchy from the raw response.

    Args:
        raw: The ``data`` dict from the RIPEstat response envelope.

    Returns:
        Curated dict with exact, less-specific, and more-specific objects.
    """
    exact_raw = raw.get("exact") or []
    less_raw = raw.get("less_specific") or []
    more_raw = raw.get("more_specific") or []

    return {
        "resource": raw.get("resource", ""),
        "rir": raw.get("rir", ""),
        "query_time": raw.get("query_time", ""),
        "total_exact": len(exact_raw),
        "total_less_specific": len(less_raw),
        "total_more_specific": len(more_raw),
        "exact": [_pick_inetnum(o) for o in exact_raw[:_MAX_EXACT]],
        "less_specific": [_pick_inetnum(o) for o in less_raw[:_MAX_LESS_SPECIFIC]],
        "more_specific": [_pick_inetnum(o) for o in more_raw[:_MAX_MORE_SPECIFIC]],
    }


@mcp.tool(
    name="address_space_hierarchy",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"ripestat", "registration", "allocation"},
)
async def address_space_hierarchy(ctx: Context, resource: ResourceStr) -> dict:
    """Show the RIPE database allocation hierarchy for an IP or prefix.

    Returns the exact match, parent allocations (less-specific), and
    sub-allocations (more-specific) from the RIPE database. Best
    coverage for European and Middle Eastern resources.

    Examples:
        - resource: "193.0.0.0/21" — RIPE NCC allocation hierarchy
        - resource: "8.8.8.8" — Google DNS (non-RIPE, limited data)

    Note: ASN inputs are not supported by this endpoint. Use for IP
    addresses and prefixes only.
    """
    logger.info("address_space_hierarchy called for %s", resource)
    client = get_client(ctx)
    try:
        raw = await client.query("address-space-hierarchy", {"resource": resource})
        return _curate_address_space_hierarchy(raw)
    except RIPEStatAPIError as e:
        raise ToolError(f"RIPEstat address-space-hierarchy: {e}") from e
    except httpx.TimeoutException:
        raise ToolError(
            f"RIPEstat address-space-hierarchy timed out after {client.timeout}s"
        ) from None
    except httpx.HTTPStatusError as e:
        raise ToolError(
            f"RIPEstat address-space-hierarchy returned HTTP "
            f"{e.response.status_code}"
        ) from e
