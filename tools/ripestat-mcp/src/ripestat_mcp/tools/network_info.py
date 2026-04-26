"""network_info — containing prefix and ASN for an IP address or prefix."""

import httpx
from fastmcp import Context
from fastmcp.exceptions import ToolError

from ..client import RIPEStatAPIError
from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import ResourceStr

logger = setup_logging("ripestat-mcp.tools.network_info")


def _curate_network_info(raw: dict, resource: str) -> dict:
    """Extract prefix and ASN list from the raw response.

    Args:
        raw: The ``data`` dict from the RIPEstat response envelope.
        resource: The queried resource (not present in raw data).

    Returns:
        Curated dict with containing prefix and originating ASNs.
    """
    asns_raw = raw.get("asns") or []
    return {
        "resource": resource,
        "prefix": raw.get("prefix", ""),
        "asns": [str(asn) for asn in asns_raw if asn],
    }


@mcp.tool(
    name="network_info",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"ripestat", "network"},
)
async def network_info(ctx: Context, resource: ResourceStr) -> dict:
    """Find the containing prefix and originating ASNs for an IP or prefix.

    Identifies which network and which autonomous system(s) own or
    announce an IP address (or prefix) in the global routing table.
    Returns the most-specific announced prefix and the list of
    originating ASNs.

    Common phrasings this answers:
    - "what AS announces this prefix"
    - "which autonomous system / ASN announces a prefix"
    - "ASN announcing a prefix" / "originating AS for an IP"
    - "containing prefix for an IP address"
    - "what network does this IP belong to (in BGP)"

    Examples:
        - resource: "8.8.8.8" — Google DNS
        - resource: "193.0.0.0/21" — RIPE NCC prefix

    Use as a starting point before deeper prefix or ASN investigation.
    """
    logger.info("network_info called for %s", resource)
    client = get_client(ctx)
    try:
        raw = await client.query("network-info", {"resource": resource})
        return _curate_network_info(raw, resource)
    except RIPEStatAPIError as e:
        raise ToolError(f"RIPEstat network-info: {e}") from e
    except httpx.TimeoutException:
        raise ToolError(
            f"RIPEstat network-info timed out after {client.timeout}s"
        ) from None
    except httpx.HTTPStatusError as e:
        raise ToolError(
            f"RIPEstat network-info returned HTTP {e.response.status_code}"
        ) from e
