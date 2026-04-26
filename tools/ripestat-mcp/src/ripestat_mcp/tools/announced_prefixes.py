"""announced_prefixes — all prefixes currently announced by an ASN."""

import httpx
from fastmcp import Context
from fastmcp.exceptions import ToolError

from ..client import RIPEStatAPIError
from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import ASNStr

logger = setup_logging("ripestat-mcp.tools.announced_prefixes")

_MAX_PREFIXES = 50


def _curate_announced_prefixes(raw: dict) -> dict:
    """Extract announced prefix list from the raw response.

    Args:
        raw: The ``data`` dict from the RIPEstat response envelope.

    Returns:
        Curated dict with flattened prefix list (timelines dropped).
    """
    prefixes_raw = raw.get("prefixes") or []
    prefix_strings = [p.get("prefix", "") for p in prefixes_raw]

    return {
        "resource": raw.get("resource", ""),
        "query_endtime": raw.get("query_endtime", ""),
        "total_prefixes": len(prefix_strings),
        "prefixes": prefix_strings[:_MAX_PREFIXES],
    }


@mcp.tool(
    name="announced_prefixes",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"ripestat", "prefix"},
)
async def announced_prefixes(ctx: Context, resource: ASNStr) -> dict:
    """List all prefixes currently announced by an ASN / autonomous system.

    Shows the IPv4 and IPv6 address space (CIDR prefixes / network
    ranges) an organization originates in BGP. Returns up to 50 prefixes
    with a total count.

    Common phrasings this answers:
    - "prefixes announced by an ASN / autonomous system"
    - "what CIDR ranges does an AS announce"
    - "IPv4 and IPv6 prefixes for an AS"
    - "address space footprint of an organization"

    Examples:
        - resource: "AS3333" — RIPE NCC
        - resource: "15169" — Google

    Use to map an ASN's complete address space footprint and verify
    which prefixes are actively routed.
    """
    logger.info("announced_prefixes called for %s", resource)
    client = get_client(ctx)
    try:
        raw = await client.query("announced-prefixes", {"resource": resource})
        return _curate_announced_prefixes(raw)
    except RIPEStatAPIError as e:
        raise ToolError(f"RIPEstat announced-prefixes: {e}") from e
    except httpx.TimeoutException:
        raise ToolError(
            f"RIPEstat announced-prefixes timed out after {client.timeout}s"
        ) from None
    except httpx.HTTPStatusError as e:
        raise ToolError(
            f"RIPEstat announced-prefixes returned HTTP {e.response.status_code}"
        ) from e
