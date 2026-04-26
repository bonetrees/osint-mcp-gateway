"""routing_status — BGP routing state for an ASN or prefix."""

import httpx
from fastmcp import Context
from fastmcp.exceptions import ToolError

from ..client import RIPEStatAPIError
from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import ResourceStr

logger = setup_logging("ripestat-mcp.tools.routing_status")


def _curate_routing_status(raw: dict) -> dict:
    """Extract key routing status fields from the raw response.

    Args:
        raw: The ``data`` dict from the RIPEstat response envelope.

    Returns:
        Curated dict with routing status summary.
    """
    first_seen = raw.get("first_seen") or {}
    last_seen = raw.get("last_seen") or {}
    visibility = raw.get("visibility") or {}
    v4_vis = visibility.get("v4") or {}
    v6_vis = visibility.get("v6") or {}
    announced = raw.get("announced_space") or {}
    v4_space = announced.get("v4") or {}
    v6_space = announced.get("v6") or {}

    result: dict = {
        "resource": raw.get("resource", ""),
        "query_time": raw.get("query_time", ""),
        "first_seen": {
            "prefix": first_seen.get("prefix", ""),
            "origin_asn": str(first_seen.get("origin", "")),
            "time": first_seen.get("time", ""),
        },
        "last_seen": {
            "prefix": last_seen.get("prefix", ""),
            "origin_asn": str(last_seen.get("origin", "")),
            "time": last_seen.get("time", ""),
        },
        "visibility": {
            "v4": {
                "peers_seeing": v4_vis.get("ris_peers_seeing", 0),
                "total_peers": v4_vis.get("total_ris_peers", 0),
            },
            "v6": {
                "peers_seeing": v6_vis.get("ris_peers_seeing", 0),
                "total_peers": v6_vis.get("total_ris_peers", 0),
            },
        },
        "announced_space": {
            "v4_prefixes": v4_space.get("prefixes", 0),
            "v4_ips": v4_space.get("ips", 0),
            "v6_prefixes": v6_space.get("prefixes", 0),
            "v6_48s": v6_space.get("48s", 0),
        },
        "observed_neighbours": raw.get("observed_neighbours", 0),
    }

    # Include origins for prefix queries (non-empty only)
    origins = raw.get("origins")
    if origins:
        result["origins"] = [
            {
                "origin_asn": str(o.get("origin", "")),
                "route_objects": o.get("route_objects", []),
            }
            for o in origins
        ]

    return result


@mcp.tool(
    name="routing_status",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"ripestat", "bgp"},
)
async def routing_status(ctx: Context, resource: ResourceStr) -> dict:
    """Current BGP routing status of an ASN or prefix — is it announced, by whom, how visible?

    Shows first/last seen times, RIS peer visibility, announced
    address space, and neighbour count. Use for verifying if a resource
    is currently announced in BGP and reachable.

    Common phrasings this answers:
    - "current routing status of a prefix"
    - "is this prefix or ASN currently announced in BGP"
    - "BGP routing state / status"
    - "is this AS currently routed"

    Examples:
        - resource: "AS3333" — RIPE NCC's ASN
        - resource: "193.0.0.0/21" — RIPE NCC prefix
        - resource: "8.8.8.8" — Google DNS

    Follow up by checking the ASN's BGP neighbours or recent BGP
    updates for deeper analysis.
    """
    logger.info("routing_status called for %s", resource)
    client = get_client(ctx)
    try:
        raw = await client.query("routing-status", {"resource": resource})
        return _curate_routing_status(raw)
    except RIPEStatAPIError as e:
        raise ToolError(f"RIPEstat routing-status: {e}") from e
    except httpx.TimeoutException:
        raise ToolError(
            f"RIPEstat routing-status timed out after {client.timeout}s"
        ) from None
    except httpx.HTTPStatusError as e:
        raise ToolError(
            f"RIPEstat routing-status returned HTTP {e.response.status_code}"
        ) from e
