"""looking_glass — live BGP routes from RIPE RIS collectors."""

import httpx
from fastmcp import Context
from fastmcp.exceptions import ToolError

from ..client import RIPEStatAPIError
from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import ResourceStr

logger = setup_logging("ripestat-mcp.tools.looking_glass")

_MAX_RRCS = 10
_MAX_PEERS_PER_RRC = 3


def _curate_looking_glass(raw: dict, resource: str) -> dict:
    """Extract RRC route samples from the raw response.

    Args:
        raw: The ``data`` dict from the RIPEstat response envelope.
        resource: The queried resource (not present in raw data).

    Returns:
        Curated dict with capped RRCs and sample routes per RRC.
    """
    rrcs_raw = raw.get("rrcs") or []
    total_rrcs = len(rrcs_raw)
    total_peers = sum(len(rrc.get("peers") or []) for rrc in rrcs_raw)

    curated_rrcs: list[dict] = []
    for rrc in rrcs_raw[:_MAX_RRCS]:
        peers = rrc.get("peers") or []
        sample_routes: list[dict] = []
        for peer in peers[:_MAX_PEERS_PER_RRC]:
            route: dict = {
                "prefix": peer.get("prefix", ""),
                "as_path": peer.get("as_path", ""),
                "origin_asn": str(peer.get("asn_origin") or ""),
                "next_hop": peer.get("next_hop", ""),
                "peer": peer.get("peer", ""),
                "last_updated": peer.get("last_updated", ""),
            }
            community = peer.get("community", "")
            if community:
                route["community"] = community
            sample_routes.append(route)

        curated_rrcs.append(
            {
                "rrc": rrc.get("rrc", ""),
                "location": rrc.get("location", ""),
                "peer_count": len(peers),
                "sample_routes": sample_routes,
            }
        )

    return {
        "resource": resource,
        "total_rrcs": total_rrcs,
        "total_peers": total_peers,
        "rrcs": curated_rrcs,
    }


@mcp.tool(
    name="looking_glass",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"ripestat", "bgp"},
)
async def looking_glass(ctx: Context, resource: ResourceStr) -> dict:
    """View live BGP routes as seen by RIPE RIS route collectors worldwide.

    Shows AS paths, next hops, and communities from multiple vantage
    points. Returns up to 10 RRCs with 3 sample routes each. Use to
    verify global reachability or diagnose routing issues.

    Examples:
        - resource: "193.0.0.0/21" — RIPE NCC prefix
        - resource: "8.8.8.8" — Google DNS

    Combine with routing status or recent BGP update data to compare
    live paths against long-term behavior.
    """
    logger.info("looking_glass called for %s", resource)
    client = get_client(ctx)
    try:
        raw = await client.query("looking-glass", {"resource": resource})
        return _curate_looking_glass(raw, resource)
    except RIPEStatAPIError as e:
        raise ToolError(f"RIPEstat looking-glass: {e}") from e
    except httpx.TimeoutException:
        raise ToolError(
            f"RIPEstat looking-glass timed out after {client.timeout}s"
        ) from None
    except httpx.HTTPStatusError as e:
        raise ToolError(
            f"RIPEstat looking-glass returned HTTP {e.response.status_code}"
        ) from e
