"""visibility — RIS collector visibility for a prefix."""

import httpx
from fastmcp import Context
from fastmcp.exceptions import ToolError

from ..client import RIPEStatAPIError
from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import ResourceStr

logger = setup_logging("ripestat-mcp.tools.visibility")

_MAX_RRCS = 25


def _curate_rrc(v: dict) -> dict:
    """Curate a single RRC visibility entry."""
    probe = v.get("probe") or {}
    ipv4_peer_count = v.get("ipv4_full_table_peer_count") or 0
    ipv4_not_seeing = len(v.get("ipv4_full_table_peers_not_seeing") or [])

    rrc: dict = {
        "name": probe.get("name", ""),
        "city": probe.get("city", ""),
        "country": probe.get("country", ""),
        "ixp": probe.get("ixp", ""),
        "ipv4_peers_seeing": max(ipv4_peer_count - ipv4_not_seeing, 0),
        "ipv4_full_table_peer_count": ipv4_peer_count,
        "ipv4_peers_not_seeing": ipv4_not_seeing,
    }

    ipv6_peer_count = v.get("ipv6_full_table_peer_count") or 0
    if ipv6_peer_count > 0:
        ipv6_not_seeing = len(v.get("ipv6_full_table_peers_not_seeing") or [])
        rrc["ipv6_peers_seeing"] = max(ipv6_peer_count - ipv6_not_seeing, 0)
        rrc["ipv6_full_table_peer_count"] = ipv6_peer_count
        rrc["ipv6_peers_not_seeing"] = ipv6_not_seeing

    return rrc


def _curate_visibility(raw: dict) -> dict:
    """Extract per-RRC visibility data and compute summary.

    Args:
        raw: The ``data`` dict from the RIPEstat response envelope.

    Returns:
        Curated dict with summary and per-RRC visibility details.
    """
    visibilities = raw.get("visibilities") or []

    # Compute summary across ALL RRCs (before capping)
    full_vis = 0
    partial_vis = 0
    not_visible = 0

    for v in visibilities:
        peer_count = v.get("ipv4_full_table_peer_count") or 0
        not_seeing = len(v.get("ipv4_full_table_peers_not_seeing") or [])
        seeing = peer_count - not_seeing
        if peer_count == 0:
            not_visible += 1
        elif seeing == peer_count:
            full_vis += 1
        else:
            partial_vis += 1

    return {
        "resource": raw.get("resource", ""),
        "query_time": raw.get("query_time", ""),
        "total_rrcs": len(visibilities),
        "summary": {
            "ipv4_full_visibility": full_vis,
            "ipv4_partial_visibility": partial_vis,
            "ipv4_not_visible": not_visible,
        },
        "rrcs": [_curate_rrc(v) for v in visibilities[:_MAX_RRCS]],
    }


@mcp.tool(
    name="visibility",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"ripestat", "prefix"},
)
async def visibility(ctx: Context, resource: ResourceStr) -> dict:
    """How visible is a prefix in BGP routing tables — RIPE RIS collector visibility breakdown.

    Shows which BGP route collectors see the prefix and how many
    full-table peers at each collector can reach it. Includes an
    IPv4-based summary of full / partial / no visibility across all
    collectors.

    Common phrasings this answers:
    - "how visible is a prefix in routing tables"
    - "is this prefix globally visible in BGP"
    - "prefix propagation / visibility check"
    - "is this prefix being reached by all peers"
    - "RIS collector visibility"

    Examples:
        - resource: "193.0.0.0/21" — RIPE NCC prefix
        - resource: "8.8.8.0/24" — Google DNS prefix

    Low visibility may indicate routing problems, blackholing, or a
    very new announcement. Use to verify prefix propagation.
    """
    logger.info("visibility called for %s", resource)
    client = get_client(ctx)
    try:
        raw = await client.query("visibility", {"resource": resource})
        return _curate_visibility(raw)
    except RIPEStatAPIError as e:
        raise ToolError(f"RIPEstat visibility: {e}") from e
    except httpx.TimeoutException:
        raise ToolError(
            f"RIPEstat visibility timed out after {client.timeout}s"
        ) from None
    except httpx.HTTPStatusError as e:
        raise ToolError(
            f"RIPEstat visibility returned HTTP {e.response.status_code}"
        ) from e
