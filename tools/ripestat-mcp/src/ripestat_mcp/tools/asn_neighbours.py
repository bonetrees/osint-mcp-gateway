"""asn_neighbours — BGP peer ASNs for a given AS number."""

import httpx
from fastmcp import Context
from fastmcp.exceptions import ToolError

from ..client import RIPEStatAPIError
from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import ASNStr

logger = setup_logging("ripestat-mcp.tools.asn_neighbours")

_MAX_NEIGHBOURS_PER_DIRECTION = 20


def _curate_asn_neighbours(raw: dict) -> dict:
    """Extract top neighbours per direction from the raw response.

    Args:
        raw: The ``data`` dict from the RIPEstat response envelope.

    Returns:
        Curated dict with neighbour counts and top-20 per direction.
    """
    neighbours = raw.get("neighbours") or []

    left = sorted(
        [n for n in neighbours if n.get("type") == "left"],
        key=lambda n: n.get("power", 0),
        reverse=True,
    )[:_MAX_NEIGHBOURS_PER_DIRECTION]

    right = sorted(
        [n for n in neighbours if n.get("type") == "right"],
        key=lambda n: n.get("power", 0),
        reverse=True,
    )[:_MAX_NEIGHBOURS_PER_DIRECTION]

    def _pick(n: dict) -> dict:
        return {
            "asn": n.get("asn", 0),
            "power": n.get("power", 0),
            "v4_peers": n.get("v4_peers", 0),
            "v6_peers": n.get("v6_peers", 0),
        }

    return {
        "resource": raw.get("resource", ""),
        "query_endtime": raw.get("query_endtime", ""),
        "neighbour_counts": raw.get("neighbour_counts") or {},
        "top_left_neighbours": [_pick(n) for n in left],
        "top_right_neighbours": [_pick(n) for n in right],
    }


@mcp.tool(
    name="asn_neighbours",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"ripestat", "bgp"},
)
async def asn_neighbours(ctx: Context, resource: ASNStr) -> dict:
    """Find an AS's BGP neighbours / neighbouring ASNs (upstream and downstream peers).

    Returns the total counts and the top 20 neighbouring autonomous
    systems per direction, sorted by peering power. Use to map an
    organization's transit and peering relationships in BGP.

    Common phrasings this answers:
    - "neighbouring ASNs in BGP" / "BGP neighbours of an AS"
    - "ASN neighbours" / "neighbouring autonomous systems"
    - "upstream and downstream peers for an ASN"
    - "transit providers / customers for an AS"
    - "BGP peering relationships for an ASN"

    - Left neighbours = upstream providers / transit
    - Right neighbours = downstream customers

    Examples:
        - resource: "AS3333" — RIPE NCC
        - resource: "15169" — Google (AS prefix optional)

    After identifying key neighbours, inspect routing consistency or
    overall routing status for this ASN to complete the picture.
    """
    logger.info("asn_neighbours called for %s", resource)
    client = get_client(ctx)
    try:
        raw = await client.query("asn-neighbours", {"resource": resource})
        return _curate_asn_neighbours(raw)
    except RIPEStatAPIError as e:
        raise ToolError(f"RIPEstat asn-neighbours: {e}") from e
    except httpx.TimeoutException:
        raise ToolError(
            f"RIPEstat asn-neighbours timed out after {client.timeout}s"
        ) from None
    except httpx.HTTPStatusError as e:
        raise ToolError(
            f"RIPEstat asn-neighbours returned HTTP {e.response.status_code}"
        ) from e
