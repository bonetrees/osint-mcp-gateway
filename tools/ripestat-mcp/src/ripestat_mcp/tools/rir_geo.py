"""rir_geo — country-level geolocation from RIR allocation data."""

import httpx
from fastmcp import Context
from fastmcp.exceptions import ToolError

from ..client import RIPEStatAPIError
from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import ResourceStr

logger = setup_logging("ripestat-mcp.tools.rir_geo")

_MAX_LOCATIONS = 50


def _curate_rir_geo(raw: dict) -> dict:
    """Extract country-level geolocation from the raw response.

    Args:
        raw: The ``data`` dict from the RIPEstat response envelope.

    Returns:
        Curated dict with located resources and country codes.
    """
    located = raw.get("located_resources") or []
    params = raw.get("parameters") or {}

    locations = [
        {
            "resource": loc.get("resource", ""),
            "country": loc.get("location", ""),
        }
        for loc in located[:_MAX_LOCATIONS]
    ]

    return {
        "resource": params.get("resource", ""),
        "result_time": raw.get("result_time", ""),
        "total_locations": len(located),
        "locations": locations,
    }


@mcp.tool(
    name="rir_geo",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"ripestat", "registration", "geolocation"},
)
async def rir_geo(ctx: Context, resource: ResourceStr) -> dict:
    """Get country-level geolocation based on RIR allocation data.

    Shows where a resource is registered according to the responsible
    RIR. Returns up to 50 locations with a total count. More
    authoritative than IP geolocation databases for determining
    registration country.

    Examples:
        - resource: "8.8.8.8" — registered in US (ARIN)
        - resource: "AS3333" — registered in NL (RIPE NCC)

    For finer-grained city-level geolocation, use a MaxMind-based
    lookup instead.
    """
    logger.info("rir_geo called for %s", resource)
    client = get_client(ctx)
    try:
        raw = await client.query("rir-geo", {"resource": resource})
        return _curate_rir_geo(raw)
    except RIPEStatAPIError as e:
        raise ToolError(f"RIPEstat rir-geo: {e}") from e
    except httpx.TimeoutException:
        raise ToolError(f"RIPEstat rir-geo timed out after {client.timeout}s") from None
    except httpx.HTTPStatusError as e:
        raise ToolError(
            f"RIPEstat rir-geo returned HTTP {e.response.status_code}"
        ) from e
