"""maxmind_geo_lite — IP geolocation via MaxMind GeoLite database."""

import httpx
from fastmcp import Context
from fastmcp.exceptions import ToolError

from ..client import RIPEStatAPIError
from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import ResourceStr

logger = setup_logging("ripestat-mcp.tools.maxmind_geo_lite")

_MAX_LOCATIONS = 50


def _curate_maxmind_geo_lite(raw: dict) -> dict:
    """Extract geolocation data from the raw response.

    Flattens the nested located_resources/locations structure into
    a single list of location entries.

    Args:
        raw: The ``data`` dict from the RIPEstat response envelope.

    Returns:
        Curated dict with flattened location entries.
    """
    located = raw.get("located_resources") or []
    locations: list[dict] = []

    for lr in located:
        for loc in lr.get("locations") or []:
            locations.append(
                {
                    "country": loc.get("country", ""),
                    "city": loc.get("city", ""),
                    "latitude": loc.get("latitude", 0.0),
                    "longitude": loc.get("longitude", 0.0),
                    "covered_percentage": loc.get("covered_percentage", 0.0),
                    "covering_prefixes": loc.get("resources") or [],
                }
            )

    return {
        "resource": raw.get("parameters", {}).get("resource", ""),
        "result_time": raw.get("result_time", ""),
        "total_locations": len(locations),
        "locations": locations[:_MAX_LOCATIONS],
    }


@mcp.tool(
    name="maxmind_geo_lite",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"ripestat", "geolocation"},
)
async def maxmind_geo_lite(ctx: Context, resource: ResourceStr) -> dict:
    """IP geolocation via MaxMind GeoLite — country, city, and coordinates for an IP or prefix.

    Returns city-level geolocation for IP addresses and country-level
    aggregation for CIDR prefixes. Returns up to 50 locations with a
    total count. No MaxMind API key needed (proxied via RIPEstat).

    Common phrasings this answers:
    - "geolocation of an IP" / "geo lookup for an IP"
    - "where is this IP located physically"
    - "city / country for an IP address"
    - "MaxMind / GeoIP / GeoLite lookup"
    - "geolocate a prefix"

    Examples:
        - resource: "8.8.8.8" — Google DNS location
        - resource: "193.0.0.0/21" — RIPE NCC prefix locations

    More granular than RIR-based geolocation. Use for determining
    physical server locations rather than registration country.
    """
    logger.info("maxmind_geo_lite called for %s", resource)
    client = get_client(ctx)
    try:
        raw = await client.query("maxmind-geo-lite", {"resource": resource})
        return _curate_maxmind_geo_lite(raw)
    except RIPEStatAPIError as e:
        raise ToolError(f"RIPEstat maxmind-geo-lite: {e}") from e
    except httpx.TimeoutException:
        raise ToolError(
            f"RIPEstat maxmind-geo-lite timed out after {client.timeout}s"
        ) from None
    except httpx.HTTPStatusError as e:
        raise ToolError(
            f"RIPEstat maxmind-geo-lite returned HTTP {e.response.status_code}"
        ) from e
