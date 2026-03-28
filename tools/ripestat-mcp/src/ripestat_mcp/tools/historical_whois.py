"""historical_whois — WHOIS object change history for a resource."""

import httpx
from fastmcp import Context
from fastmcp.exceptions import ToolError

from ..client import RIPEStatAPIError
from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import ResourceStr

logger = setup_logging("ripestat-mcp.tools.historical_whois")

_MAX_VERSIONS = 30


def _curate_historical_whois(raw: dict) -> dict:
    """Extract version history from the raw response.

    Args:
        raw: The ``data`` dict from the RIPEstat response envelope.

    Returns:
        Curated dict with version timeline (objects omitted for size).
    """
    versions_raw = raw.get("versions") or []

    versions = [
        {
            "version": v.get("version", 0),
            "from_time": v.get("from_time", ""),
            "to_time": v.get("to_time", ""),
        }
        for v in versions_raw[:_MAX_VERSIONS]
    ]

    return {
        "resource": raw.get("resource", ""),
        "database": raw.get("database", ""),
        "object_type": raw.get("type", ""),
        "num_versions": raw.get("num_versions") or 0,
        "versions": versions,
    }


@mcp.tool(
    name="historical_whois",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"ripestat", "registration", "history"},
)
async def historical_whois(ctx: Context, resource: ResourceStr) -> dict:
    """Show historical changes to WHOIS/RIPE DB objects for a resource.

    Returns a timeline of object versions showing when registration
    records were created and modified. Up to 30 most recent versions.
    Best coverage for RIPE region resources.

    Examples:
        - resource: "193.0.0.0/21" — RIPE NCC prefix history
        - resource: "AS3333" — RIPE NCC ASN history

    Use to detect recent ownership changes or track registration
    modifications over time.
    """
    logger.info("historical_whois called for %s", resource)
    client = get_client(ctx)
    try:
        raw = await client.query("historical-whois", {"resource": resource})
        return _curate_historical_whois(raw)
    except RIPEStatAPIError as e:
        raise ToolError(f"RIPEstat historical-whois: {e}") from e
    except httpx.TimeoutException:
        raise ToolError(
            f"RIPEstat historical-whois timed out after {client.timeout}s"
        ) from None
    except httpx.HTTPStatusError as e:
        raise ToolError(
            f"RIPEstat historical-whois returned HTTP {e.response.status_code}"
        ) from e
