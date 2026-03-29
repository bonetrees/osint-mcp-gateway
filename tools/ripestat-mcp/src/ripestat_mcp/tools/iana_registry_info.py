"""iana_registry_info — IANA registry entries for a resource."""

import httpx
from fastmcp import Context
from fastmcp.exceptions import ToolError

from ..client import RIPEStatAPIError
from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import ResourceStr

logger = setup_logging("ripestat-mcp.tools.iana_registry_info")

_MAX_ENTRIES = 10


def _curate_iana_registry_info(raw: dict) -> dict:
    """Extract IANA registry entries from the raw response.

    Args:
        raw: The ``data`` dict from the RIPEstat response envelope.

    Returns:
        Curated dict with registry entries and key details.
    """
    resources = raw.get("resources") or []

    entries = [
        {
            "resource": r.get("resource", ""),
            "type_properties": r.get("type_properties") or [],
            "description": r.get("description", ""),
            "whois_server": (r.get("details") or {}).get("WHOIS", ""),
            "source": r.get("source", ""),
        }
        for r in resources[:_MAX_ENTRIES]
    ]

    return {
        "resource": raw.get("resource", ""),
        "total_entries": raw.get("returned", len(resources)),
        "entries": entries,
    }


@mcp.tool(
    name="iana_registry_info",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"ripestat", "registration"},
)
async def iana_registry_info(ctx: Context, resource: ResourceStr) -> dict:
    """Look up IANA registry entries for a resource.

    Shows the top-level IANA allocation data including which RIR
    received the delegation, special-purpose registry entries, and
    WHOIS server information. Returns up to 10 entries with a total
    count.

    Examples:
        - resource: "8.8.8.8" — IANA IPv4 delegation to ARIN
        - resource: "AS3333" — IANA ASN allocation

    Use to trace the original IANA delegation before regional
    allocation.
    """
    logger.info("iana_registry_info called for %s", resource)
    client = get_client(ctx)
    try:
        raw = await client.query("iana-registry-info", {"resource": resource})
        return _curate_iana_registry_info(raw)
    except RIPEStatAPIError as e:
        raise ToolError(f"RIPEstat iana-registry-info: {e}") from e
    except httpx.TimeoutException:
        raise ToolError(
            f"RIPEstat iana-registry-info timed out after {client.timeout}s"
        ) from None
    except httpx.HTTPStatusError as e:
        raise ToolError(
            f"RIPEstat iana-registry-info returned HTTP {e.response.status_code}"
        ) from e
