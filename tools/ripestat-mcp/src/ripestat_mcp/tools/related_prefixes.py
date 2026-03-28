"""related_prefixes — topologically related prefixes."""

import httpx
from fastmcp import Context
from fastmcp.exceptions import ToolError

from ..client import RIPEStatAPIError
from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import ResourceStr

logger = setup_logging("ripestat-mcp.tools.related_prefixes")

_MAX_RELATED_PREFIXES = 50


def _curate_related_prefixes(raw: dict) -> dict:
    """Extract related prefix entries from the raw response.

    Args:
        raw: The ``data`` dict from the RIPEstat response envelope.

    Returns:
        Curated dict with related prefixes and their relationships.
    """
    prefixes_raw = raw.get("prefixes") or []

    prefixes = [
        {
            "prefix": p.get("prefix", ""),
            "origin_asn": str(p.get("origin_asn") or ""),
            "asn_name": p.get("asn_name", ""),
            "relationship": p.get("relationship", ""),
        }
        for p in prefixes_raw[:_MAX_RELATED_PREFIXES]
    ]

    return {
        "resource": raw.get("resource", ""),
        "query_time": raw.get("query_time", ""),
        "total_prefixes": len(prefixes_raw),
        "prefixes": prefixes,
    }


@mcp.tool(
    name="related_prefixes",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"ripestat", "prefix"},
)
async def related_prefixes(ctx: Context, resource: ResourceStr) -> dict:
    """Find prefixes topologically related to a prefix or IP.

    Shows adjacent, overlapping, more-specific, and less-specific
    prefixes. Returns up to 50 related prefixes with relationship type.

    Examples:
        - resource: "193.0.0.0/21" — RIPE NCC prefix
        - resource: "8.8.8.0/24" — Google DNS prefix

    Use to discover nearby address space, identify potential
    misconfigurations, or detect unexpected more-specific announcements.
    """
    logger.info("related_prefixes called for %s", resource)
    client = get_client(ctx)
    try:
        raw = await client.query("related-prefixes", {"resource": resource})
        return _curate_related_prefixes(raw)
    except RIPEStatAPIError as e:
        raise ToolError(f"RIPEstat related-prefixes: {e}") from e
    except httpx.TimeoutException:
        raise ToolError(
            f"RIPEstat related-prefixes timed out after {client.timeout}s"
        ) from None
    except httpx.HTTPStatusError as e:
        raise ToolError(
            f"RIPEstat related-prefixes returned HTTP {e.response.status_code}"
        ) from e
