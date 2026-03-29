"""rpki_history — ROA change history for a prefix or ASN."""

import httpx
from fastmcp import Context
from fastmcp.exceptions import ToolError

from ..client import RIPEStatAPIError
from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import ResourceStr

logger = setup_logging("ripestat-mcp.tools.rpki_history")

_MAX_HISTORY_ENTRIES = 50


def _curate_rpki_history(raw: dict) -> dict:
    """Extract ROA history from the raw response.

    Handles both prefix-shaped and ASN-shaped timeseries entries,
    producing a unified output format.

    Args:
        raw: The ``data`` dict from the RIPEstat response envelope.

    Returns:
        Curated dict with capped history entries.
    """
    timeseries = raw.get("timeseries") or []
    total = len(timeseries)

    # Take most recent entries (tail of timeseries)
    recent = (
        timeseries[-_MAX_HISTORY_ENTRIES:]
        if total > _MAX_HISTORY_ENTRIES
        else timeseries
    )

    entries: list[dict] = []
    for entry in recent:
        curated: dict = {
            "time": entry.get("time", ""),
            "family": entry.get("family", 0),
        }

        if "asn" in entry:
            # ASN-shaped entry
            curated["asn"] = str(entry.get("asn") or "")
            rpki = entry.get("rpki") or {}
            curated["vrp_count"] = rpki.get("vrp_count", 0)
            curated["address_space"] = rpki.get("address_space", 0)
        else:
            # Prefix-shaped entry
            curated["prefix"] = entry.get("prefix", "")
            curated["vrp_count"] = entry.get("vrp_count", 0)
            curated["max_length"] = entry.get("max_length", 0)

        entries.append(curated)

    return {
        "resource": raw.get("resource", ""),
        "total_entries": total,
        "entries": entries,
    }


@mcp.tool(
    name="rpki_history",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"ripestat", "rpki", "security"},
)
async def rpki_history(ctx: Context, resource: ResourceStr) -> dict:
    """Show RPKI ROA history for a prefix or ASN.

    Returns a timeline of Route Origin Authorization changes.
    Shows up to 50 most recent entries with a total count.

    Examples:
        - resource: "193.0.0.0/21" — ROA history for RIPE NCC prefix
        - resource: "AS3333" — RPKI coverage history for RIPE NCC ASN

    Sudden ROA changes can indicate ownership transfers or hijack
    preparation. Use to track RPKI deployment over time.
    """
    logger.info("rpki_history called for %s", resource)
    client = get_client(ctx)
    try:
        raw = await client.query("rpki-history", {"resource": resource})
        return _curate_rpki_history(raw)
    except RIPEStatAPIError as e:
        raise ToolError(f"RIPEstat rpki-history: {e}") from e
    except httpx.TimeoutException:
        raise ToolError(
            f"RIPEstat rpki-history timed out after {client.timeout}s"
        ) from None
    except httpx.HTTPStatusError as e:
        raise ToolError(
            f"RIPEstat rpki-history returned HTTP {e.response.status_code}"
        ) from e
