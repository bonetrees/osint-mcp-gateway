"""bgp_updates — recent BGP announcements and withdrawals."""

from datetime import datetime, timedelta, timezone

import httpx
from fastmcp import Context
from fastmcp.exceptions import ToolError

from ..client import RIPEStatAPIError
from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import ResourceStr

logger = setup_logging("ripestat-mcp.tools.bgp_updates")

_MAX_UPDATES = 50


def _curate_bgp_updates(raw: dict) -> dict:
    """Extract recent BGP updates from the raw response.

    Args:
        raw: The ``data`` dict from the RIPEstat response envelope.

    Returns:
        Curated dict with update summary and capped update list.
    """
    updates_raw = raw.get("updates") or []
    total = raw.get("nr_updates", len(updates_raw))

    # Take the last N (most recent) updates
    recent = (
        updates_raw[-_MAX_UPDATES:] if len(updates_raw) > _MAX_UPDATES else updates_raw
    )

    curated_updates: list[dict] = []
    for u in recent:
        attrs = u.get("attrs") or {}
        curated_updates.append(
            {
                "timestamp": u.get("timestamp", ""),
                "type": u.get("type", ""),
                "target_prefix": attrs.get("target_prefix", ""),
                "as_path": attrs.get("path") or [],
                "source_id": attrs.get("source_id", ""),
            }
        )

    return {
        "resource": raw.get("resource", ""),
        "query_starttime": raw.get("query_starttime", ""),
        "query_endtime": raw.get("query_endtime", ""),
        "total_updates": total,
        "updates": curated_updates,
    }


@mcp.tool(
    name="bgp_updates",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"ripestat", "bgp"},
)
async def bgp_updates(
    ctx: Context,
    resource: ResourceStr,
    starttime: str | None = None,
    endtime: str | None = None,
) -> dict:
    """Recent BGP route updates over time — announcements and withdrawals for an ASN or prefix.

    Returns the BGP update stream for a resource over a chosen time
    window. Type "A" = announcement, "W" = withdrawal. Defaults to the
    last 1 hour if no time range is specified. Returns up to 50 most
    recent updates.

    Common phrasings this answers:
    - "BGP route updates over time" / "BGP changes for a prefix or AS"
    - "recent BGP announcements and withdrawals"
    - "routing churn / instability over a window"
    - "history of route changes for a prefix"

    Examples:
        - resource: "AS3333" — RIPE NCC BGP changes
        - resource: "193.0.0.0/21", starttime: "2024-01-15T00:00"
        - resource: "8.8.8.0/24" — Google DNS prefix

    Tips:
        - narrow the time window for busy prefixes to avoid hitting caps
        - check total_updates to see if results were capped

    After reviewing updates, compare with current routing state or
    live path visibility to assess impact.
    """
    logger.info("bgp_updates called for %s", resource)

    now = datetime.now(timezone.utc)
    if endtime is None:
        endtime = now.strftime("%Y-%m-%dT%H:%M:%S")
    if starttime is None:
        starttime = (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S")

    client = get_client(ctx)
    try:
        raw = await client.query(
            "bgp-updates",
            {
                "resource": resource,
                "starttime": starttime,
                "endtime": endtime,
            },
        )
        return _curate_bgp_updates(raw)
    except RIPEStatAPIError as e:
        raise ToolError(f"RIPEstat bgp-updates: {e}") from e
    except httpx.TimeoutException:
        raise ToolError(
            f"RIPEstat bgp-updates timed out after {client.timeout}s"
        ) from None
    except httpx.HTTPStatusError as e:
        raise ToolError(
            f"RIPEstat bgp-updates returned HTTP {e.response.status_code}"
        ) from e
