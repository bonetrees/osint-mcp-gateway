"""dns_blocklists — DNSBL listing check for an IP address."""

import httpx
from fastmcp import Context
from fastmcp.exceptions import ToolError

from ..client import RIPEStatAPIError
from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import IPAddressStr

logger = setup_logging("ripestat-mcp.tools.dns_blocklists")


def _curate_dns_blocklists(raw: dict) -> dict:
    """Extract blocklist check results from the raw response.

    Handles both complete and pending (processing) states.

    Args:
        raw: The ``data`` dict from the RIPEstat response envelope.

    Returns:
        Curated dict with blocklist results and pending status.
    """
    pending = raw.get("pending_results", False)
    blocklists_meta = raw.get("blocklists") or {}
    results_data = raw.get("data") or {}
    params = raw.get("parameters") or {}

    checked: list[dict] = []
    listings: list[dict] = []

    if not pending:
        for bl_id, result in results_data.items():
            meta = blocklists_meta.get(bl_id) or {}
            status = result.get("status", "unknown")
            entry = {
                "id": bl_id,
                "name": meta.get("name", ""),
                "operator": meta.get("operator", ""),
                "status": status,
            }
            checked.append(entry)
            if status == "listed":
                listings.append(entry)

    return {
        "resource": params.get("resource", ""),
        "pending_results": pending,
        "total_blocklists": len(blocklists_meta),
        "listed_count": len(listings),
        "listings": listings,
        "checked_blocklists": checked,
    }


@mcp.tool(
    name="dns_blocklists",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"ripestat", "dns", "reputation"},
)
async def dns_blocklists(ctx: Context, resource: IPAddressStr) -> dict:
    """Is this IP on a DNS blocklist (DNSBL)? — checks Spamhaus, Barracuda, and others.

    Checks an IP address against multiple DNS-based blocklists (DNSBLs)
    used for email anti-spam and abuse detection. Returns which
    blocklists the IP appears on.

    Common phrasings this answers:
    - "is this IP on a DNS blocklist" / "DNSBL check"
    - "is this IP on a spam blacklist"
    - "is this IP listed on Spamhaus / Barracuda"
    - "RBL / DNSBL listing for an IP"
    - "is this IP a known spam source"

    Examples:
        - resource: "8.8.8.8" — Google DNS (likely clean)
        - resource: "1.2.3.4" — check any IP

    If ``pending_results`` is true, the check is still running.
    Wait approximately 5 seconds and retry the same query to get
    complete results.

    Use for email infrastructure investigation and spam / abuse
    detection.
    """
    logger.info("dns_blocklists called for %s", resource)
    client = get_client(ctx)
    try:
        raw = await client.query("dns-blocklists", {"resource": resource})
        return _curate_dns_blocklists(raw)
    except RIPEStatAPIError as e:
        raise ToolError(f"RIPEstat dns-blocklists: {e}") from e
    except httpx.TimeoutException:
        raise ToolError(
            f"RIPEstat dns-blocklists timed out after {client.timeout}s"
        ) from None
    except httpx.HTTPStatusError as e:
        raise ToolError(
            f"RIPEstat dns-blocklists returned HTTP {e.response.status_code}"
        ) from e
