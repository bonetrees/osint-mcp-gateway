"""reverse_dns — reverse DNS delegations for a prefix."""

import httpx
from fastmcp import Context
from fastmcp.exceptions import ToolError

from ..client import RIPEStatAPIError
from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import ResourceStr

logger = setup_logging("ripestat-mcp.tools.reverse_dns")

_MAX_DELEGATIONS = 20


def _parse_delegation(entries: list[dict]) -> dict:
    """Transform a list of key-value dicts into a structured delegation.

    RIPEstat returns delegations as lists of ``{"key": ..., "value": ...}``
    dicts. This function extracts the useful fields into a flat dict.
    """
    domain = ""
    description = ""
    nameservers: list[str] = []
    created = ""
    last_modified = ""
    source = ""

    for entry in entries:
        key = entry.get("key", "")
        value = entry.get("value", "")
        if key == "domain":
            domain = value
        elif key == "descr":
            description = value
        elif key == "nserver":
            nameservers.append(value)
        elif key == "created":
            created = value
        elif key == "last-modified":
            last_modified = value
        elif key == "source":
            source = value

    return {
        "domain": domain,
        "description": description,
        "nameservers": nameservers,
        "created": created,
        "last_modified": last_modified,
        "source": source,
    }


def _curate_reverse_dns(raw: dict) -> dict:
    """Extract reverse DNS delegations from the raw response.

    Args:
        raw: The ``data`` dict from the RIPEstat response envelope.

    Returns:
        Curated dict with structured delegation entries.
    """
    delegations_raw = raw.get("delegations") or []

    delegations = [_parse_delegation(d) for d in delegations_raw[:_MAX_DELEGATIONS]]

    return {
        "resource": raw.get("resource", ""),
        "query_time": raw.get("query_time", ""),
        "total_delegations": len(delegations_raw),
        "delegations": delegations,
    }


@mcp.tool(
    name="reverse_dns",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"ripestat", "dns"},
)
async def reverse_dns(ctx: Context, resource: ResourceStr) -> dict:
    """Get reverse DNS delegations for a prefix.

    Shows which nameservers are authoritative for reverse DNS zones
    within a prefix. Returns up to 20 delegations with nameserver
    lists and creation dates.

    Examples:
        - resource: "193.0.0.0/21" — RIPE NCC prefix delegations
        - resource: "8.8.8.0/24" — Google DNS prefix

    For individual IP PTR lookups, use a single-IP reverse DNS tool
    instead. For delegation health checks, use a consistency check.
    """
    logger.info("reverse_dns called for %s", resource)
    client = get_client(ctx)
    try:
        raw = await client.query("reverse-dns", {"resource": resource})
        return _curate_reverse_dns(raw)
    except RIPEStatAPIError as e:
        raise ToolError(f"RIPEstat reverse-dns: {e}") from e
    except httpx.TimeoutException:
        raise ToolError(
            f"RIPEstat reverse-dns timed out after {client.timeout}s"
        ) from None
    except httpx.HTTPStatusError as e:
        raise ToolError(
            f"RIPEstat reverse-dns returned HTTP {e.response.status_code}"
        ) from e
