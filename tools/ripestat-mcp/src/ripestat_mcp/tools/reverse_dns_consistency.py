"""reverse_dns_consistency — reverse DNS delegation health check for a prefix."""

import httpx
from fastmcp import Context
from fastmcp.exceptions import ToolError

from ..client import RIPEStatAPIError
from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import ResourceStr

logger = setup_logging("ripestat-mcp.tools.reverse_dns_consistency")

_MAX_DOMAINS = 50


def _curate_reverse_dns_consistency(raw: dict) -> dict:
    """Extract reverse DNS consistency data from the raw response.

    Flattens the nested ipv4/ipv6 prefix structure into a single list
    with ip_version tags.

    Args:
        raw: The ``data`` dict from the RIPEstat response envelope.

    Returns:
        Curated dict with flattened prefix consistency entries.
    """
    prefixes_raw = raw.get("prefixes") or {}
    curated_prefixes: list[dict] = []

    for ip_version in ("ipv4", "ipv6"):
        version_data = prefixes_raw.get(ip_version) or {}
        for prefix_key, prefix_info in version_data.items():
            domains = prefix_info.get("domains") or []
            missing = sum(1 for d in domains if not d.get("found", False))
            curated_prefixes.append(
                {
                    "prefix": prefix_key,
                    "ip_version": ip_version,
                    "complete": prefix_info.get("complete", False),
                    "total_domains": len(domains),
                    "missing_domains": missing,
                    "domains": [
                        {
                            "domain": d.get("domain", ""),
                            "prefix": d.get("prefix", ""),
                            "found": d.get("found", False),
                        }
                        for d in domains[:_MAX_DOMAINS]
                    ],
                }
            )

    return {
        "resource": raw.get("resource", ""),
        "query_time": raw.get("query_time", ""),
        "source": raw.get("source", ""),
        "prefixes": curated_prefixes,
    }


@mcp.tool(
    name="reverse_dns_consistency",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"ripestat", "dns"},
)
async def reverse_dns_consistency(ctx: Context, resource: ResourceStr) -> dict:
    """Check if reverse DNS delegations are properly configured for a prefix.

    Detects lame delegations and missing reverse DNS zones. Shows
    which domains are found vs missing for each prefix. Returns up
    to 50 domains per prefix entry.

    Examples:
        - resource: "193.0.0.0/21" — RIPE NCC prefix
        - resource: "8.8.8.0/24" — Google DNS prefix

    Use to audit reverse DNS hygiene and identify misconfigured
    PTR zones.
    """
    logger.info("reverse_dns_consistency called for %s", resource)
    client = get_client(ctx)
    try:
        raw = await client.query("reverse-dns-consistency", {"resource": resource})
        return _curate_reverse_dns_consistency(raw)
    except RIPEStatAPIError as e:
        raise ToolError(f"RIPEstat reverse-dns-consistency: {e}") from e
    except httpx.TimeoutException:
        raise ToolError(
            f"RIPEstat reverse-dns-consistency timed out after {client.timeout}s"
        ) from None
    except httpx.HTTPStatusError as e:
        raise ToolError(
            f"RIPEstat reverse-dns-consistency returned HTTP "
            f"{e.response.status_code}"
        ) from e
