"""reverse_dns_ip — PTR record lookup for a single IP address."""

import httpx
from fastmcp import Context
from fastmcp.exceptions import ToolError

from ..client import RIPEStatAPIError
from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import IPAddressStr

logger = setup_logging("ripestat-mcp.tools.reverse_dns_ip")


def _curate_reverse_dns_ip(raw: dict) -> dict:
    """Extract PTR hostname(s) from the raw response.

    Args:
        raw: The ``data`` dict from the RIPEstat response envelope.

    Returns:
        Curated dict with hostname list and count.
    """
    hostnames = raw.get("result") or []
    return {
        "resource": raw.get("resource", ""),
        "query_time": raw.get("query_time", ""),
        "hostnames": hostnames,
        "hostname_count": len(hostnames),
    }


@mcp.tool(
    name="reverse_dns_ip",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"ripestat", "dns"},
)
async def reverse_dns_ip(ctx: Context, resource: IPAddressStr) -> dict:
    """Get reverse DNS (PTR) hostname for a single IP address.

    Quick lookup returning the PTR record(s) for an IP. Useful for
    identifying server hostnames during investigations.

    Examples:
        - resource: "8.8.8.8" — returns "dns.google"
        - resource: "1.1.1.1" — Cloudflare DNS

    For prefix-level reverse DNS delegations, use a reverse DNS
    delegation tool instead.
    """
    logger.info("reverse_dns_ip called for %s", resource)
    client = get_client(ctx)
    try:
        raw = await client.query("reverse-dns-ip", {"resource": resource})
        return _curate_reverse_dns_ip(raw)
    except RIPEStatAPIError as e:
        raise ToolError(f"RIPEstat reverse-dns-ip: {e}") from e
    except httpx.TimeoutException:
        raise ToolError(
            f"RIPEstat reverse-dns-ip timed out after {client.timeout}s"
        ) from None
    except httpx.HTTPStatusError as e:
        raise ToolError(
            f"RIPEstat reverse-dns-ip returned HTTP {e.response.status_code}"
        ) from e
