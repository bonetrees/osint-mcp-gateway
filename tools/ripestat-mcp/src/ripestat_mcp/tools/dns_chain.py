"""dns_chain — full DNS delegation chain for a domain."""

import httpx
from fastmcp import Context
from fastmcp.exceptions import ToolError

from ..client import RIPEStatAPIError
from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import DomainStr

logger = setup_logging("ripestat-mcp.tools.dns_chain")


def _curate_dns_chain(raw: dict) -> dict:
    """Extract DNS delegation chain from the raw response.

    Args:
        raw: The ``data`` dict from the RIPEstat response envelope.

    Returns:
        Curated dict with forward/reverse nodes and nameservers.
    """
    return {
        "resource": raw.get("resource", ""),
        "query_time": raw.get("query_time", ""),
        "forward_nodes": raw.get("forward_nodes") or {},
        "reverse_nodes": raw.get("reverse_nodes") or {},
        "authoritative_nameservers": raw.get("authoritative_nameservers") or [],
        "nameservers": raw.get("nameservers") or [],
    }


@mcp.tool(
    name="dns_chain",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"ripestat", "dns"},
)
async def dns_chain(ctx: Context, resource: DomainStr) -> dict:
    """Show the full DNS delegation chain for a domain.

    Returns forward nodes (domain to IP), reverse nodes (IP to
    hostname), and authoritative nameservers. Use to verify proper
    delegation and trace the resolution path.

    Examples:
        - resource: "ripe.net" — RIPE NCC domain
        - resource: "google.com" — Google domain

    Complements live DNS resolution tools with a delegation-level
    view of the DNS hierarchy.
    """
    logger.info("dns_chain called for %s", resource)
    client = get_client(ctx)
    try:
        raw = await client.query("dns-chain", {"resource": resource})
        return _curate_dns_chain(raw)
    except RIPEStatAPIError as e:
        raise ToolError(f"RIPEstat dns-chain: {e}") from e
    except httpx.TimeoutException:
        raise ToolError(
            f"RIPEstat dns-chain timed out after {client.timeout}s"
        ) from None
    except httpx.HTTPStatusError as e:
        raise ToolError(
            f"RIPEstat dns-chain returned HTTP {e.response.status_code}"
        ) from e
