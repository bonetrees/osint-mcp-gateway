"""rir — which RIR manages a resource."""

import httpx
from fastmcp import Context
from fastmcp.exceptions import ToolError

from ..client import RIPEStatAPIError
from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import ResourceStr

logger = setup_logging("ripestat-mcp.tools.rir")


def _curate_rir(raw: dict) -> dict:
    """Extract RIR assignment from the raw response.

    Args:
        raw: The ``data`` dict from the RIPEstat response envelope.

    Returns:
        Curated dict with RIR name(s) and time range.
    """
    rirs = raw.get("rirs") or []
    return {
        "resource": raw.get("resource", ""),
        "query_time": raw.get("query_endtime", raw.get("latest", "")),
        "rirs": [
            {
                "rir": r.get("rir", ""),
                "first_time": r.get("first_time", ""),
                "last_time": r.get("last_time", ""),
            }
            for r in rirs
        ],
    }


@mcp.tool(
    name="rir",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"ripestat", "registration"},
)
async def rir(ctx: Context, resource: ResourceStr) -> dict:
    """RIR allocation for a resource (IP, prefix, or ASN).

    Quick lookup to determine the RIR allocation: which Regional
    Internet Registry (RIPE NCC, ARIN, APNIC, LACNIC, or AFRINIC) is
    responsible for a resource. Returns the RIR name plus the time
    range of the allocation.

    Common phrasings this answers:
    - "RIR allocation for a prefix / IP / ASN"
    - "which RIR manages this resource"
    - "which Regional Internet Registry allocated this prefix"
    - "ARIN / RIPE / APNIC / LACNIC / AFRINIC for an IP"

    Examples:
        - resource: "8.8.8.8" — Google DNS (ARIN)
        - resource: "AS3333" — RIPE NCC

    Use to determine which regional database to query for more
    detailed registration information.
    """
    logger.info("rir called for %s", resource)
    client = get_client(ctx)
    try:
        raw = await client.query("rir", {"resource": resource})
        return _curate_rir(raw)
    except RIPEStatAPIError as e:
        raise ToolError(f"RIPEstat rir: {e}") from e
    except httpx.TimeoutException:
        raise ToolError(f"RIPEstat rir timed out after {client.timeout}s") from None
    except httpx.HTTPStatusError as e:
        raise ToolError(f"RIPEstat rir returned HTTP {e.response.status_code}") from e
