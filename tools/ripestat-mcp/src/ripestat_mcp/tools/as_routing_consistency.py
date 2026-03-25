"""as_routing_consistency — IRR vs BGP comparison for an ASN."""

import httpx
from fastmcp import Context
from fastmcp.exceptions import ToolError

from ..client import RIPEStatAPIError
from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import ASNStr

logger = setup_logging("ripestat-mcp.tools.as_routing_consistency")

_MAX_PREFIXES = 50
_MAX_INCONSISTENT = 20


def _summarise_peers(peers: list[dict]) -> tuple[dict, list[dict]]:
    """Compute summary counts and extract inconsistent entries.

    Returns:
        Tuple of (summary dict, inconsistent entries capped at 20).
    """
    total = len(peers)
    in_both = 0
    bgp_only = 0
    whois_only = 0
    neither = 0
    inconsistent: list[dict] = []

    for p in peers:
        in_bgp = p.get("in_bgp", False)
        in_whois = p.get("in_whois", False)
        if in_bgp and in_whois:
            in_both += 1
        elif in_bgp:
            bgp_only += 1
        elif in_whois:
            whois_only += 1
        else:
            neither += 1
        if in_bgp != in_whois:
            inconsistent.append(
                {
                    "peer_asn": p.get("peer", 0),
                    "in_bgp": in_bgp,
                    "in_whois": in_whois,
                }
            )

    summary = {
        "total": total,
        "in_both": in_both,
        "bgp_only": bgp_only,
        "whois_only": whois_only,
        "neither": neither,
    }
    return summary, inconsistent[:_MAX_INCONSISTENT]


def _curate_as_routing_consistency(raw: dict) -> dict:
    """Extract routing consistency summary from the raw response.

    Args:
        raw: The ``data`` dict from the RIPEstat response envelope.

    Returns:
        Curated dict with prefixes, import/export summaries, and
        inconsistent peer entries.
    """
    prefixes_raw = raw.get("prefixes") or []
    prefixes = [
        {
            "prefix": p.get("prefix", ""),
            "in_bgp": p.get("in_bgp", False),
            "in_whois": p.get("in_whois", False),
            "irr_sources": p.get("irr_sources") or [],
        }
        for p in prefixes_raw[:_MAX_PREFIXES]
    ]

    imports_summary, inconsistent_imports = _summarise_peers(raw.get("imports") or [])
    exports_summary, inconsistent_exports = _summarise_peers(raw.get("exports") or [])

    return {
        "resource": raw.get("resource", ""),
        "authority": raw.get("authority", ""),
        "total_prefixes": len(prefixes_raw),
        "prefixes": prefixes,
        "imports_summary": imports_summary,
        "exports_summary": exports_summary,
        "inconsistent_imports": inconsistent_imports,
        "inconsistent_exports": inconsistent_exports,
    }


@mcp.tool(
    name="as_routing_consistency",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"ripestat", "bgp"},
)
async def as_routing_consistency(ctx: Context, resource: ASNStr) -> dict:
    """Compare an ASN's IRR/WHOIS registrations against actual BGP announcements.

    Shows which prefixes and peers are registered, observed, or
    mismatched. Use to audit routing hygiene or detect unregistered
    announcements.

    Examples:
        - resource: "AS3333" — RIPE NCC
        - resource: "15169" — Google

    For broader context, inspect the ASN's routing status, BGP
    neighbours, or full list of announced prefixes.
    """
    logger.info("as_routing_consistency called for %s", resource)
    client = get_client(ctx)
    try:
        raw = await client.query("as-routing-consistency", {"resource": resource})
        return _curate_as_routing_consistency(raw)
    except RIPEStatAPIError as e:
        raise ToolError(f"RIPEstat as-routing-consistency: {e}") from e
    except httpx.TimeoutException:
        raise ToolError(
            f"RIPEstat as-routing-consistency timed out after {client.timeout}s"
        ) from None
    except httpx.HTTPStatusError as e:
        raise ToolError(
            f"RIPEstat as-routing-consistency returned HTTP "
            f"{e.response.status_code}"
        ) from e
