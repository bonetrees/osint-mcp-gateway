# pylint: disable=duplicate-code
"""WHOIS ASN registration lookup via RDAP.

Queries RDAP for Autonomous System Number registration data including
holder name, RIR, ASN range, and contact information.
"""

from typing import Annotated

import whoisit.errors
from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import ASNStr

logger = setup_logging("whois-mcp.tools.asn")


def _curate_asn(raw: dict) -> dict:
    """Extract LLM-relevant fields from a whoisit ASN RDAP response.

    Args:
        raw: Raw dict returned by ``whoisit.asn()``.

    Returns:
        Curated dict with 10 fields for LLM consumption.
    """
    # Parse ASN integer from handle (e.g. "AS15169" → 15169)
    handle = raw.get("handle", "")
    asn_int = None
    if handle:
        stripped = handle.upper()
        if stripped.startswith("AS"):
            stripped = stripped[2:]
        try:
            asn_int = int(stripped)
        except (ValueError, TypeError):
            asn_int = None

    # Entity extraction
    entities = raw.get("entities") or {}
    org_name = None
    for role in ("registrant", "administrative"):
        role_entities = entities.get(role) or []
        if role_entities:
            org_name = role_entities[0].get("name")
            if org_name:
                break

    abuse = (entities.get("abuse") or [{}])[0]
    abuse_email = abuse.get("email")

    # Date serialization
    reg_date = raw.get("registration_date")
    last_changed = raw.get("last_changed_date")

    return {
        "asn": asn_int,
        "name": raw.get("name"),
        "rir": raw.get("rir"),
        "asn_range": raw.get("asn_range"),
        "registration_date": reg_date.isoformat() if reg_date else None,
        "last_changed_date": last_changed.isoformat() if last_changed else None,
        "status": raw.get("status"),
        "org": org_name,
        "abuse_email": abuse_email,
        "country": raw.get("country"),
    }


@mcp.tool(
    name="asn",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"whois", "asn", "routing"},
)
async def whois_asn(
    ctx: Context,
    asn: Annotated[
        ASNStr,
        Field(description="Autonomous System Number (e.g. 15169 or AS15169)."),
    ],
) -> dict:
    """ASN WHOIS / registration lookup via RDAP — Autonomous System operator, RIR, range.

    Use this when you have an ASN (Autonomous System Number, AS number)
    and want to know who operates it, which RIR allocated it, the
    allocated ASN range, and the abuse contact.

    Common phrasings this answers:
    - "ASN registration via RDAP"
    - "WHOIS lookup for an ASN" / "RDAP lookup for an autonomous system"
    - "who operates this AS / autonomous system"
    - "which RIR registered this ASN"
    - "abuse contact for an ASN"

    Examples:
        - "who operates AS15169" -> Google's ASN registration
        - "what organization owns ASN 13335" -> Cloudflare
        - "find abuse contact for an ASN" -> abuse_email field

    Tips:
        - accepts both numeric (15169) and prefixed (AS15169) formats
        - for network prefix routing visibility, use the prefix tool
        - pivot to the IP tool with addresses from the network for ownership
    """
    client = get_client(ctx)
    try:
        raw = await client.asn(asn)  # ASNStr validates to int
    except whoisit.errors.UnsupportedError as exc:
        raise ToolError(f"No RDAP service available for ASN {asn}: {exc}") from exc
    except whoisit.errors.QueryError as exc:
        status = getattr(exc, "status_code", None)
        if status == 404:
            raise ToolError(f"ASN {asn} not found in RDAP") from exc
        if status == 429:
            raise ToolError(
                f"Rate limited by RDAP server for ASN {asn} — try again shortly"
            ) from exc
        raise ToolError(f"RDAP query failed for ASN {asn}: {exc}") from exc
    except TimeoutError as exc:
        raise ToolError(
            f"RDAP lookup timed out for ASN {asn} " f"(timeout: {client.timeout}s)"
        ) from exc
    return _curate_asn(raw)
