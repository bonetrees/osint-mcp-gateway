"""rpki_validation — validate prefix-ASN pair against RPKI ROAs."""

import httpx
from fastmcp import Context
from fastmcp.exceptions import ToolError

from ..client import RIPEStatAPIError
from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import PrefixStr, ResourceStr

logger = setup_logging("ripestat-mcp.tools.rpki_validation")

_MAX_ROAS = 20


def _curate_rpki_validation(raw: dict) -> dict:
    """Extract RPKI validation result from the raw response.

    Args:
        raw: The ``data`` dict from the RIPEstat response envelope.

    Returns:
        Curated dict with validation status and ROA details.
    """
    roas_raw = raw.get("validating_roas") or []

    roas = [
        {
            "origin_asn": str(r.get("origin") or ""),
            "prefix": r.get("prefix", ""),
            "validity": r.get("validity", ""),
            "max_length": r.get("max_length", 0),
        }
        for r in roas_raw[:_MAX_ROAS]
    ]

    return {
        "resource": raw.get("resource", ""),
        "prefix": raw.get("prefix", ""),
        "status": raw.get("status", ""),
        "validator": raw.get("validator", ""),
        "validating_roas": roas,
    }


@mcp.tool(
    name="rpki_validation",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"ripestat", "rpki", "security"},
)
async def rpki_validation(
    ctx: Context,
    resource: ResourceStr,
    prefix: PrefixStr | None = None,
) -> dict:
    """Validate a prefix-ASN pair against RPKI ROAs — is this AS authorized to announce this prefix?

    Checks whether an ASN / autonomous system is authorized to announce
    a CIDR prefix according to RPKI Route Origin Authorizations (ROAs).
    The canonical hijack-detection check.

    Common phrasings this answers:
    - "is this AS authorized to announce this prefix"
    - "RPKI validation for a prefix-ASN pair"
    - "is this BGP route a hijack"
    - "ROA validity for a prefix"

    Status values:
        - "valid" — ROA exists and matches
        - "invalid" — ROA exists but doesn't match (red flag, possible hijack)
        - "unknown" — no ROA found

    Examples:
        - resource: "3333", prefix: "193.0.0.0/21" — validate RIPE NCC

    The ``prefix`` parameter is required when the resource is an ASN.
    Use to assess RPKI deployment and detect potential route hijacks.
    """
    logger.info("rpki_validation called for %s (prefix=%s)", resource, prefix)

    # Pre-query validation: ASN requires prefix
    if resource.isdigit() and prefix is None:
        raise ToolError("prefix parameter is required when resource is an ASN")

    client = get_client(ctx)
    params: dict = {"resource": resource}
    # Only include prefix when resource is an ASN; ignored for prefix resources
    if resource.isdigit() and prefix is not None:
        params["prefix"] = prefix

    try:
        raw = await client.query("rpki-validation", params)
        return _curate_rpki_validation(raw)
    except RIPEStatAPIError as e:
        raise ToolError(f"RIPEstat rpki-validation: {e}") from e
    except httpx.TimeoutException:
        raise ToolError(
            f"RIPEstat rpki-validation timed out after {client.timeout}s"
        ) from None
    except httpx.HTTPStatusError as e:
        raise ToolError(
            f"RIPEstat rpki-validation returned HTTP {e.response.status_code}"
        ) from e
