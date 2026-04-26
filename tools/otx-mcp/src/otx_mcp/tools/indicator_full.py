"""indicator_full — get everything OTX knows about an indicator.

Returns all sections combined into a single response with list fields
capped for context window safety.
"""

from typing import Annotated

from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..client import OTXAPIError
from ..server import get_client, mcp
from ..logging_config import setup_logging

logger = setup_logging("otx-mcp.tools.indicator_full")

# List caps for context window safety
_URL_LIST_CAP = 50
_PASSIVE_DNS_CAP = 50
_MALWARE_CAP = 20


def _curate_indicator_full(raw: dict) -> dict:
    """Apply list caps to the full indicator response.

    Caps: url_list entries at 50, passive_dns at 50, malware at 20.
    All other section data passes through unchanged.

    Args:
        raw: Dict keyed by section name from the SDK.

    Returns:
        Capped dict with same structure.
    """
    result = {}
    for section, data in raw.items():
        if not isinstance(data, dict):
            result[section] = data
            continue

        curated = dict(data)

        if section == "url_list" and "url_list" in curated:
            curated["url_list"] = curated["url_list"][:_URL_LIST_CAP]

        if section == "passive_dns" and "passive_dns" in curated:
            curated["passive_dns"] = curated["passive_dns"][:_PASSIVE_DNS_CAP]

        if section == "malware" and "data" in curated:
            curated["data"] = curated["data"][:_MALWARE_CAP]

        result[section] = curated

    return result


@mcp.tool(
    name="indicator_full",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"otx", "indicator", "enrichment"},
)
async def indicator_full(
    ctx: Context,
    indicator_type: Annotated[
        str,
        Field(
            description=(
                "Type of indicator. Valid types: IPv4, IPv6, domain, "
                "hostname, URL, FileHash-MD5, FileHash-SHA1, "
                "FileHash-SHA256, CVE"
            ),
        ),
    ],
    indicator: Annotated[
        str,
        Field(
            description=(
                'The indicator value (e.g., "8.8.8.8", "example.com", '
                '"44d88612fea8a8f36de82e1278abb02f")'
            ),
        ),
    ],
) -> dict:
    """Full OTX threat intelligence report on an indicator — pulses, intel reports, malware, geo, and more.

    Returns everything AlienVault OTX knows about an indicator (an IP,
    domain, hostname, URL, file hash, or CVE) — all sections combined.
    Use this when you have an indicator and want the complete community
    threat intelligence picture: which threat intel reports / pulses
    mention it, malware seen on or referencing it, passive DNS, URLs
    associated with it, and reputation / geolocation.

    Common phrasings this answers:
    - "intel reports mentioning a domain / IP / hash"
    - "threat intel reports / threat reports about an indicator"
    - "AlienVault OTX report on an IP / domain / hash"
    - "OTX pulses mentioning an indicator"
    - "is this indicator known to OTX threat intel"
    - "everything OTX knows about an indicator"

    List fields are capped (url_list: 50, passive_dns: 50, malware: 20)
    to manage response size. Use ``indicator_section`` to retrieve only
    a specific section.

    Available sections depend on indicator type:
    - IPv4 / IPv6: general, reputation, geo, malware, url_list, passive_dns
    - domain / hostname: general, geo, malware, url_list, passive_dns
    - URL: general, url_list
    - FileHash-*: general, analysis
    - CVE: general

    The ``general`` section includes pulse references — these are the
    community threat intel reports (pulses) that mention this indicator.
    For file hashes, the ``analysis`` section contains Cuckoo sandbox
    results. ``reputation`` is only available for IPv4 and IPv6.

    Examples:
        indicator_type="IPv4", indicator="8.8.8.8"
        indicator_type="domain", indicator="example.com"
        indicator_type="FileHash-SHA256", indicator="abc123..."
        indicator_type="CVE", indicator="CVE-2021-44228"
    """
    client = get_client(ctx)
    logger.info("indicator_full: %s %s", indicator_type, indicator)
    try:
        raw = await client.get_indicator_details_full(indicator_type, indicator)
    except OTXAPIError as exc:
        raise ToolError(str(exc)) from exc
    except TimeoutError:
        raise ToolError(f"OTX query timed out after {client.timeout}s") from None
    return _curate_indicator_full(raw)
