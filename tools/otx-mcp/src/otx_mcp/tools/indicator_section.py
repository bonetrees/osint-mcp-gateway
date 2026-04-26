"""indicator_section — get a specific section of indicator details.

Targeted alternative to ``indicator_full`` with per-section curation.
"""

from collections.abc import Callable
from typing import Annotated

from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..client import OTXAPIError
from ..server import get_client, mcp
from ..logging_config import setup_logging

logger = setup_logging("otx-mcp.tools.indicator_section")


# ---------------------------------------------------------------------------
# Per-section curators
# ---------------------------------------------------------------------------


def _curate_general(raw: dict) -> dict:
    """Curate the general section."""
    pulse_info = raw.get("pulse_info", {})
    pulses = pulse_info.get("pulses", [])
    return {
        "pulse_count": pulse_info.get("count", 0),
        "pulses": [
            {
                "id": p.get("id", ""),
                "name": p.get("name", ""),
                "tags": p.get("tags", []),
                "created": p.get("created", ""),
            }
            for p in pulses[:20]
        ],
        "sections": raw.get("sections", []),
        "type": raw.get("type", ""),
        "type_title": raw.get("type_title", ""),
        "base_indicator": raw.get("base_indicator", {}),
        "whois": raw.get("whois", ""),
        "validation": raw.get("validation", []),
    }


def _curate_reputation(raw: dict) -> dict:
    """Curate the reputation section (IPv4/IPv6 only)."""
    return {
        "reputation": raw.get("reputation"),
        "activities": raw.get("activities", []),
        "domains": raw.get("domains", []),
    }


def _curate_geo(raw: dict) -> dict:
    """Curate the geo section — drop flag_url."""
    return {
        "country_code": raw.get("country_code", ""),
        "country_name": raw.get("country_name", ""),
        "city": raw.get("city", ""),
        "latitude": raw.get("latitude"),
        "longitude": raw.get("longitude"),
        "asn": raw.get("asn", ""),
        "area_code": raw.get("area_code", 0),
    }


def _curate_malware(raw: dict) -> dict:
    """Curate the malware section — cap at 20 entries."""
    samples = raw.get("data", [])
    return {
        "count": raw.get("count", 0),
        "data": [
            {
                "hash": s.get("hash", ""),
                "detections": s.get("detections", {}),
            }
            for s in samples[:20]
        ],
    }


def _curate_url_list(raw: dict) -> dict:
    """Curate the url_list section — cap at 50 entries."""
    urls = raw.get("url_list", [])
    return {
        "full_size": raw.get("full_size", 0),
        "url_list": [
            {
                "url": u.get("url", ""),
                "hostname": u.get("hostname", ""),
                "httpcode": u.get("httpcode", 0),
                "date": u.get("date", ""),
            }
            for u in urls[:50]
        ],
    }


def _curate_passive_dns(raw: dict) -> dict:
    """Curate the passive_dns section — cap at 50, drop links/flags."""
    records = raw.get("passive_dns", [])
    return {
        "count": raw.get("count", 0),
        "passive_dns": [
            {
                "hostname": r.get("hostname", ""),
                "address": r.get("address", ""),
                "record_type": r.get("record_type", ""),
                "first": r.get("first", ""),
                "last": r.get("last", ""),
            }
            for r in records[:50]
        ],
    }


def _curate_analysis(raw: dict) -> dict:
    """Curate the analysis section (FileHash-* only)."""
    return {
        "analysis": raw.get("analysis"),
        "malware": raw.get("malware"),
        "page_type": raw.get("page_type", ""),
    }


# Section name → curator function
_SECTION_CURATORS: dict[str, Callable[[dict], dict]] = {
    "general": _curate_general,
    "reputation": _curate_reputation,
    "geo": _curate_geo,
    "malware": _curate_malware,
    "url_list": _curate_url_list,
    "passive_dns": _curate_passive_dns,
    "analysis": _curate_analysis,
}


def _curate_indicator_section(
    raw: dict, indicator_type: str, indicator: str, section: str
) -> dict:
    """Curate a single section response with metadata wrapper.

    Args:
        raw: Raw section data from the SDK.
        indicator_type: Echoed back for context.
        indicator: Echoed back for context.
        section: Section name for routing to per-section curator.

    Returns:
        Wrapped dict with indicator metadata and curated data.
    """
    curator = _SECTION_CURATORS.get(section)
    if curator is not None:
        data = curator(raw)
    else:
        data = raw

    return {
        "indicator": indicator,
        "indicator_type": indicator_type,
        "section": section,
        "data": data,
    }


@mcp.tool(
    name="indicator_section",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"otx", "indicator", "enrichment"},
)
async def indicator_section(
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
            description=('The indicator value (e.g., "8.8.8.8", "example.com")'),
        ),
    ],
    section: Annotated[
        str,
        Field(
            description=(
                "Section name. Valid sections depend on indicator type: "
                "general (all types), reputation (IPv4/IPv6 only), "
                "geo (IP/domain/hostname), malware (IP/domain/hostname), "
                "url_list (IP/domain/hostname/URL), "
                "passive_dns (IP/domain/hostname), "
                "analysis (FileHash-* only)"
            ),
        ),
    ],
) -> dict:
    """Get one OTX section for an indicator (geo, malware, passive DNS, reputation, etc.).

    Targeted alternative to ``indicator_full`` — fetch only the section
    you need from AlienVault OTX threat intelligence. Saves context
    window when you don't need every section.

    Common phrasings this answers:
    - "OTX passive DNS for an IP / domain"
    - "OTX reputation score for an IP"
    - "OTX malware samples seen on an indicator"
    - "geo data for an indicator from OTX"

    If unsure which sections are available, query the "general" section
    first — it lists available sections for the indicator type.

    The ``passive_dns`` section is especially valuable for infrastructure
    pivoting. The ``reputation`` section (IPv4 / IPv6 only) provides a
    threat score and observed malicious activities.

    Examples:
        indicator_type="IPv4", indicator="8.8.8.8", section="general"
        indicator_type="domain", indicator="example.com", section="passive_dns"
        indicator_type="FileHash-SHA256", indicator="abc123...", section="analysis"
    """
    client = get_client(ctx)
    logger.info("indicator_section: %s %s [%s]", indicator_type, indicator, section)
    try:
        raw = await client.get_indicator_details_by_section(
            indicator_type, indicator, section
        )
    except OTXAPIError as exc:
        raise ToolError(str(exc)) from exc
    except TimeoutError:
        raise ToolError(f"OTX query timed out after {client.timeout}s") from None
    return _curate_indicator_section(raw, indicator_type, indicator, section)
