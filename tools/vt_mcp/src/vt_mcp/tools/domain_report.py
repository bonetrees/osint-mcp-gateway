"""VirusTotal domain report tool.

Looks up a domain and returns reputation, DNS records, registrar info,
and detection summary.
"""

from typing import Annotated

from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..client import VirusTotalAPIError
from ..server import get_client, mcp
from ..validation_types import DomainStr
from ._curation_helpers import (
    extract_detection_stats,
    extract_top_detections,
    format_timestamp,
)


def _curate_domain_report(raw: dict) -> dict:
    """Extract LLM-relevant fields from a raw VT domain report.

    Keeps detection stats, top detections (≤10), categories (≤10),
    DNS records (≤20), popularity ranks (≤5), and registrar metadata.
    """
    attrs = raw.get("attributes", {})

    # Categories: dict of vendor → category, keep ≤10
    raw_categories = attrs.get("categories", {})
    categories = dict(list(raw_categories.items())[:10])

    # DNS records: keep ≤20
    dns_records = (attrs.get("last_dns_records") or [])[:20]

    # Popularity ranks: keep ≤5
    raw_ranks = attrs.get("popularity_ranks", {})
    popularity_ranks = dict(list(raw_ranks.items())[:5])

    return {
        "domain": raw.get("id"),
        "detection_stats": extract_detection_stats(attrs),
        "reputation": attrs.get("reputation"),
        "categories": categories,
        "registrar": attrs.get("registrar"),
        "creation_date": format_timestamp(attrs.get("creation_date")),
        "last_update_date": format_timestamp(attrs.get("last_update_date")),
        "last_analysis_date": format_timestamp(attrs.get("last_analysis_date")),
        "dns_records": dns_records,
        "popularity_ranks": popularity_ranks,
        "tags": attrs.get("tags") or [],
        "top_detections": extract_top_detections(attrs),
    }


@mcp.tool(
    name="domain_report",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"virustotal", "domain", "dns"},
)
async def vt_domain_report(
    ctx: Context,
    domain: Annotated[
        DomainStr,
        Field(description="The domain name to look up (e.g. example.com)."),
    ],
) -> dict:
    """Look up a domain on VirusTotal and return reputation and DNS info.

    Use this tool when you need to check a domain's reputation, see its
    DNS records, or find out if security vendors flag it.

    Examples:
        - Check if a domain from a phishing email is malicious
        - Get DNS records and registrar info for investigation
        - See vendor categorizations for a domain

    Tips:
        - Provide bare domain (example.com), not a full URL
        - `dns_records` shows up to 20 recent DNS entries
        - `popularity_ranks` shows traffic ranking from up to 5 sources
    """
    client = get_client(ctx)
    try:
        raw = await client.get_domain_report(domain)
    except VirusTotalAPIError as exc:
        raise ToolError(f"VirusTotal API error: {exc.message}") from exc
    return _curate_domain_report(raw)
