"""VirusTotal URL report tool.

Looks up a URL and returns detection summary, categories, and threat names.
"""

from typing import Annotated

from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..client import VirusTotalAPIError
from ..server import get_client, mcp
from ..validation_types import URLStr
from ._curation_helpers import (
    extract_detection_stats,
    extract_top_detections,
    format_timestamp,
)


def _curate_url_report(raw: dict) -> dict:
    """Extract LLM-relevant fields from a raw VT URL report.

    Keeps detection stats, top detections (≤10), categories (≤10),
    threat names (≤5 deduplicated from malicious results), and metadata.
    """
    attrs = raw.get("attributes", {})

    # Extract threat names from malicious analysis results
    results = attrs.get("last_analysis_results", {})
    threat_names: list[str] = []
    seen: set[str] = set()
    for entry in results.values():
        if entry.get("category") == "malicious":
            name = entry.get("result")
            if name and name not in seen:
                threat_names.append(name)
                seen.add(name)
            if len(threat_names) >= 5:
                break

    # Categories: dict of vendor → category, keep ≤10
    raw_categories = attrs.get("categories", {})
    categories = dict(list(raw_categories.items())[:10])

    return {
        "url": attrs.get("url"),
        "final_url": attrs.get("last_final_url"),
        "detection_stats": extract_detection_stats(attrs),
        "reputation": attrs.get("reputation"),
        "threat_names": threat_names,
        "categories": categories,
        "last_analysis_date": format_timestamp(attrs.get("last_analysis_date")),
        "first_seen": format_timestamp(attrs.get("first_submission_date")),
        "times_submitted": attrs.get("times_submitted"),
        "top_detections": extract_top_detections(attrs),
    }


@mcp.tool(
    name="url_report",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"virustotal", "url", "phishing"},
)
async def vt_url_report(
    ctx: Context,
    url: Annotated[
        URLStr,
        Field(description="The URL to look up (http:// or https://)."),
    ],
) -> dict:
    """Look up a URL on VirusTotal — reputation, detection summary, and category labels.

    Use this when you have a URL (link) and want to know whether it's
    malicious, phishing, scam, malware-distributing, or otherwise flagged
    by security vendors.

    Common phrasings this answers:
    - "URL reputation report" / "is this URL malicious or phishing"
    - "check a suspicious link" / "is this link safe"
    - "VirusTotal report for a URL"
    - "vendor categories for a URL"

    Examples:
        - check a suspicious link pulled from an email
        - verify if a redirect chain ends somewhere safe
        - get vendor categorizations and detection labels for a URL

    Tips:
        - include the full URL with scheme (https://example.com/path)
        - threat_names lists vendor-specific detection labels
        - to trigger a fresh scan, use vt_url_scan
    """
    client = get_client(ctx)
    try:
        raw = await client.get_url_report(url)
    except VirusTotalAPIError as exc:
        raise ToolError(f"VirusTotal API error: {exc.message}") from exc
    return _curate_url_report(raw)
