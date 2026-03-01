"""VirusTotal IP address report tool.

Looks up an IPv4 address and returns reputation, ASN/owner info, and
detection summary.
"""

from typing import Annotated

from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..client import VirusTotalAPIError
from ..server import get_client, mcp
from ..validation_types import IPv4Str
from ._curation_helpers import (
    extract_detection_stats,
    extract_top_detections,
    format_timestamp,
)


def _curate_ip_report(raw: dict) -> dict:
    """Extract LLM-relevant fields from a raw VT IP address report.

    Keeps detection stats, top detections (≤10), ASN/owner, geolocation,
    and network info.
    """
    attrs = raw.get("attributes", {})

    return {
        "ip": raw.get("id"),
        "detection_stats": extract_detection_stats(attrs),
        "reputation": attrs.get("reputation"),
        "owner": attrs.get("as_owner"),
        "asn": attrs.get("asn"),
        "country": attrs.get("country"),
        "continent": attrs.get("continent"),
        "network": attrs.get("network"),
        "last_analysis_date": format_timestamp(attrs.get("last_analysis_date")),
        "tags": attrs.get("tags") or [],
        "top_detections": extract_top_detections(attrs),
    }


@mcp.tool(
    name="ip_report",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"virustotal", "ip", "network"},
)
async def vt_ip_report(
    ctx: Context,
    ip: Annotated[
        IPv4Str,
        Field(description="The IPv4 address to look up (e.g. 8.8.8.8)."),
    ],
) -> dict:
    """Look up an IP address on VirusTotal and return reputation and network info.

    Use this tool when you need to check an IP address's reputation, find
    its owner/ASN, or see if security vendors flag it.

    Examples:
        - Check a suspicious IP from firewall logs
        - Find the ASN and owner of an IP address
        - See if an IP is associated with malware C2

    Tips:
        - Only IPv4 is supported (IPv6 planned for v0.2.0)
        - `owner` is the AS organization name (e.g. "GOOGLE")
        - Negative `reputation` suggests malicious activity
    """
    client = get_client(ctx)
    try:
        raw = await client.get_ip_report(ip)
    except VirusTotalAPIError as exc:
        raise ToolError(f"VirusTotal API error: {exc.message}") from exc
    return _curate_ip_report(raw)
