"""VirusTotal IP address report tool.

Looks up an IPv4 address and returns reputation, ASN/owner info, and
detection summary.
"""

from typing import Annotated

from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..client import VirusTotalAPIError
from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import REL_LIMIT_DEFAULT, IPv4Str, RelationshipLimit
from ._curation_helpers import (
    extract_detection_stats,
    extract_top_detections,
    format_timestamp,
)

logger = setup_logging("vt-mcp.tools.ip_report")


def _curate_ip_report(
    raw: dict,
    *,
    enrich: bool = False,
    enriched_resolutions: list[dict] | None = None,
    resolutions_limit: int = 50,
    enrich_error: str | None = None,
) -> dict:
    """Extract LLM-relevant fields from a raw VT IP address report.

    Keeps detection stats, top detections (≤10), ASN/owner, geolocation,
    network info, and resolutions (bundled or enriched).
    """
    attrs = raw.get("attributes", {})
    ip = raw.get("id", "")

    result = {
        "ip": ip,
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

    if enrich and enrich_error:
        # Partial failure: main call succeeded but enrich call failed
        result["resolutions"] = {
            "returned_count": 0,
            "requested_limit": resolutions_limit,
            "records": [],
            "enrich_error": enrich_error,
        }
    elif enrich and enriched_resolutions is not None:
        # Enrich mode: full resolution records from dedicated endpoint
        records = []
        for item in enriched_resolutions:
            res_attrs = item.get("attributes", {})
            host_stats = res_attrs.get("host_name_last_analysis_stats") or {}
            entry: dict = {
                "hostname": res_attrs.get("host_name"),
                "resolved_date": format_timestamp(res_attrs.get("date")),
                "hostname_analysis_stats": {
                    k: host_stats.get(k, 0)
                    for k in (
                        "malicious",
                        "suspicious",
                        "undetected",
                        "harmless",
                        "timeout",
                    )
                },
                "resolver": res_attrs.get("resolver"),
            }
            records.append(entry)
        result["resolutions"] = {
            "returned_count": len(records),
            "requested_limit": resolutions_limit,
            "records": records,
        }
    else:
        # Default mode: bundled descriptors from ?relationships= param
        bundled = raw.get("relationships", {}).get("resolutions", {}).get("data", [])
        records = []
        for item in bundled[:resolutions_limit]:
            # Descriptor ID is expected to be "<ip><hostname>".
            # Guard the prefix check so unexpected formats do not
            # silently corrupt the parsed hostname.
            descriptor_id = item.get("id", "")
            if descriptor_id and ip and descriptor_id.startswith(ip):
                hostname = descriptor_id[len(ip) :]
            else:
                hostname = descriptor_id or ""
            records.append({"hostname": hostname})
        result["resolutions"] = {
            "returned_count": len(records),
            "requested_limit": resolutions_limit,
            "bundled_cap_hint": 20,
            "records": records,
        }

    return result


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
    resolutions_limit: Annotated[
        RelationshipLimit,
        Field(
            description=(
                "Maximum number of resolutions to return (1-200, "
                "default 50). In default mode the actual cap is ~20 "
                "due to VT's bundled limit."
            ),
        ),
    ] = REL_LIMIT_DEFAULT,
    enrich: Annotated[
        bool,
        Field(
            description=(
                "Set to true to fetch full resolution details via a "
                "second API call (credit cost: 2). Default mode "
                "returns up to ~20 hostname-only descriptors at no "
                "extra cost (credit cost: 1)."
            ),
        ),
    ] = False,
) -> dict:
    """Look up an IP address on VirusTotal — threat intelligence, ASN, owner, and DNS resolutions.

    Use this when you have an IP address and want to check its threat
    intelligence on VirusTotal: reputation score, ASN and owner,
    geolocation, network block, and which hostnames have resolved to it.

    Common phrasings this answers:
    - "IP threat intelligence via VirusTotal"
    - "is this IP malicious / flagged"
    - "VirusTotal report for an IP"
    - "ASN and owner for an IP via VirusTotal"
    - "hostnames that resolved to an IP"

    Examples:
        - check a suspicious IP from firewall logs
        - find the ASN and owner of an IP address
        - see if an IP is associated with malware command-and-control (C2)

    Tips:
        - only IPv4 is supported.
        - owner is the AS organization name (e.g. "GOOGLE")
        - negative reputation suggests malicious activity
        - default mode returns up to ~20 hostname-only resolutions (1 API call)
        - set enrich=True for full resolution details with detection stats (2 API calls)
    """
    client = get_client(ctx)
    try:
        raw = await client.get_ip_report(ip)
    except VirusTotalAPIError as exc:
        raise ToolError(f"VirusTotal API error: {exc.message}") from exc

    enriched_resolutions = None
    enrich_error = None
    if enrich:
        try:
            enriched_resolutions = await client.get_ip_resolutions_enriched(
                ip, limit=resolutions_limit
            )
        except VirusTotalAPIError as exc:
            logger.warning(
                "Enrich call failed for IP %s resolutions: %s",
                ip,
                exc.message,
            )
            enrich_error = exc.message

    return _curate_ip_report(
        raw,
        enrich=enrich,
        enriched_resolutions=enriched_resolutions,
        resolutions_limit=resolutions_limit,
        enrich_error=enrich_error,
    )
