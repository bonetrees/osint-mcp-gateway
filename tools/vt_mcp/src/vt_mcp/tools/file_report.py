"""VirusTotal file report tool.

Looks up a file by hash (SHA-256, SHA-1, or MD5) and returns a curated
detection summary with key metadata.
"""

from typing import Annotated

from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..client import VirusTotalAPIError
from ..server import get_client, mcp
from ..validation_types import FileHashStr
from ._curation_helpers import (
    extract_detection_stats,
    extract_top_detections,
    format_timestamp,
)


def _curate_file_report(raw: dict) -> dict:
    """Extract LLM-relevant fields from a raw VT file report.

    Keeps detection stats, top detections (≤10), threat classification,
    key metadata, and deduplicated file names (≤5).
    """
    attrs = raw.get("attributes", {})
    threat_class = attrs.get("popular_threat_classification", {})

    # Deduplicate names from meaningful_name + names list
    names: list[str] = []
    seen: set[str] = set()
    meaningful = attrs.get("meaningful_name")
    if meaningful and meaningful not in seen:
        names.append(meaningful)
        seen.add(meaningful)
    for name in attrs.get("names", []):
        if name not in seen:
            names.append(name)
            seen.add(name)
        if len(names) >= 5:
            break

    # Extract threat category from popular_threat_category list
    threat_category = None
    categories = threat_class.get("popular_threat_category", [])
    if categories:
        threat_category = categories[0].get("value")

    return {
        "sha256": attrs.get("sha256"),
        "sha1": attrs.get("sha1"),
        "md5": attrs.get("md5"),
        "detection_stats": extract_detection_stats(attrs),
        "reputation": attrs.get("reputation"),
        "threat_label": threat_class.get("suggested_threat_label"),
        "threat_category": threat_category,
        "tags": (attrs.get("tags") or [])[:10],
        "type_description": attrs.get("type_description"),
        "size": attrs.get("size"),
        "names": names,
        "first_seen": format_timestamp(attrs.get("first_submission_date")),
        "last_seen": format_timestamp(attrs.get("last_submission_date")),
        "last_analysis_date": format_timestamp(attrs.get("last_analysis_date")),
        "top_detections": extract_top_detections(attrs),
    }


@mcp.tool(
    name="file_report",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"virustotal", "file", "hash", "malware"},
)
async def vt_file_report(
    ctx: Context,
    file_hash: Annotated[
        FileHashStr,
        Field(description="SHA-256, SHA-1, or MD5 hash of the file to look up."),
    ],
) -> dict:
    """Look up a file on VirusTotal by hash and return a detection summary.

    Use this tool when you have a file hash (SHA-256, SHA-1, or MD5) and
    need to know if it's malicious, what threat it is, and key metadata.

    Examples:
        - Check if a hash from a threat report is malicious
        - Get detection counts for a suspicious file
        - Look up threat labels and file type info

    Tips:
        - SHA-256 is preferred; MD5/SHA-1 may collide on different files
        - Zero detections doesn't guarantee safety — check reputation too
        - `top_detections` shows the first 10 vendor verdicts
    """
    client = get_client(ctx)
    try:
        raw = await client.get_file_report(file_hash)
    except VirusTotalAPIError as exc:
        raise ToolError(f"VirusTotal API error: {exc.message}") from exc
    return _curate_file_report(raw)
