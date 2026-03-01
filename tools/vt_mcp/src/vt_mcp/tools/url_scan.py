"""VirusTotal URL scan tool.

Submits a URL for scanning and returns the analysis ID. This is a write
operation — the URL is sent to VirusTotal for analysis.
"""

from typing import Annotated

from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..client import VirusTotalAPIError
from ..server import get_client, mcp
from ..validation_types import URLStr


def _curate_scan_result(raw: dict, submitted_url: str) -> dict:
    """Extract LLM-relevant fields from a VT URL scan submission result.

    The scan response (analysis object) may not contain the submitted URL,
    so *submitted_url* is injected from the tool input parameter.
    """
    attrs = raw.get("attributes", {})

    return {
        "analysis_id": raw.get("id"),
        "status": attrs.get("status"),
        "url": submitted_url,
    }


@mcp.tool(
    name="url_scan",
    annotations={"readOnlyHint": False, "openWorldHint": True},
    tags={"virustotal", "url", "scan"},
)
async def vt_url_scan(
    ctx: Context,
    url: Annotated[
        URLStr,
        Field(description="The URL to submit for scanning (http:// or https://)."),
    ],
) -> dict:
    """Submit a URL to VirusTotal for scanning.

    Use this tool when you want to trigger a fresh scan of a URL. This is
    a **write operation** — the URL is sent to VirusTotal for analysis.
    The scan is **non-blocking**: it returns an analysis ID immediately.
    Check the URL report after a few minutes to see scan results.

    Examples:
        - Submit a newly discovered suspicious URL for analysis
        - Re-scan a URL that may have changed since last analysis

    Tips:
        - This does NOT wait for scan completion — results are not immediate
        - Check for an existing report before submitting a scan to avoid unnecessary API usage
        - Free API tier: 4 requests/minute limit applies
    """
    client = get_client(ctx)
    try:
        raw = await client.scan_url(url)
    except VirusTotalAPIError as exc:
        raise ToolError(f"VirusTotal API error: {exc.message}") from exc
    return _curate_scan_result(raw, submitted_url=url)
