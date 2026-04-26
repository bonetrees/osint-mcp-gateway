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
    """Submit a URL to VirusTotal for fresh scanning and analysis.

    Use this when you want VirusTotal to scan a URL right now and produce
    a new analysis. This is a write operation — the URL is sent to
    VirusTotal for analysis. The call is non-blocking and returns an
    analysis ID immediately; results land asynchronously.

    Common phrasings this answers:
    - "scan a URL with VirusTotal" / "submit a URL for scanning"
    - "trigger a fresh URL analysis"
    - "rescan a URL" / "analyze a link"

    Examples:
        - submit a newly discovered suspicious URL for analysis
        - rescan a URL that may have changed since last analysis

    Tips:
        - this does NOT wait for scan completion — call vt_url_report after
          a few minutes to retrieve the result
        - check for an existing report before submitting a scan to avoid
          unnecessary API usage
        - free API tier: 4 requests/minute limit applies
    """
    client = get_client(ctx)
    try:
        raw = await client.scan_url(url)
    except VirusTotalAPIError as exc:
        raise ToolError(f"VirusTotal API error: {exc.message}") from exc
    return _curate_scan_result(raw, submitted_url=url)
