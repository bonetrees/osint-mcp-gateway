"""VirusTotal Intelligence search tool.

Runs a VT Intelligence query and returns curated results. This is a
premium/enterprise feature — free API keys will get an API error.
"""

from typing import Annotated

from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..client import VirusTotalAPIError
from ..server import get_client, mcp
from ..validation_types import LIMIT_DEFAULT, SearchLimit, SearchQueryStr
from ._curation_helpers import extract_detection_stats


def _curate_search_result(raw: dict) -> dict:
    """Curate a single search result with type-aware enrichment.

    File-type results get extra fields (threat_label, sha256,
    type_description, size). Other types get only common fields.
    """
    attrs = raw.get("attributes", {})
    result_type = raw.get("type", "unknown")

    curated: dict = {
        "type": result_type,
        "id": raw.get("id"),
        "detection_stats": extract_detection_stats(attrs),
        "reputation": attrs.get("reputation"),
    }

    # File-specific enrichment
    if result_type == "file":
        threat_class = attrs.get("popular_threat_classification", {})
        curated["threat_label"] = threat_class.get("suggested_threat_label")
        curated["sha256"] = attrs.get("sha256")
        curated["type_description"] = attrs.get("type_description")
        curated["size"] = attrs.get("size")

    return curated


def _curate_search_results(raw_results: list[dict]) -> dict:
    """Curate a list of VT Intelligence search results.

    Returns a summary with total count and curated result list.
    """
    return {
        "total_results": len(raw_results),
        "results": [_curate_search_result(r) for r in raw_results],
    }


@mcp.tool(
    name="search",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"virustotal", "search", "intelligence"},
)
async def vt_search(
    ctx: Context,
    query: Annotated[
        SearchQueryStr,
        Field(
            description="VT Intelligence search query "
            '(e.g. "type:peexe size:1MB+ positives:10+").'
        ),
    ],
    limit: Annotated[
        SearchLimit,
        Field(
            description="Maximum number of results to return (1-300, default 10).",
            default=LIMIT_DEFAULT,
        ),
    ] = LIMIT_DEFAULT,
) -> dict:
    """Search VirusTotal Intelligence — query files, URLs, domains, and IPs by attribute.

    Use this to run a VT Intelligence query against VirusTotal's database
    when you want to find files, URLs, domains, or IPs matching specific
    attributes (size, tags, detection counts, type, etc.) rather than
    looking up a known indicator.

    Common phrasings this answers:
    - "search VirusTotal Intelligence for files matching a pattern"
    - "find malware samples with property X"
    - "VT Intelligence query / hunt"
    - "search VT for files / URLs / domains / IPs by attribute"

    Examples:
        - ``type:peexe size:1MB+ positives:10+`` — large malicious EXE files
        - ``entity:url positives:5+`` — flagged URLs
        - ``tag:ransomware`` — files tagged as ransomware

    Tips:
        - this is a premium feature — free API keys will get an error
        - results are type-aware: file results include extra fields
        - use limit to control result count (default 10, max 300)
        - see VT Intelligence docs for full query syntax
    """
    client = get_client(ctx)
    try:
        raw_results = await client.search(query, limit=limit)
    except VirusTotalAPIError as exc:
        raise ToolError(f"VirusTotal API error: {exc.message}") from exc
    return _curate_search_results(raw_results)
