"""Search tool for Shodan MCP server.

Enables discovery of Internet-connected devices using Shodan's search query
syntax with filters and keywords.
"""

from typing import Annotated

from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..client import ShodanAPIError
from ..server import mcp, get_client
from ..validation_types import QueryStr, ClampedLimit, LIMIT_DEFAULT
from ..logging_config import setup_logging

logger = setup_logging("shodan-mcp.tools.search")


def _curate_search_results(results: dict, query: str) -> dict:
    """Extract and rename fields from raw Shodan search results.

    Args:
        results: Raw search results from Shodan API.
        query: Original search query (included in response for context).

    Returns:
        Curated dict with normalized field names.
    """
    response = {
        "query": query,
        "total_results": results.get("total", 0),
        "results_returned": len(results.get("matches", [])),
        "matches": [],
    }

    for match in results.get("matches", []):
        match_info = {
            "ip": match.get("ip_str"),
            "port": match.get("port"),
            "protocol": match.get("transport"),
            "country": match.get("location", {}).get("country_name"),
            "city": match.get("location", {}).get("city"),
            "organization": match.get("org"),
            "service": match.get("product"),
            "version": match.get("version"),
            "timestamp": match.get("timestamp"),
        }
        response["matches"].append(match_info)

    return response


@mcp.tool(
    name="search",
    annotations={
        "title": "Shodan Search",
        "readOnlyHint": True,
        "openWorldHint": True,
    },
    tags={"shodan", "reconnaissance"},
)
async def shodan_search(
    ctx: Context,
    query: Annotated[
        QueryStr, Field(description="Shodan search query using filters and keywords")
    ],
    limit: Annotated[
        ClampedLimit,
        Field(description="Maximum number of results (default: 10, max: 100)"),
    ] = LIMIT_DEFAULT,
) -> dict:
    """Search Shodan's database using filters and keywords to find Internet-connected devices and services.

    Use this to discover hosts matching a query — find exposed services,
    devices, IoT systems, or vulnerable hosts across the Internet.

    Shodan's search syntax includes:
    - Service / product detection: 'apache', 'nginx', 'ssh', 'ftp', 'rdp'
    - Port filtering: 'port:22', 'port:80', 'port:443', 'port:3389'
    - Geographic filters: 'country:US', 'city:London', 'org:"Example Corp"'
    - Technology stack: 'ssl:true', 'product:nginx', 'version:1.18'
    - Vulnerability hunting: 'vuln:CVE-2014-0160', 'vuln:ms17-010'
    - IoT discovery: 'webcam', 'printer', 'router', 'scada', 'elasticsearch'
    - Network ranges: 'net:192.168.1.0/24'

    Example queries:
    - 'apache port:80 country:US' — US Apache web servers
    - 'port:22 "SSH-2.0-OpenSSH" country:DE' — German OpenSSH hosts
    - 'vuln:CVE-2017-0144' — EternalBlue-vulnerable systems
    - 'product:elasticsearch port:9200' — exposed Elasticsearch instances

    Best for: large-scale reconnaissance, finding exposed devices, locating
    hosts running a given service or product, vulnerability research,
    IoT and ICS/SCADA discovery.

    Tip: start broad, then narrow with filters. Use shodan_count first to
    estimate result scale and API credit cost.

    Args:
        ctx: FastMCP request context (injected automatically).
        query: Shodan search query using filters and keywords.
        limit: Maximum number of results (default: 10, max: 100).

    Returns:
        Curated dict with search results (hosts, ports, services, locations).
    """
    client = get_client(ctx)

    logger.info("Searching Shodan: %s (limit=%d)", query, limit)

    try:
        results = await client.search(query, limit=limit)
        matches_returned = len(results.get("matches", []))
        total_results = results.get("total", 0)
        logger.info(
            "Search successful: %d/%d results for '%s'",
            matches_returned,
            total_results,
            query,
        )
        return _curate_search_results(results, query)
    except ShodanAPIError as e:
        logger.error("Search error for '%s': %s", query, e)
        raise ToolError(f"Failed to search Shodan: {e}") from e
