"""Search tool for Shodan MCP server.

Enables discovery of Internet-connected devices using Shodan's search query
syntax with filters and keywords.
"""

from typing import Annotated

from fastmcp import Context
from mcp.types import TextContent
from pydantic import Field

from ..client import ShodanAPIError
from ..server import mcp, get_client
from ..validation_types import QueryStr, ClampedLimit, LIMIT_DEFAULT
from ..formatters import format_search_results, format_error
from ..logging_config import setup_logging

logger = setup_logging("shodan-mcp.tools.search")


@mcp.tool()
async def shodan_search(
    ctx: Context,
    query: Annotated[
        QueryStr, Field(description="Shodan search query using filters and keywords")
    ],
    limit: Annotated[
        ClampedLimit,
        Field(description="Maximum number of results (default: 10, max: 100)"),
    ] = LIMIT_DEFAULT,
) -> list[TextContent]:
    """Search Shodan's database using flexible query filters to find devices and services.

    This tool enables discovery of Internet-connected devices using Shodan's
    powerful search syntax:
    - Service detection: 'apache', 'nginx', 'ssh', 'ftp'
    - Port scanning: 'port:22', 'port:80', 'port:443'
    - Geographic filtering: 'country:US', 'city:London'
    - Technology stack: 'ssl:true', 'product:nginx', 'version:1.18'
    - Vulnerability hunting: 'vuln:CVE-2014-0160', 'vuln:ms17-010'
    - IoT device discovery: 'webcam', 'printer', 'router', 'scada'
    - Network ranges: 'net:192.168.1.0/24'

    Example queries:
    - 'apache port:80 country:US' — US Apache servers
    - 'port:22 "SSH-2.0-OpenSSH" country:RU' — Russian OpenSSH servers
    - 'vuln:CVE-2017-0144' — EternalBlue vulnerable systems

    Best for: Large-scale reconnaissance, vulnerability research, IoT discovery.
    Tip: Start broad, then narrow with filters. Use shodan_count first for
    large result sets.

    Args:
        ctx: FastMCP request context (injected automatically).
        query: Shodan search query using filters and keywords.
        limit: Maximum number of results (default: 10, max: 100).

    Returns:
        List containing a single TextContent with formatted search results or error.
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
        return [format_search_results(results, query)]
    except ShodanAPIError as e:
        error_msg = f"Failed to search Shodan: {e}"
        logger.error("Search error for '%s': %s", query, e)
        return [format_error(error_msg)]
    except Exception as e:
        error_msg = f"Failed to search Shodan: {e}"
        logger.error("Search error for '%s': %s", query, e)
        return [format_error(error_msg)]
