"""Search tool for Shodan MCP server.

Enables discovery of Internet-connected devices using Shodan's search query
syntax with filters and keywords.
"""

from mcp.types import TextContent

from ..server import mcp, get_client
from ..validators import validate_query, validate_limit, coerce_int
from ..formatters import format_search_results, format_error
from ..logging_config import setup_logging

logger = setup_logging("shodan-mcp.tools.search")


@mcp.tool()
async def shodan_search(
    query: str,
    limit: int = 10,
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
        query: Shodan search query using filters and keywords.
        limit: Maximum number of results (default: 10, max: 100).

    Returns:
        List containing a single TextContent with formatted search results or error.
    """
    client = get_client()
    if not client:
        return [
            format_error(
                "Shodan API not initialized. "
                "Please check your SHODAN_API_KEY environment variable."
            )
        ]

    # Coerce limit to int (MCP arguments may arrive as strings)
    try:
        limit = coerce_int(limit, "limit")
    except (TypeError, ValueError) as e:
        error_msg = f"Invalid limit value: {e}"
        logger.error(error_msg)
        return [format_error(error_msg)]

    # Validate query
    is_valid, error_msg = validate_query(query)
    if not is_valid:
        logger.error("Invalid query: %s", error_msg)
        return [format_error(error_msg)]

    # Clamp limit to valid range
    limit = validate_limit(limit, min_val=1, max_val=100)

    logger.info("Searching Shodan: %s (limit=%d)", query, limit)

    try:
        results = client.search(query, limit=limit)
        matches_returned = len(results.get("matches", []))
        total_results = results.get("total", 0)
        logger.info(
            "Search successful: %d/%d results for '%s'",
            matches_returned,
            total_results,
            query,
        )
        return [format_search_results(results, query)]
    except Exception as e:
        error_msg = f"Failed to search Shodan: {e}"
        logger.error("Search error for '%s': %s", query, e)
        return [format_error(error_msg)]
