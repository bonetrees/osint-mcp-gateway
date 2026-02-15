"""Count tool for Shodan MCP server.

Returns the total number of results for a Shodan search query without fetching
actual host data. Useful for understanding result scale before running expensive
queries.
"""

from mcp.types import TextContent

from ..server import mcp, get_client
from ..validators import validate_query
from ..formatters import format_count_results, format_error
from ..logging_config import setup_logging

logger = setup_logging("shodan-mcp.tools.count")


@mcp.tool()
async def shodan_count(query: str) -> list[TextContent]:
    """Get the total count of search results for a Shodan query without fetching actual host data.

    This tool is essential for:
    - Understanding the scale of search results before running expensive queries
    - Researching global trends and statistics
    - Planning comprehensive data collection strategies
    - Validating query effectiveness without using search credits

    Returns total counts plus faceted breakdowns when available (by country,
    organization, port, etc.).

    Best for: Scale assessment, trend analysis, query validation.
    Example uses: "How many Apache servers exist globally?", "Count of IoT
    devices in Germany", "Scale of CVE-2017-0144 exposure"

    Tip: Always use this before large shodan_search operations to understand
    result scope and plan accordingly.

    Args:
        query: Shodan search query (same syntax as shodan_search).

    Returns:
        List containing a single TextContent with formatted count results or error.
    """
    client = get_client()
    if not client:
        return [
            format_error(
                "Shodan API not initialized. "
                "Please check your SHODAN_API_KEY environment variable."
            )
        ]

    # Validate query
    is_valid, error_msg = validate_query(query)
    if not is_valid:
        logger.error("Invalid query for count: %s", error_msg)
        return [format_error(error_msg)]

    logger.info("Counting Shodan results for: %s", query)

    try:
        count_info = client.count(query)
        total_count = count_info.get("total", 0)
        logger.info("Count successful: %s results for '%s'", f"{total_count:,}", query)
        return [format_count_results(count_info, query)]
    except Exception as e:
        error_msg = f"Failed to count results: {e}"
        logger.error("Count error for '%s': %s", query, e)
        return [format_error(error_msg)]
