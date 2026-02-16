"""Count tool for Shodan MCP server.

Returns the total number of results for a Shodan search query without fetching
actual host data. Useful for understanding result scale before running expensive
queries.
"""

from typing import Annotated

from fastmcp import Context
from mcp.types import TextContent
from pydantic import Field

from ..client import ShodanAPIError
from ..server import mcp, get_client
from ..validation_types import QueryStr
from ..formatters import format_count_results, format_error
from ..logging_config import setup_logging

logger = setup_logging("shodan-mcp.tools.count")


@mcp.tool()
async def shodan_count(
    ctx: Context,
    query: Annotated[
        QueryStr,
        Field(description="Shodan search query (same syntax as shodan_search)"),
    ],
) -> list[TextContent]:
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
        ctx: FastMCP request context (injected automatically).
        query: Shodan search query (same syntax as shodan_search).

    Returns:
        List containing a single TextContent with formatted count results or error.
    """
    client = get_client(ctx)

    logger.info("Counting Shodan results for: %s", query)

    try:
        count_info = await client.count(query)
        total_count = count_info.get("total", 0)
        logger.info("Count successful: %d results for '%s'", total_count, query)
        return [format_count_results(count_info, query)]
    except ShodanAPIError as e:
        error_msg = f"Failed to count results: {e}"
        logger.error("Count error for '%s': %s", query, e)
        return [format_error(error_msg)]
    except Exception as e:
        error_msg = f"Failed to count results: {e}"
        logger.error("Count error for '%s': %s", query, e)
        return [format_error(error_msg)]
