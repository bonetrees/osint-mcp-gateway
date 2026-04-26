"""Count tool for Shodan MCP server.

Returns the total number of results for a Shodan search query without fetching
actual host data. Useful for understanding result scale before running expensive
queries.
"""

from typing import Annotated

from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..client import ShodanAPIError
from ..server import mcp, get_client
from ..validation_types import QueryStr
from ..logging_config import setup_logging

logger = setup_logging("shodan-mcp.tools.count")


def _curate_count_results(count_data: dict, query: str) -> dict:
    """Extract fields from raw Shodan count data.

    Args:
        count_data: Raw count data from Shodan API.
        query: Original search query (included in response for context).

    Returns:
        Curated dict with total count and facets.
    """
    return {
        "query": query,
        "total_results": count_data.get("total", 0),
        "facets": count_data.get("facets", {}),
    }


@mcp.tool(
    name="count",
    annotations={
        "title": "Shodan Count",
        "readOnlyHint": True,
        "openWorldHint": True,
    },
    tags={"shodan", "reconnaissance"},
)
async def shodan_count(
    ctx: Context,
    query: Annotated[
        QueryStr,
        Field(description="Shodan search query (same syntax as search tool)"),
    ],
) -> dict:
    """Count how many devices match a Shodan search query — totals only, no host records.

    Use this when the question is "how many" rather than "which ones". Cheaper
    and faster than shodan_search because no host data is fetched.

    Common phrasings this answers:
    - "how many systems run RDP / SSH / HTTP"
    - "how many devices have port 22 open in country X"
    - "how many hosts are exposed to a CVE"
    - "scale of an exposure", "count of devices matching a filter"

    Returns the total match count plus faceted breakdowns when available
    (by country, organization, port, protocol, product, version).

    Best for: scale assessment, trend analysis, query validation, estimating
    cost before running a full shodan_search.

    Tip: always check the count first when planning a large investigation.

    Args:
        ctx: FastMCP request context (injected automatically).
        query: Shodan search query (same syntax as the search tool).

    Returns:
        Curated dict with the total count and any facets.
    """
    client = get_client(ctx)

    logger.info("Counting Shodan results for: %s", query)

    try:
        count_info = await client.count(query)
        total_count = count_info.get("total", 0)
        logger.info("Count successful: %d results for '%s'", total_count, query)
        return _curate_count_results(count_info, query)
    except ShodanAPIError as e:
        logger.error("Count error for '%s': %s", query, e)
        raise ToolError(f"Failed to count results: {e}") from e
