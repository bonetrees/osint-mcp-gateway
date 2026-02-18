"""Info tool for Shodan MCP server.

Returns Shodan API account information including query credits, scan credits,
subscription plan details, and feature access.
"""

from fastmcp import Context
from mcp.types import TextContent

from ..client import ShodanAPIError
from ..server import mcp, get_client
from ..formatters import format_account_info, format_error
from ..logging_config import setup_logging

logger = setup_logging("shodan-mcp.tools.info")


@mcp.tool()
async def shodan_info(ctx: Context) -> list[TextContent]:
    """Get information about your Shodan API account including usage limits and current status.

    Returns detailed account information:
    - Query credits remaining (for search operations)
    - Scan credits available (for network scanning)
    - Number of monitored IPs in your account
    - Current subscription plan details
    - HTTPS API access status
    - Unlocked features and remaining unlocks

    Best for: Resource planning, quota management, understanding API limitations.
    Use cases: "How many searches can I still do?", "What's my current plan?",
    "Do I have scan credits available?"

    Tip: Check this regularly during intensive research sessions to avoid
    hitting rate limits.

    Args:
        ctx: FastMCP request context (injected automatically).

    Returns:
        List containing a single TextContent with formatted account info or error.
    """
    client = get_client(ctx)

    logger.info("Retrieving Shodan account information")

    try:
        info = await client.info()
        query_credits = info.get("query_credits")
        scan_credits = info.get("scan_credits")
        logger.info(
            "Account info retrieved: %s query credits, %s scan credits",
            query_credits,
            scan_credits,
        )
        return [format_account_info(info)]
    except ShodanAPIError as e:
        error_msg = f"Failed to retrieve account information: {e}"
        logger.error("Account info error: %s", e)
        return [format_error(error_msg)]
    except Exception as e:
        error_msg = f"Failed to retrieve account information: {e}"
        logger.error("Account info error: %s", e)
        return [format_error(error_msg)]
