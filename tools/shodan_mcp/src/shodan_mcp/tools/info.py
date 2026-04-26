"""Info tool for Shodan MCP server.

Returns Shodan API account information including query credits, scan credits,
subscription plan details, and feature access.
"""

from fastmcp import Context
from fastmcp.exceptions import ToolError

from ..client import ShodanAPIError
from ..server import mcp, get_client
from ..logging_config import setup_logging

logger = setup_logging("shodan-mcp.tools.info")


def _curate_account_info(info: dict) -> dict:
    """Extract fields from raw Shodan account info.

    Args:
        info: Raw account info from Shodan API.

    Returns:
        Curated dict with account details.
    """
    return {
        "query_credits": info.get("query_credits"),
        "scan_credits": info.get("scan_credits"),
        "monitored_ips": info.get("monitored_ips"),
        "plan": info.get("plan"),
        "https": info.get("https"),
        "unlocked": info.get("unlocked"),
        "unlocked_left": info.get("unlocked_left"),
    }


@mcp.tool(
    name="info",
    annotations={
        "title": "Shodan Account Info",
        "readOnlyHint": True,
        "openWorldHint": False,
    },
    tags={"shodan", "account"},
)
async def shodan_info(ctx: Context) -> dict:
    """Get Shodan API account info — quota, credits, plan, and feature access.

    Returns the calling user's Shodan account profile:
    - Query credits remaining (for search operations)
    - Scan credits available (for network scanning)
    - Monitored IPs in the account
    - Current subscription plan
    - HTTPS API access status
    - Unlocked features and remaining unlocks

    Common phrasings this answers:
    - "check my Shodan API quota / credits"
    - "how many searches can I still do"
    - "what is my current Shodan plan"
    - "do I have scan credits left"

    Best for: resource planning, quota management, understanding API limits
    before running expensive queries.

    Tip: check this regularly during intensive research sessions to avoid
    hitting rate limits.

    Args:
        ctx: FastMCP request context (injected automatically).

    Returns:
        Curated dict with the account quota and plan information.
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
        return _curate_account_info(info)
    except ShodanAPIError as e:
        logger.error("Account info error: %s", e)
        raise ToolError(f"Failed to retrieve account information: {e}") from e
