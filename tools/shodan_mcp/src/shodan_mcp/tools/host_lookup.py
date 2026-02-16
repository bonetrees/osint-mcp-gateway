"""Host lookup tool for Shodan MCP server.

Provides comprehensive information about IP addresses including services,
location, and organization details.
"""

from typing import Annotated

from fastmcp import Context
from mcp.types import TextContent
from pydantic import Field

from ..client import ShodanAPIError
from ..server import mcp, get_client
from ..validation_types import IPv4Str
from ..formatters import format_host_info, format_error
from ..logging_config import setup_logging

logger = setup_logging("shodan-mcp.tools.host_lookup")


@mcp.tool()
async def shodan_host_lookup(
    ctx: Context,
    ip: Annotated[
        IPv4Str, Field(description="IPv4 address to look up (e.g., '8.8.8.8')")
    ],
    history: Annotated[bool, Field(description="Include historical scan data")] = False,
    minify: Annotated[
        bool, Field(description="Return minimal data with only essential fields")
    ] = False,
) -> list[TextContent]:
    """Look up comprehensive information about a specific IPv4 address using Shodan.

    This tool provides detailed host intelligence including:
    - Open ports and running services with banners
    - Geographic location and network ownership details
    - Service versions and product information
    - Historical scan data (if requested)
    - Vulnerability information when available

    Best for: Investigating specific hosts, security assessment, network reconnaissance.
    Common use cases: "What services run on 8.8.8.8?", "Check if this IP has
    vulnerabilities", "Get details about this server"

    Tip: Use history=true for temporal analysis of how services have changed over time.

    Args:
        ctx: FastMCP request context (injected automatically).
        ip: IPv4 address to look up (e.g., '8.8.8.8'). Must be a valid IPv4 address.
        history: Include historical scan data (default: False).
        minify: Return minimal data with only essential fields (default: False).

    Returns:
        List containing a single TextContent with formatted host info or error.
    """
    client = get_client(ctx)

    logger.info("Looking up IP: %s (history=%s, minify=%s)", ip, history, minify)

    try:
        host_info = await client.host(ip, history=history, minify=minify)
        port_count = len(host_info.get("ports", []))
        logger.info("Successfully retrieved info for %s: %d ports", ip, port_count)
        return [format_host_info(host_info, ip)]
    except ShodanAPIError as e:
        error_msg = f"Failed to look up host: {e}"
        logger.error("Host lookup error for %s: %s", ip, e)
        return [format_error(error_msg)]
    except Exception as e:
        error_msg = f"Failed to look up host: {e}"
        logger.error("Host lookup error for %s: %s", ip, e)
        return [format_error(error_msg)]
