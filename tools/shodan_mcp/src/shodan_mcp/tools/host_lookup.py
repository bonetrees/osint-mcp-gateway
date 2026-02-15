"""Host lookup tool for Shodan MCP server.

Provides comprehensive information about IP addresses including services,
location, and organization details.
"""

from mcp.types import TextContent

from ..server import mcp, get_client
from ..validators import validate_ip, coerce_bool
from ..formatters import format_host_info, format_error
from ..logging_config import setup_logging

logger = setup_logging("shodan-mcp.tools.host_lookup")


@mcp.tool()
async def shodan_host_lookup(
    ip: str,
    history: bool = False,
    minify: bool = False,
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
        ip: IPv4 address to look up (e.g., '8.8.8.8'). Must be a valid IPv4 address.
        history: Include historical scan data (default: False).
        minify: Return minimal data with only essential fields (default: False).

    Returns:
        List containing a single TextContent with formatted host info or error.
    """
    client = get_client()
    if not client:
        return [
            format_error(
                "Shodan API not initialized. "
                "Please check your SHODAN_API_KEY environment variable."
            )
        ]

    # Coerce booleans (MCP arguments may arrive as strings like "true"/"false")
    try:
        history = coerce_bool(history, "history")
        minify = coerce_bool(minify, "minify")
    except (TypeError, ValueError) as e:
        error_msg = f"Invalid boolean argument: {e}"
        logger.error(error_msg)
        return [format_error(error_msg)]

    # Validate IP address
    is_valid, error_msg = validate_ip(ip)
    if not is_valid:
        logger.error("Invalid IP address: %s", error_msg)
        return [format_error(error_msg)]

    logger.info("Looking up IP: %s (history=%s, minify=%s)", ip, history, minify)

    try:
        host_info = client.host(ip, history=history, minify=minify)
        port_count = len(host_info.get("ports", []))
        logger.info("Successfully retrieved info for %s: %d ports", ip, port_count)
        return [format_host_info(host_info, ip)]
    except Exception as e:
        error_msg = f"Failed to look up host: {e}"
        logger.error("Host lookup error for %s: %s", ip, e)
        return [format_error(error_msg)]
