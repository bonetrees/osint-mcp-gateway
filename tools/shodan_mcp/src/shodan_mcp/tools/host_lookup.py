"""Host lookup tool for Shodan MCP server.

This module implements the host_lookup tool which provides comprehensive
information about IP addresses including services, location, and organization details.
"""

from mcp.types import Tool, TextContent
from ..client import ShodanClient
from ..validators import validate_ip, coerce_bool
from ..formatters import format_host_info, format_error
from ..logging_config import setup_logging

logger = setup_logging("shodan-mcp.tools.host_lookup")


class HostLookupTool:
    """Tool for looking up comprehensive host information by IP address.

    This tool queries Shodan for detailed information about a specific IPv4 address,
    including open ports, running services, geographic location, network ownership,
    and optionally historical scan data.
    """

    @staticmethod
    def get_schema() -> Tool:
        """Return the MCP tool schema definition.

        Returns:
            Tool schema with name, description, and input parameters
        """
        return Tool(
            name="shodan_host_lookup",
            description="""Look up comprehensive information about a specific IPv4 address using Shodan.
            
This tool provides detailed host intelligence including:
• Open ports and running services with banners
• Geographic location and network ownership details  
• Service versions and product information
• Historical scan data (if requested)
• Vulnerability information when available

Best for: Investigating specific hosts, security assessment, network reconnaissance.
Common use cases: "What services run on 8.8.8.8?", "Check if this IP has vulnerabilities", "Get details about this server"

Tip: Use history=true for temporal analysis of how services have changed over time.""",
            inputSchema={
                "type": "object",
                "properties": {
                    "ip": {
                        "type": "string",
                        "description": "IPv4 address to look up (e.g., '8.8.8.8', '192.168.1.1'). Must be a valid IPv4 address.",
                    },
                    "history": {
                        "type": "boolean",
                        "description": "Include historical scan data showing how services have changed over time (default: False). Useful for tracking infrastructure changes.",
                        "default": False,
                    },
                    "minify": {
                        "type": "boolean",
                        "description": "Return minimal data with only essential fields (default: False). Use when you need basic info quickly.",
                        "default": False,
                    },
                },
                "required": ["ip"],
            },
        )

    @staticmethod
    async def execute(
        client: ShodanClient, arguments: dict, mcp_logger=None
    ) -> list[TextContent]:
        """Execute the host lookup operation.

        Args:
            client: Initialized ShodanClient instance
            arguments: Tool arguments containing 'ip', optional 'history' and 'minify'
            mcp_logger: Optional MCP logger wrapper for protocol-level logging

        Returns:
            List containing a single TextContent response with formatted host info
            or error message

        Example:
            >>> client = ShodanClient.from_environment()
            >>> result = await HostLookupTool.execute(
            ...     client,
            ...     {"ip": "8.8.8.8", "history": False},
            ...     None
            ... )
        """
        # Extract arguments with defaults
        ip = arguments.get("ip")
        history = arguments.get("history", False)
        minify = arguments.get("minify", False)

        # Coerce to bool (MCP arguments may arrive as strings like "true"/"false")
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
            if mcp_logger:
                await mcp_logger.error(error_msg)
            logger.error(f"Invalid IP address: {error_msg}")
            return [format_error(error_msg)]

        # Log the lookup operation
        if mcp_logger:
            await mcp_logger.info(f"Looking up IP: {ip}")
            await mcp_logger.debug(f"Parameters - history: {history}, minify: {minify}")

        logger.info(f"Looking up IP: {ip} (history={history}, minify={minify})")

        try:
            # Call Shodan API via client
            host_info = client.host(ip, history=history, minify=minify)

            # Log successful lookup
            port_count = len(host_info.get("ports", []))
            if mcp_logger:
                await mcp_logger.debug(f"Found {port_count} open ports on {ip}")

            logger.info(f"Successfully retrieved info for {ip}: {port_count} ports")

            # Format and return response
            return [format_host_info(host_info, ip)]

        except Exception as e:
            # Handle any errors (API errors, network issues, etc.)
            error_msg = f"Failed to look up host: {str(e)}"
            logger.error(f"Host lookup error for {ip}: {str(e)}")

            if mcp_logger:
                await mcp_logger.error(error_msg)

            return [format_error(error_msg)]
