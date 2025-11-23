"""Info tool for Shodan MCP server.

This module implements the info tool which returns Shodan API account information
including query credits, scan credits, subscription plan details, and feature access.
"""

from mcp.types import Tool, TextContent
from ..client import ShodanClient
from ..formatters import format_account_info, format_error
from ..logging_config import setup_logging

logger = setup_logging("shodan-mcp.tools.info")


class InfoTool:
    """Tool for retrieving Shodan API account information.
    
    This tool provides details about the API account including remaining credits,
    subscription plan, and available features. Useful for quota management and
    understanding API limitations.
    """
    
    @staticmethod
    def get_schema() -> Tool:
        """Return the MCP tool schema definition.
        
        Returns:
            Tool schema with name, description, and input parameters
        """
        return Tool(
            name="shodan_info",
            description="""Get information about your Shodan API account including usage limits and current status.

Returns detailed account information:
• Query credits remaining (for search operations)
• Scan credits available (for network scanning)
• Number of monitored IPs in your account
• Current subscription plan details
• HTTPS API access status
• Unlocked features and remaining unlocks

Best for: Resource planning, quota management, understanding API limitations.
Use cases: "How many searches can I still do?", "What's my current plan?", "Do I have scan credits available?"

Tip: Check this regularly during intensive research sessions to avoid hitting rate limits.""",
            inputSchema={"type": "object", "properties": {}, "required": []},
        )
    
    @staticmethod
    async def execute(
        client: ShodanClient, 
        arguments: dict, 
        mcp_logger=None
    ) -> list[TextContent]:
        """Execute the account info retrieval operation.
        
        Args:
            client: Initialized ShodanClient instance
            arguments: Tool arguments (none required for this tool)
            mcp_logger: Optional MCP logger wrapper for protocol-level logging
            
        Returns:
            List containing a single TextContent response with formatted account info
            or error message
            
        Example:
            >>> client = ShodanClient.from_environment()
            >>> result = await InfoTool.execute(client, {}, None)
        """
        # Log the info request
        if mcp_logger:
            await mcp_logger.info("Getting Shodan API account information")
        
        logger.info("Retrieving Shodan account information")
        
        try:
            # Call Shodan API via client
            info = client.info()
            
            # Log successful retrieval
            query_credits = info.get("query_credits")
            scan_credits = info.get("scan_credits")
            
            if mcp_logger:
                await mcp_logger.debug(
                    f"Query credits: {query_credits}, Scan credits: {scan_credits}"
                )
            
            logger.info(f"Account info retrieved: {query_credits} query credits, {scan_credits} scan credits")
            
            # Format and return response
            return [format_account_info(info)]
            
        except Exception as e:
            # Handle any errors (API errors, network issues, etc.)
            error_msg = f"Failed to retrieve account information: {str(e)}"
            logger.error(f"Account info error: {str(e)}")
            
            if mcp_logger:
                await mcp_logger.error(error_msg)
            
            return [format_error(error_msg)]
