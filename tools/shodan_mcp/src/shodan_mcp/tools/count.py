"""Count tool for Shodan MCP server.

This module implements the count tool which returns the total number of results
for a Shodan search query without fetching actual host data. This is useful for
understanding result scale before running expensive queries.
"""

from mcp.types import Tool, TextContent
from ..client import ShodanClient
from ..validators import validate_query
from ..formatters import format_count_results, format_error
from ..logging_config import setup_logging

logger = setup_logging("shodan-mcp.tools.count")


class CountTool:
    """Tool for counting Shodan search results without fetching data.
    
    This tool provides a lightweight way to understand the scale of search results
    before committing to expensive data retrieval operations. It's also useful for
    trend analysis and research statistics.
    """
    
    @staticmethod
    def get_schema() -> Tool:
        """Return the MCP tool schema definition.
        
        Returns:
            Tool schema with name, description, and input parameters
        """
        return Tool(
            name="shodan_count",
            description="""Get the total count of search results for a Shodan query without fetching actual host data.

This tool is essential for:
• Understanding the scale of search results before running expensive queries
• Researching global trends and statistics
• Planning comprehensive data collection strategies
• Validating query effectiveness without using search credits

Returns total counts plus faceted breakdowns when available (by country, organization, port, etc.).

Best for: Scale assessment, trend analysis, query validation.
Example uses: "How many Apache servers exist globally?", "Count of IoT devices in Germany", "Scale of CVE-2017-0144 exposure"

Tip: Always use this before large shodan_search operations to understand result scope and plan accordingly.""",
            inputSchema={
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Shodan search query to count results for. Uses same syntax as shodan_search. Examples: 'port:22', 'apache country:US', 'vuln:CVE-2017-0144'.",
                    }
                },
                "required": ["query"],
            },
        )
    
    @staticmethod
    async def execute(
        client: ShodanClient, 
        arguments: dict, 
        mcp_logger=None
    ) -> list[TextContent]:
        """Execute the count operation.
        
        Args:
            client: Initialized ShodanClient instance
            arguments: Tool arguments containing 'query'
            mcp_logger: Optional MCP logger wrapper for protocol-level logging
            
        Returns:
            List containing a single TextContent response with formatted count results
            or error message
            
        Example:
            >>> client = ShodanClient.from_environment()
            >>> result = await CountTool.execute(
            ...     client,
            ...     {"query": "apache"},
            ...     None
            ... )
        """
        # Extract query argument
        query = arguments.get("query")
        
        # Validate query
        is_valid, error_msg = validate_query(query)
        if not is_valid:
            if mcp_logger:
                await mcp_logger.error(error_msg)
            logger.error(f"Invalid query for count: {error_msg}")
            return [format_error(error_msg)]
        
        # Log the count operation
        if mcp_logger:
            await mcp_logger.info(f"Counting results for query: {query}")
        
        logger.info(f"Counting Shodan results for: {query}")
        
        try:
            # Call Shodan API via client
            count_info = client.count(query)
            
            # Log successful count
            total_count = count_info.get("total", 0)
            
            if mcp_logger:
                await mcp_logger.debug(f"Total count: {total_count} results")
            
            logger.info(f"Count successful: {total_count:,} results for '{query}'")
            
            # Format and return response
            return [format_count_results(count_info, query)]
            
        except Exception as e:
            # Handle any errors (API errors, network issues, etc.)
            error_msg = f"Failed to count results: {str(e)}"
            logger.error(f"Count error for '{query}': {str(e)}")
            
            if mcp_logger:
                await mcp_logger.error(error_msg)
            
            return [format_error(error_msg)]
