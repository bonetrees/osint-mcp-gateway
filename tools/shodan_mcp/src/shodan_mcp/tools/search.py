"""Search tool for Shodan MCP server.

This module implements the search tool which enables discovery of Internet-connected
devices using Shodan's powerful search query syntax with filters and keywords.
"""

from mcp.types import Tool, TextContent
from ..client import ShodanClient
from ..validators import validate_query, validate_limit, coerce_int
from ..formatters import format_search_results, format_error
from ..logging_config import setup_logging

logger = setup_logging("shodan-mcp.tools.search")


class SearchTool:
    """Tool for searching Shodan's database with flexible query filters.
    
    This tool enables discovery of Internet-connected devices using Shodan's powerful
    search syntax including service detection, port filtering, geographic filtering,
    vulnerability hunting, and IoT device discovery.
    """
    
    @staticmethod
    def get_schema() -> Tool:
        """Return the MCP tool schema definition.
        
        Returns:
            Tool schema with name, description, and input parameters
        """
        return Tool(
            name="shodan_search",
            description="""Search Shodan's database using flexible query filters to find devices and services.

This tool enables discovery of Internet-connected devices using Shodan's powerful search syntax:
• Service detection: 'apache', 'nginx', 'ssh', 'ftp'
• Port scanning: 'port:22', 'port:80', 'port:443'
• Geographic filtering: 'country:US', 'city:London', 'geo:"37.7749,-122.4194"'
• Technology stack: 'ssl:true', 'product:nginx', 'version:1.18'
• Vulnerability hunting: 'vuln:CVE-2014-0160', 'vuln:ms17-010'
• IoT device discovery: 'webcam', 'printer', 'router', 'scada'
• Network ranges: 'net:192.168.1.0/24'

Example powerful queries:
• 'apache port:80 country:US' - US Apache servers
• 'port:22 "SSH-2.0-OpenSSH" country:RU' - Russian OpenSSH servers
• 'webcam city:Tokyo' - Tokyo webcams
• 'vuln:CVE-2017-0144' - EternalBlue vulnerable systems
• 'product:"Hikvision IP Camera"' - Specific camera models

Best for: Large-scale reconnaissance, vulnerability research, IoT discovery, threat hunting.
Tip: Start with broad queries, then narrow with additional filters. Use shodan_count first for large result sets.""",
            inputSchema={
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Shodan search query using filters and keywords. Examples: 'apache port:80', 'country:US ssl:true', 'webcam city:London', 'vuln:CVE-2014-0160'. Combine multiple filters with spaces.",
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum number of results to return (default: 10, max: 100). Start small for exploration, increase for comprehensive analysis. Use shodan_count first to estimate result sizes.",
                        "default": 10,
                        "minimum": 1,
                        "maximum": 100,
                    },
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
        """Execute the search operation.
        
        Args:
            client: Initialized ShodanClient instance
            arguments: Tool arguments containing 'query' and optional 'limit'
            mcp_logger: Optional MCP logger wrapper for protocol-level logging
            
        Returns:
            List containing a single TextContent response with formatted search results
            or error message
            
        Example:
            >>> client = ShodanClient.from_environment()
            >>> result = await SearchTool.execute(
            ...     client,
            ...     {"query": "apache port:80", "limit": 5},
            ...     None
            ... )
        """
        # Extract arguments with defaults
        query = arguments.get("query")
        limit = arguments.get("limit", 10)

        # Coerce limit to int (MCP arguments may arrive as strings)
        try:
            limit = coerce_int(limit, "limit")
        except (TypeError, ValueError) as e:
            error_msg = f"Invalid limit value: {e}"
            logger.error(error_msg)
            return [format_error(error_msg)]

        # Validate query
        is_valid, error_msg = validate_query(query)
        if not is_valid:
            if mcp_logger:
                await mcp_logger.error(error_msg)
            logger.error(f"Invalid query: {error_msg}")
            return [format_error(error_msg)]
        
        # Validate and clamp limit
        limit = validate_limit(limit, min_val=1, max_val=100)
        
        # Log the search operation
        if mcp_logger:
            await mcp_logger.info(f"Searching Shodan with query: {query}")
            await mcp_logger.debug(f"Limit set to {limit} results")
            
            # Add warnings for potentially sensitive searches
            if "vuln:" in query.lower():
                await mcp_logger.warning(
                    "Searching for vulnerabilities - ensure responsible disclosure"
                )
            elif "webcam" in query.lower() or "camera" in query.lower():
                await mcp_logger.warning(
                    "Searching for IoT devices - respect privacy and security"
                )
        
        logger.info(f"Searching Shodan: {query} (limit={limit})")
        
        try:
            # Call Shodan API via client
            results = client.search(query, limit=limit)
            
            # Log successful search
            matches_returned = len(results.get("matches", []))
            total_results = results.get("total", 0)
            
            if mcp_logger:
                await mcp_logger.debug(
                    f"Search returned {matches_returned} matches out of {total_results} total results"
                )
            
            logger.info(f"Search successful: {matches_returned}/{total_results} results for '{query}'")
            
            # Format and return response
            return [format_search_results(results, query)]
            
        except Exception as e:
            # Handle any errors (API errors, network issues, etc.)
            error_msg = f"Failed to search Shodan: {str(e)}"
            logger.error(f"Search error for '{query}': {str(e)}")
            
            if mcp_logger:
                await mcp_logger.error(error_msg)
            
            return [format_error(error_msg)]
