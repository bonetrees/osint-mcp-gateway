"""
FastMCP-compatible tool functions for Shodan MCP Server

These functions wrap our refactored tool classes to work with FastMCP's decorator pattern.
All the actual logic remains in the tool classes - this is just a thin adapter layer.

Note: The TextContent-to-dict round-trip in _parse_tool_response is a known trade-off.
It keeps all formatting logic in formatters.py (single source of truth) at the cost of
re-parsing. A future improvement would be to have formatters expose raw dicts directly.
"""

import json
from typing import List

from mcp.types import TextContent

from .fastmcp_instance import mcp
from .logging_config import setup_logging
from .client import ShodanClient
from .tools.host_lookup import HostLookupTool
from .tools.search import SearchTool
from .tools.count import CountTool
from .tools.info import InfoTool

# Use stdlib logger as fallback since MCP protocol logging (MCPLoggerWrapper)
# requires a server context that isn't available in FastMCP transport.
logger = setup_logging("shodan-mcp-fastmcp")

# Initialize Shodan client once at module load
client = ShodanClient.from_environment()


def _parse_tool_response(result: List[TextContent], header_prefix: str) -> dict:
    """Parse a tool's TextContent response into a dict for FastMCP.

    Extracts the JSON body from the markdown-formatted TextContent that our
    formatters produce (header + JSON). Falls back to error dicts on any
    parsing failure.

    Args:
        result: List of TextContent returned by a tool's execute method.
        header_prefix: The markdown header prefix to look for (e.g. "**Shodan Host Information").

    Returns:
        Parsed dict from the JSON body, or an error dict.
    """
    try:
        text_content = result[0].text
    except (IndexError, AttributeError):
        return {"error": "Unexpected response format: empty or malformed result"}

    if text_content.startswith("Error:") or "Shodan API Error:" in text_content:
        return {"error": text_content}

    if header_prefix in text_content:
        try:
            json_start = text_content.find("\n\n") + 2
            json_str = text_content[json_start:]
            return json.loads(json_str)
        except (json.JSONDecodeError, ValueError) as exc:
            return {"error": f"Failed to parse response JSON: {exc}"}

    return {"error": "Unexpected response format"}


async def _execute_tool(tool_class, arguments: dict, header_prefix: str) -> dict:
    """Execute a tool class and parse its response.

    Catches exceptions from tool execution to return consistent error dicts.

    Note: The underlying ShodanClient methods are synchronous and will briefly
    block the event loop. Making the client async is tracked as a future
    improvement. For the current localhost-only HTTP use case this is acceptable.

    Args:
        tool_class: The tool class to execute (e.g. HostLookupTool).
        arguments: Tool arguments dict.
        header_prefix: Expected markdown header prefix for response parsing.

    Returns:
        Parsed response dict or error dict.
    """
    try:
        result = await tool_class.execute(client, arguments, mcp_logger=None)
    except Exception as exc:
        logger.error("Tool execution failed for %s: %s", tool_class.__name__, exc)
        return {"error": f"Tool execution failed: {exc}"}

    return _parse_tool_response(result, header_prefix)


@mcp.tool()
async def shodan_host_lookup(
    ip: str,
    history: bool = False,
    minify: bool = False
) -> dict:
    """
    Look up comprehensive information about a specific IPv4 address using Shodan.

    This tool provides detailed host intelligence including:
    • Open ports and running services with banners
    • Geographic location and network ownership details
    • Service versions and product information
    • Historical scan data (if requested)
    • Vulnerability information when available

    Best for: Investigating specific hosts, security assessment, network reconnaissance.
    Common use cases: "What services run on 8.8.8.8?", "Check if this IP has vulnerabilities", "Get details about this server"

    Tip: Use history=true for temporal analysis of how services have changed over time.

    Args:
        ip: IPv4 address to look up (e.g., '8.8.8.8', '192.168.1.1'). Must be a valid IPv4 address.
        history: Include historical scan data showing how services have changed over time (default: False). Useful for tracking infrastructure changes.
        minify: Return minimal data with only essential fields (default: False). Use when you need basic info quickly.

    Returns:
        Dictionary with host information including IP, location, organization, ports, services, and more.
        On error, returns dictionary with 'error' key.
    """
    if not client:
        return {"error": "Shodan API not initialized. Please check your SHODAN_API_KEY environment variable."}

    arguments = {
        "ip": ip,
        "history": history,
        "minify": minify
    }

    return await _execute_tool(HostLookupTool, arguments, "**Shodan Host Information")


@mcp.tool()
async def shodan_search(
    query: str,
    limit: int = 10
) -> dict:
    """
    Search Shodan's database using flexible query filters to find devices and services.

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
    Tip: Start with broad queries, then narrow with additional filters. Use shodan_count first for large result sets.

    Args:
        query: Shodan search query using filters and keywords. Examples: 'apache port:80', 'country:US ssl:true', 'webcam city:London', 'vuln:CVE-2014-0160'. Combine multiple filters with spaces.
        limit: Maximum number of results to return (default: 10, max: 100). Start small for exploration, increase for comprehensive analysis. Use shodan_count first to estimate result sizes.

    Returns:
        Dictionary with search results including query, total_results, results_returned, and matches array.
        On error, returns dictionary with 'error' key.
    """
    if not client:
        return {"error": "Shodan API not initialized. Please check your SHODAN_API_KEY environment variable."}

    arguments = {
        "query": query,
        "limit": limit
    }

    return await _execute_tool(SearchTool, arguments, "**Shodan Search Results")


@mcp.tool()
async def shodan_count(query: str) -> dict:
    """
    Get the total count of search results for a Shodan query without fetching actual host data.

    This tool is essential for:
    • Understanding the scale of search results before running expensive queries
    • Researching global trends and statistics
    • Planning comprehensive data collection strategies
    • Validating query effectiveness without using search credits

    Returns total counts plus faceted breakdowns when available (by country, organization, port, etc.).

    Best for: Scale assessment, trend analysis, query validation.
    Example uses: "How many Apache servers exist globally?", "Count of IoT devices in Germany", "Scale of CVE-2017-0144 exposure"

    Tip: Always use this before large shodan_search operations to understand result scope and plan accordingly.

    Args:
        query: Shodan search query to count results for. Uses same syntax as shodan_search. Examples: 'port:22', 'apache country:US', 'vuln:CVE-2017-0144'.

    Returns:
        Dictionary with query, total_results, and facets.
        On error, returns dictionary with 'error' key.
    """
    if not client:
        return {"error": "Shodan API not initialized. Please check your SHODAN_API_KEY environment variable."}

    arguments = {"query": query}

    return await _execute_tool(CountTool, arguments, "**Shodan Count Results")


@mcp.tool()
async def shodan_info() -> dict:
    """
    Get information about your Shodan API account including usage limits and current status.

    Returns detailed account information:
    • Query credits remaining (for search operations)
    • Scan credits available (for network scanning)
    • Number of monitored IPs in your account
    • Current subscription plan details
    • HTTPS API access status
    • Unlocked features and remaining unlocks

    Best for: Resource planning, quota management, understanding API limitations.
    Use cases: "How many searches can I still do?", "What's my current plan?", "Do I have scan credits available?"

    Tip: Check this regularly during intensive research sessions to avoid hitting rate limits.

    Returns:
        Dictionary with account information including query_credits, scan_credits, plan, etc.
        On error, returns dictionary with 'error' key.
    """
    if not client:
        return {"error": "Shodan API not initialized. Please check your SHODAN_API_KEY environment variable."}

    return await _execute_tool(InfoTool, {}, "**Shodan API Account Information**")
