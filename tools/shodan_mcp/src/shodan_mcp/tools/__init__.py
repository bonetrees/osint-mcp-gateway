"""Shodan MCP tool implementations.

Importing this package registers all @mcp.tool() functions on the shared
FastMCP instance from server.py.

Available tools:
    - shodan_host_lookup: Look up comprehensive host information for an IP address
    - shodan_search: Search Shodan's database with flexible query filters
    - shodan_count: Count search results without fetching host data
    - shodan_info: Get Shodan API account information and credits
"""

from .host_lookup import shodan_host_lookup
from .search import shodan_search
from .count import shodan_count
from .info import shodan_info

__all__ = ["shodan_host_lookup", "shodan_search", "shodan_count", "shodan_info"]
