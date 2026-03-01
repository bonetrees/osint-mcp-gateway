"""Shodan MCP tool implementations.

Importing this package registers all @mcp.tool() functions on the shared
FastMCP instance from server.py.

Available tools (MCP names — short names without domain prefix):
    - host_lookup: Look up comprehensive host information for an IP address
    - search: Search Shodan's database with flexible query filters
    - count: Count search results without fetching host data
    - info: Get Shodan API account information and credits
"""

from .host_lookup import shodan_host_lookup
from .search import shodan_search
from .count import shodan_count
from .info import shodan_info

__all__ = ["shodan_host_lookup", "shodan_search", "shodan_count", "shodan_info"]
