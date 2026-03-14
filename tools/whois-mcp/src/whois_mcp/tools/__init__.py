"""WHOIS MCP tools.

Importing this package triggers ``@mcp.tool()`` registration for all
tool modules on the shared ``FastMCP`` instance in ``server.py``.
"""

from . import whois_asn, whois_domain, whois_ip, whois_prefix

__all__ = ["whois_domain", "whois_ip", "whois_asn", "whois_prefix"]
