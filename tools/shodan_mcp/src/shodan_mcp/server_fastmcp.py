#!/usr/bin/env python3
"""
Shodan MCP Server - FastMCP Implementation

This server provides tools to interact with the Shodan API for IP address lookups,
host information, and vulnerability scanning through the Model Context Protocol.

Now using FastMCP with streamable HTTP (recommended) and SSE (legacy) transports.
"""

from .fastmcp_instance import mcp

# Side-effect import: tools_fastmcp registers @mcp.tool() functions on the
# shared mcp instance when imported. Not called directly, hence noqa: F401.
from . import tools_fastmcp  # noqa: F401


def main():
    """Main entry point for the Shodan MCP server"""
    mcp.run()


if __name__ == "__main__":
    main()
