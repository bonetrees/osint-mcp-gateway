#!/usr/bin/env python3
"""
Shodan MCP Server - FastMCP Implementation

This server provides tools to interact with the Shodan API for IP address lookups,
host information, and vulnerability scanning through the Model Context Protocol.

Now using FastMCP with HTTP/SSE transport for localhost development.
"""

from .fastmcp_instance import mcp

# Import tool modules to register their functions
# Plugin-style architecture: tools auto-register via @mcp.tool() decorator
from . import tools_fastmcp  # noqa: F401


def main():
    """Main entry point for the Shodan MCP server"""
    mcp.run()


if __name__ == "__main__":
    main()
