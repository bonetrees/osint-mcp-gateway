#!/usr/bin/env python3
"""
Shodan MCP Server - FastMCP Implementation

This server provides tools to interact with the Shodan API for IP address lookups,
host information, and vulnerability scanning through the Model Context Protocol.

Now using FastMCP with HTTP/SSE transport for localhost development.
"""

import os
from fastmcp import FastMCP

# Get port from environment or use default
PORT = int(os.getenv("FASTMCP_SERVER_PORT", "8002"))

# Create the main FastMCP instance with port configuration
mcp = FastMCP("Shodan MCP Server", port=PORT)

# Import tool modules to register their functions
# Plugin-style architecture: tools auto-register via @mcp.tool() decorator
from . import tools_fastmcp  # noqa: F401


def main():
    """Main entry point for the Shodan MCP server"""
    mcp.run()


if __name__ == "__main__":
    main()
