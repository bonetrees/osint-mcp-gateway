"""FastMCP instance for the Shodan MCP Server.

Separated into its own module to avoid circular imports between
server_fastmcp.py and tools_fastmcp.py.
"""

import os
from fastmcp import FastMCP

# Get host/port from environment or use defaults
HOST = os.getenv("FASTMCP_HOST", "127.0.0.1")
PORT = int(os.getenv("FASTMCP_SERVER_PORT", "8002"))

# Create the main FastMCP instance with configuration
mcp = FastMCP("Shodan MCP Server", host=HOST, port=PORT)
