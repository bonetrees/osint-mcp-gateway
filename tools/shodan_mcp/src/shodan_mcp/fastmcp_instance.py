"""FastMCP instance for the Shodan MCP Server.

Separated into its own module to avoid circular imports between
server_fastmcp.py and tools_fastmcp.py.

The instance is created with defaults here so that tool registration
(via @mcp.tool() decorators) works at import time. Host/port can be
reconfigured before calling mcp.run() via configure().
"""

from fastmcp import FastMCP

# Create the instance with defaults; host/port are reconfigured at
# startup in __main__.py via configure() before mcp.run() is called.
mcp = FastMCP("Shodan MCP Server")


def configure(host: str = "127.0.0.1", port: int = 8002) -> None:
    """Reconfigure the FastMCP instance's host and port settings.

    Must be called before mcp.run(). This avoids relying on environment
    variables being set before module import.
    """
    mcp.settings.host = host
    mcp.settings.port = port
