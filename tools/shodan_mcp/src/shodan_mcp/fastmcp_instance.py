"""FastMCP instance for the Shodan MCP Server.

Separated into its own module to avoid circular imports between
server_fastmcp.py and tools_fastmcp.py.

The instance is created with defaults here so that tool registration
(via @mcp.tool() decorators) works at import time. Host/port are
passed directly to mcp.run() at startup via run_kwargs.
"""

from fastmcp import FastMCP

# Create the instance with defaults; host/port are passed to mcp.run()
# at startup in __main__.py.
mcp = FastMCP("Shodan MCP Server")

# Transport kwargs passed to mcp.run(); populated by configure() before startup.
run_kwargs: dict[str, str | int] = {}


def configure(host: str = "127.0.0.1", port: int = 8002) -> None:
    """Store host and port for passing to mcp.run() at startup.

    Must be called before mcp.run(). FastMCP 2.x no longer accepts
    host/port via mcp.settings; they are passed as kwargs to run().
    """
    run_kwargs["host"] = host
    run_kwargs["port"] = port
