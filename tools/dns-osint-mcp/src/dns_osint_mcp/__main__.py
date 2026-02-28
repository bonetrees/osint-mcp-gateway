"""Main entry point for the DNS OSINT MCP server.

Allows running the server with: python -m dns_osint_mcp

Supports stdio (for local Claude Desktop), streamable-http (recommended for
HTTP/localhost development), and sse (legacy HTTP transport).  All transports
use the same FastMCP instance and @mcp.tool() functions.
"""

import argparse
import ipaddress
import sys

from .server import mcp, configure, run_kwargs

# Importing tools triggers @mcp.tool() registration on the shared mcp instance.
from . import tools  # noqa: F401  pylint: disable=unused-import


def main() -> None:
    """Parse CLI arguments and start the MCP server on the selected transport."""
    parser = argparse.ArgumentParser(description="DNS OSINT MCP Server")
    parser.add_argument(
        "--transport",
        choices=["stdio", "sse", "streamable-http"],
        default="streamable-http",
        help=(
            "Transport type: streamable-http (default, recommended for HTTP), "
            "sse (legacy HTTP/SSE), or stdio (for Claude Desktop)"
        ),
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Port for HTTP transports (default: 8000)",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help=(
            "Host for HTTP transports (default: 127.0.0.1 - localhost only). "
            "WARNING: binding to non-localhost addresses (e.g. 0.0.0.0) exposes "
            "the server over the network."
        ),
    )

    args = parser.parse_args()

    if args.transport == "stdio":
        print(
            "Starting DNS OSINT Server with stdio transport...",
            file=sys.stderr,
        )
    else:
        if not _is_loopback(args.host):
            print(
                "\n"
                f"WARNING: Binding to non-localhost address '{args.host}'.\n"
                "  The HTTP transport has no authentication. Anyone who can "
                "reach this address\n"
                "  can invoke tools.\n",
                file=sys.stderr,
            )

        endpoint = "/mcp" if args.transport == "streamable-http" else "/sse"
        # Use localhost in connect hint when bound to wildcard (0.0.0.0)
        connect_host = args.host
        try:
            if ipaddress.ip_address(args.host).is_unspecified:
                connect_host = "localhost"
        except ValueError:
            pass

        print(
            f"Starting DNS OSINT Server with {args.transport} transport "
            f"on {args.host}:{args.port}...",
            file=sys.stderr,
        )
        print(
            f"Connect Claude Desktop to: http://{connect_host}:{args.port}{endpoint}",
            file=sys.stderr,
        )

        configure(host=args.host, port=args.port)

    mcp.run(**run_kwargs(args.transport))


def _is_loopback(host: str) -> bool:
    """Check if a host string refers to a loopback address."""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


if __name__ == "__main__":
    main()
