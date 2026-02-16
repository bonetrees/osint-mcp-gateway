"""Main entry point for the Shodan MCP server.

Allows running the server with: python -m shodan_mcp

Supports stdio (for local Claude Desktop), streamable-http (recommended for
HTTP/localhost development), and sse (legacy HTTP transport).  All transports
use the same FastMCP instance and @mcp.tool() functions.
"""

import argparse
import ipaddress
import sys

from .client import ShodanAPIError
from .server import mcp, configure, run_kwargs

# Importing tools triggers @mcp.tool() registration on the shared mcp instance.
from . import tools  # noqa: F401  pylint: disable=unused-import


def main() -> None:
    """Parse CLI arguments and start the MCP server on the selected transport."""
    parser = argparse.ArgumentParser(description="Shodan MCP Server")
    parser.add_argument(
        "--transport",
        choices=["stdio", "sse", "streamable-http"],
        default="stdio",
        help=(
            "Transport type: stdio (default, for Claude Desktop), "
            "sse (legacy HTTP/SSE), or streamable-http (recommended for HTTP)"
        ),
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8002,
        help="Port for HTTP transports (default: 8002)",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help=(
            "Host for HTTP transports (default: 127.0.0.1 - localhost only). "
            "WARNING: binding to non-localhost addresses (e.g. 0.0.0.0) exposes "
            "the server and Shodan API credentials over the network."
        ),
    )

    args = parser.parse_args()

    if args.transport == "stdio":
        print("Starting Shodan MCP Server with stdio transport...", file=sys.stderr)
    else:
        # Security warning for non-loopback hosts
        def _is_loopback(host: str) -> bool:
            if host == "localhost":
                return True
            try:
                return ipaddress.ip_address(host).is_loopback
            except ValueError:
                return False

        if not _is_loopback(args.host):
            print(
                "\n"
                f"WARNING: Binding to non-localhost address '{args.host}'.\n"
                "  The HTTP transport has no authentication. Anyone who can "
                "reach this address\n"
                "  can invoke tools and use your Shodan API credentials.\n"
                "  Only proceed if you understand the risks.\n",
                file=sys.stderr,
            )

        endpoint = "/mcp" if args.transport == "streamable-http" else "/sse"
        print(
            f"Starting Shodan MCP Server with {args.transport} transport "
            f"on {args.host}:{args.port}...",
            file=sys.stderr,
        )
        print(
            f"Connect Claude Desktop to: http://{args.host}:{args.port}{endpoint}",
            file=sys.stderr,
        )

        configure(host=args.host, port=args.port)

    try:
        mcp.run(transport=args.transport, **run_kwargs)
    except ShodanAPIError as e:
        print(
            f"\nError: {e}\n"
            "Set SHODAN_API_KEY in your .env file or environment.\n"
            "Get your key from https://account.shodan.io/",
            file=sys.stderr,
        )
        sys.exit(1)


if __name__ == "__main__":
    main()
