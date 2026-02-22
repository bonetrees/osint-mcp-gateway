"""Main entry point for the VirusTotal MCP server.

Allows running the server with: python -m vt_mcp

Supports stdio (for local Claude Desktop), streamable-http (recommended for
HTTP/localhost development), and sse (legacy HTTP transport).  All transports
use the same FastMCP instance and @mcp.tool() functions.
"""

import argparse
import ipaddress
import sys

from dotenv import load_dotenv

# Load .env via python-dotenv BEFORE importing server/tools so VT_API_KEY
# is available at lifespan time.  override=True ensures .env values win
# over stale or empty shell env vars.  In Docker there is no .env file
# (only src/ is copied), so this is a no-op and container env vars are
# used as-is.
load_dotenv(override=True)

# pylint: disable=wrong-import-position
from .server import mcp, configure, run_kwargs  # noqa: E402

# Importing tools triggers @mcp.tool() registration on the shared mcp instance.
from . import tools  # noqa: F401,E402  pylint: disable=unused-import

# pylint: enable=wrong-import-position


def main() -> None:
    """Parse CLI arguments and start the MCP server on the selected transport."""
    parser = argparse.ArgumentParser(description="VirusTotal MCP Server")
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
            "the server and VirusTotal API credentials over the network."
        ),
    )

    args = parser.parse_args()

    if args.transport == "stdio":
        print(
            "Starting VirusTotal MCP Server with stdio transport...",
            file=sys.stderr,
        )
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
                "  can invoke tools and use your VirusTotal API credentials.\n"
                "  Only proceed if you understand the risks.\n",
                file=sys.stderr,
            )

        endpoint = "/mcp" if args.transport == "streamable-http" else "/sse"
        print(
            f"Starting VirusTotal MCP Server with {args.transport} transport "
            f"on {args.host}:{args.port}...",
            file=sys.stderr,
        )
        print(
            f"Connect Claude Desktop to: http://{args.host}:{args.port}{endpoint}",
            file=sys.stderr,
        )

        configure(host=args.host, port=args.port)

    mcp.run(transport=args.transport, **run_kwargs)


if __name__ == "__main__":
    main()
