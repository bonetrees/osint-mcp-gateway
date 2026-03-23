"""Main entry point for the RIPEStat MCP server.

Allows running the server with: python -m ripestat_mcp

Supports stdio (for local Claude Desktop), streamable-http (recommended for
HTTP/localhost development), and sse (legacy HTTP transport).  All transports
use the same FastMCP instance and @mcp.tool() functions.
"""

import argparse
import ipaddress
import os
import sys

from dotenv import load_dotenv

# Load .env via python-dotenv BEFORE importing server/tools so env vars
# are available at lifespan time.  override=True ensures .env values win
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
    default_host = os.environ.get("RIPESTAT_MCP_HOST", "0.0.0.0")
    default_port = int(os.environ.get("RIPESTAT_MCP_PORT", "8000"))

    parser = argparse.ArgumentParser(description="RIPEStat MCP Server")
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
        default=default_port,
        help=f"Port for HTTP transports (default: {default_port})",
    )
    parser.add_argument(
        "--host",
        default=default_host,
        help=(
            f"Host for HTTP transports (default: {default_host}). "
            "WARNING: binding to non-localhost addresses (e.g. 0.0.0.0) exposes "
            "the server over the network."
        ),
    )

    args = parser.parse_args()

    if args.transport == "stdio":
        print(
            "Starting RIPEStat MCP Server with stdio transport...",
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
                "  HTTP transport has no built-in authentication. "
                f"API-accessible to anyone who can reach "
                f"{args.host}:{args.port}.\n",
                file=sys.stderr,
            )

        endpoint = "/mcp" if args.transport == "streamable-http" else "/sse"
        print(
            f"Starting RIPEStat MCP Server with {args.transport} transport "
            f"on {args.host}:{args.port}...",
            file=sys.stderr,
        )
        # Show a usable connect URL — wildcard addresses aren't routable
        try:
            display_host = args.host
            if ipaddress.ip_address(args.host).is_unspecified:
                display_host = "localhost"
        except ValueError:
            display_host = args.host
        print(
            f"Connect Claude Desktop to: http://{display_host}:{args.port}{endpoint}",
            file=sys.stderr,
        )

        configure(host=args.host, port=args.port)

    mcp.run(transport=args.transport, **run_kwargs)


if __name__ == "__main__":
    main()
