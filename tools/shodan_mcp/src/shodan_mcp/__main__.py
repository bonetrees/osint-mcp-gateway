"""
Main entry point for the Shodan MCP server.
Allows running the server with: python -m shodan_mcp

Supports stdio (for local Claude Desktop), streamable-http (recommended for
HTTP/localhost development), and sse (legacy HTTP transport).
"""

import argparse
import asyncio
import ipaddress
import sys


def main():
    parser = argparse.ArgumentParser(description="Shodan MCP Server")
    parser.add_argument(
        "--transport",
        choices=["stdio", "sse", "streamable-http"],
        default="stdio",
        help="Transport type: stdio (default, for Claude Desktop), sse (legacy HTTP/SSE), or streamable-http (recommended for HTTP)"
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8002,
        help="Port for HTTP transports (default: 8002)"
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help=(
            "Host for HTTP transports (default: 127.0.0.1 - localhost only). "
            "WARNING: binding to non-localhost addresses (e.g. 0.0.0.0) exposes "
            "the server and Shodan API credentials over the network."
        )
    )

    args = parser.parse_args()

    if args.transport == "stdio":
        # Use original stdio-based server
        print("Starting Shodan MCP Server with stdio transport...", file=sys.stderr)
        from .server import main as stdio_main
        asyncio.run(stdio_main())
    else:
        # Use FastMCP HTTP server (SSE or Streamable HTTP)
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
                "WARNING: Binding to non-localhost address "
                f"'{args.host}'.\n"
                "  The HTTP transport has no authentication. Anyone who can "
                "reach this address\n"
                "  can invoke tools and use your Shodan API credentials.\n"
                "  Only proceed if you understand the risks.\n",
                file=sys.stderr,
            )

        endpoint = "/mcp" if args.transport == "streamable-http" else "/sse"
        print(f"Starting Shodan MCP Server with {args.transport} transport on {args.host}:{args.port}...", file=sys.stderr)
        print(f"Connect Claude Desktop to: http://{args.host}:{args.port}{endpoint}", file=sys.stderr)

        from .fastmcp_instance import configure, run_kwargs
        from .server_fastmcp import mcp
        configure(host=args.host, port=args.port)
        mcp.run(transport=args.transport, **run_kwargs)


if __name__ == "__main__":
    main()
