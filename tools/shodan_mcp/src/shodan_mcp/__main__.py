"""
Main entry point for the Shodan MCP server.
Allows running the server with: python -m shodan_mcp

Supports both stdio (for local Claude Desktop) and SSE (for HTTP/localhost development).
"""

import argparse
import sys
import os


def main():
    parser = argparse.ArgumentParser(description="Shodan MCP Server")
    parser.add_argument(
        "--transport",
        choices=["stdio", "sse"],
        default="stdio",
        help="Transport type: stdio (default, for Claude Desktop) or sse (HTTP/SSE for localhost)"
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8002,
        help="Port for SSE transport (default: 8002)"
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host for SSE transport (default: 127.0.0.1 - localhost only)"
    )
    
    args = parser.parse_args()
    
    if args.transport == "stdio":
        # Use original stdio-based server
        print("Starting Shodan MCP Server with stdio transport...", file=sys.stderr)
        from .server import main as stdio_main
        import asyncio
        asyncio.run(stdio_main())
    else:
        # Use FastMCP HTTP/SSE server
        print(f"Starting Shodan MCP Server with SSE transport on {args.host}:{args.port}...", file=sys.stderr)
        print(f"Connect Claude Desktop to: http://{args.host}:{args.port}/sse", file=sys.stderr)
        
        # IMPORTANT: Set environment variables BEFORE importing server_fastmcp
        # FastMCP reads these during module initialization
        os.environ["FASTMCP_SERVER_PORT"] = str(args.port)
        os.environ["FASTMCP_HOST"] = args.host

        # Now import and run
        from .server_fastmcp import mcp
        mcp.run(transport="sse")


if __name__ == "__main__":
    main()
