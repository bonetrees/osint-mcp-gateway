#!/usr/bin/env python3
"""
Shodan MCP Server

This server provides tools to interact with the Shodan API for IP address lookups,
host information, and vulnerability scanning through the Model Context Protocol.
"""

import asyncio
import json

import shodan
from mcp.server.lowlevel import NotificationOptions, Server
from mcp.server.models import InitializationOptions
from mcp.server.stdio import stdio_server
from mcp.types import (
    Tool,
    TextContent,
)

# Import our logging configuration
from .logging_config import setup_logging, MCPLoggerWrapper

# Import refactored modules
from .client import ShodanClient
from .formatters import format_error
from .tools.host_lookup import HostLookupTool
from .tools.search import SearchTool
from .tools.count import CountTool
from .tools.info import InfoTool

# Configure logging using our custom setup
logger = setup_logging("shodan-mcp")

# Initialize Shodan client using new client module
client = ShodanClient.from_environment()

# Create MCP server instance
server = Server("shodan-mcp")


@server.list_tools()
async def handle_list_tools() -> list[Tool]:
    """List available Shodan tools."""
    return [
        # NEW: Use refactored tool schemas
        HostLookupTool.get_schema(),
        SearchTool.get_schema(),
        CountTool.get_schema(),
        InfoTool.get_schema(),
    ]


@server.call_tool()
async def handle_call_tool(
    name: str, arguments: dict, context=None
) -> list[TextContent]:
    """Handle tool calls for Shodan operations."""

    # Create MCP logger wrapper
    mcp_logger = MCPLoggerWrapper(context)

    if not client:
        await mcp_logger.error(
            "Shodan API not initialized. Check SHODAN_API_KEY environment variable."
        )
        return [
            format_error(
                "Shodan API not initialized. Please check your SHODAN_API_KEY environment variable."
            )
        ]

    try:
        match name:
            case "shodan_host_lookup":
                # NEW: Delegate to refactored tool
                return await HostLookupTool.execute(client, arguments, mcp_logger)

            case "shodan_search":
                # NEW: Delegate to refactored tool
                return await SearchTool.execute(client, arguments, mcp_logger)

            case "shodan_count":
                # NEW: Delegate to refactored tool
                return await CountTool.execute(client, arguments, mcp_logger)

            case "shodan_info":
                # NEW: Delegate to refactored tool
                return await InfoTool.execute(client, arguments, mcp_logger)

            case _:
                await mcp_logger.error(f"Unknown tool requested: {name}")
                return [TextContent(type="text", text=f"Error: Unknown tool '{name}'")]

    except shodan.APIError as e:
        logger.error(f"Shodan API error: {e}")
        await mcp_logger.error(f"Shodan API Error: {str(e)}")
        if "insufficient credits" in str(e).lower():
            await mcp_logger.warning(
                "API quota exceeded. Check your Shodan account credits."
            )
        return [TextContent(type="text", text=f"Shodan API Error: {str(e)}")]
    except (ValueError, KeyError) as e:
        logger.error(f"Invalid request in {name}: {e}")
        await mcp_logger.error(f"Invalid request: {str(e)}")
        await mcp_logger.debug(f"Tool: {name}, Arguments: {arguments}")
        return [TextContent(type="text", text=f"Error: {str(e)}")]


async def main():
    """Main entry point for the Shodan MCP server."""
    # Run the server using stdio transport
    async with stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream,
            write_stream,
            InitializationOptions(
                server_name="shodan-mcp",
                server_version="0.1.0",
                capabilities=server.get_capabilities(
                    notification_options=NotificationOptions(),
                    experimental_capabilities={},
                ),
            ),
        )


if __name__ == "__main__":
    asyncio.run(main())
