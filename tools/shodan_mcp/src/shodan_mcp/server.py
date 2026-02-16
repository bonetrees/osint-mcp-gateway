"""Shodan MCP Server — FastMCP instance, lifespan-managed client, and transport config.

This module is the shared core imported by tool modules and __main__.py.
Tool modules import ``mcp`` and ``get_client`` to register @mcp.tool()
functions and access the Shodan API.  ``__main__.py`` imports ``mcp``,
``configure``, and ``run_kwargs`` to start the server.

Import order matters for circular-import safety:
  1. __main__.py  imports server  (creates mcp, exposes get_client)
  2. __main__.py  imports tools   (each tool imports mcp + get_client from here)
  3. __main__.py  calls mcp.run()
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastmcp import Context, FastMCP

from .client import ShodanAsyncClient
from .logging_config import setup_logging

logger = setup_logging("shodan-mcp.server")


# ---------------------------------------------------------------------------
# Lifespan — creates and tears down the async Shodan client
# ---------------------------------------------------------------------------
@asynccontextmanager
async def shodan_lifespan(server: FastMCP) -> AsyncIterator[dict]:  # pylint: disable=unused-argument
    """Manage the ShodanAsyncClient lifecycle.

    Creates the client from environment on startup and closes it on
    shutdown. The client is yielded in a dict so FastMCP stores it as
    the lifespan result, accessible via ``ctx.fastmcp._lifespan_result``.

    Args:
        server: The FastMCP instance (unused but required by the lifespan protocol).

    Yields:
        Dictionary with ``"client"`` key containing the ``ShodanAsyncClient``.

    Raises:
        ShodanAPIError: If ``SHODAN_API_KEY`` is missing (propagates to ``mcp.run()``).
    """
    client = ShodanAsyncClient.from_environment()
    async with client:
        logger.info("Shodan async client ready")
        yield {"client": client}
    logger.info("Shodan async client shut down")


# ---------------------------------------------------------------------------
# FastMCP instance — sole tool-registration mechanism for all transports
# ---------------------------------------------------------------------------
mcp = FastMCP("Shodan MCP Server", lifespan=shodan_lifespan)

# ---------------------------------------------------------------------------
# Transport kwargs — populated by configure() before mcp.run()
# ---------------------------------------------------------------------------
run_kwargs: dict[str, str | int] = {}


def configure(host: str = "127.0.0.1", port: int = 8002) -> None:
    """Store host and port for passing to mcp.run() at startup.

    Must be called before mcp.run(). FastMCP 2.x no longer accepts
    host/port via mcp.settings; they are passed as kwargs to run().

    Args:
        host: Bind address (default: 127.0.0.1 — localhost only).
        port: Bind port (default: 8002).
    """
    run_kwargs["host"] = host
    run_kwargs["port"] = port


def get_client(ctx: Context) -> ShodanAsyncClient:
    """Extract the lifespan-managed ShodanAsyncClient from the request context.

    All private-attribute access is isolated here so that if FastMCP adds a
    public API for lifespan results in the future, only this function changes.

    Args:
        ctx: FastMCP request context injected into tool functions.

    Returns:
        The shared ``ShodanAsyncClient`` instance.
    """
    return ctx.fastmcp._lifespan_result["client"]  # pylint: disable=protected-access
