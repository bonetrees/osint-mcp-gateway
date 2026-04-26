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
from starlette.requests import Request
from starlette.responses import JSONResponse

from .client import ShodanAsyncClient
from .logging_config import setup_logging

logger = setup_logging("shodan-mcp.server")


# ---------------------------------------------------------------------------
# Lifespan — creates and tears down the async Shodan client
# ---------------------------------------------------------------------------
@asynccontextmanager
async def shodan_lifespan(
    server: FastMCP,
) -> AsyncIterator[dict]:  # pylint: disable=unused-argument
    """Manage the ShodanAsyncClient lifecycle.

    Creates the client from environment on startup and closes it on
    shutdown.  If ``SHODAN_API_KEY`` is not set the server still starts —
    the error is deferred to the first tool call.

    The client is yielded in a dict so FastMCP stores it as the lifespan
    result.  Tools retrieve it via ``get_client(ctx)``.

    Args:
        server: The FastMCP instance (unused but required by the lifespan protocol).

    Yields:
        Dictionary with ``"client"`` key containing the ``ShodanAsyncClient``.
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


@mcp.custom_route("/health", methods=["GET"])
async def health_check(_request: Request) -> JSONResponse:
    """Liveness probe for Docker and orchestrators."""
    return JSONResponse({"status": "ok", "server": "shodan-mcp"})


# ---------------------------------------------------------------------------
# Transport kwargs — populated by configure() before mcp.run()
# ---------------------------------------------------------------------------
run_kwargs: dict[str, str | int] = {}


def configure(host: str = "127.0.0.1", port: int = 8000) -> None:
    """Store host and port for passing to mcp.run() at startup.

    Must be called before mcp.run(). FastMCP 2.x no longer accepts
    host/port via mcp.settings; they are passed as kwargs to run().

    Args:
        host: Bind address (default: 127.0.0.1 — localhost only).
        port: Bind port (default: 8000).
    """
    run_kwargs["host"] = host
    run_kwargs["port"] = port


def get_client(ctx: Context) -> ShodanAsyncClient:
    """Extract the lifespan-managed ShodanAsyncClient from the request context.

    Reads from ``ctx.request_context.lifespan_context`` — not a fully public
    API but more stable than ``_lifespan_result`` and consistent with the
    VT and DNS servers.  All access is isolated here so only this function
    needs updating when FastMCP provides a public accessor.

    Args:
        ctx: FastMCP request context injected into tool functions.

    Returns:
        The shared ``ShodanAsyncClient`` instance.

    Raises:
        RuntimeError: If the lifespan context is missing, does not contain
            a ``"client"`` key, or contains an unexpected type.
    """
    try:
        client = ctx.request_context.lifespan_context["client"]
    except (AttributeError, KeyError) as e:
        raise RuntimeError(
            "ShodanAsyncClient not found in lifespan context — "
            "is the server running with the correct lifespan?"
        ) from e
    if not isinstance(client, ShodanAsyncClient):
        raise RuntimeError(
            f"Expected ShodanAsyncClient in lifespan context, got {type(client).__name__!r}"
        )
    return client
