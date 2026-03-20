"""FastMCP server instance and lifespan for RIPEStat MCP.

This module creates the shared ``FastMCP`` instance that tool modules
import to register ``@mcp.tool()`` decorated functions. The lifespan
creates and manages the ``RIPEStatClient`` lifecycle.
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastmcp import Context, FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse

from .client import RIPEStatClient
from .logging_config import setup_logging

logger = setup_logging("ripestat-mcp.server")


@asynccontextmanager
async def ripestat_lifespan(
    server: FastMCP,  # pylint: disable=unused-argument
) -> AsyncIterator[dict]:
    """Manage the RIPEStatClient lifecycle.

    Creates a ``RIPEStatClient`` from environment variables on startup
    and closes on shutdown. The client is yielded in a dict so tool
    functions can retrieve it via ``get_client(ctx)``.

    Sequence: from_environment() → async with client → yield.
    No bootstrap needed — client is stateless.

    Args:
        server: The FastMCP server instance (unused but required by
            the lifespan protocol).

    Yields:
        Dict containing the ``"client"`` key with the active client.
    """
    client = RIPEStatClient.from_environment()
    async with client:
        logger.info("RIPEStat MCP server started")
        yield {"client": client}
    logger.info("RIPEStat MCP server stopped")


mcp = FastMCP("RIPEStat", lifespan=ripestat_lifespan)


@mcp.custom_route("/health", methods=["GET"])
async def health_check(_request: Request) -> JSONResponse:
    """Liveness probe for Docker and orchestrators."""
    return JSONResponse({"status": "ok", "server": "ripestat-mcp"})


def get_client(ctx: Context) -> RIPEStatClient:
    """Extract the ``RIPEStatClient`` from the request context.

    Args:
        ctx: FastMCP context injected into tool functions.

    Returns:
        The active ``RIPEStatClient`` instance.

    Raises:
        RuntimeError: If the client is not available in the context.
    """
    try:
        client = ctx.request_context.lifespan_context["client"]
    except (AttributeError, KeyError) as exc:
        raise RuntimeError(
            "RIPEStatClient not found in lifespan context — "
            "is the server running with the correct lifespan?"
        ) from exc
    if not isinstance(client, RIPEStatClient):
        raise RuntimeError(f"Expected RIPEStatClient, got {type(client).__name__}")
    return client


# Transport configuration — updated by configure() before mcp.run()
run_kwargs: dict[str, str | int] = {}


def configure(host: str, port: int) -> None:
    """Configure transport settings for ``mcp.run()``.

    Args:
        host: Bind address.
        port: Listen port.
    """
    run_kwargs["host"] = host
    run_kwargs["port"] = port
