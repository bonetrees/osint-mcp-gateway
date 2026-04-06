"""FastMCP server instance and lifespan for OTX MCP.

This module creates the shared ``FastMCP`` instance that tool modules
import to register ``@mcp.tool()`` decorated functions. The lifespan
creates and manages the ``OTXAsyncClient`` lifecycle.
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastmcp import Context, FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse

from .client import OTXAsyncClient
from .logging_config import setup_logging

logger = setup_logging("otx-mcp.server")


@asynccontextmanager
async def otx_lifespan(
    server: FastMCP,  # pylint: disable=unused-argument
) -> AsyncIterator[dict]:
    """Manage the OTX client lifecycle.

    Creates an ``OTXAsyncClient`` from environment variables on startup
    and closes it on shutdown. The client is yielded in a dict so tool
    functions can retrieve it via ``get_client(ctx)``.

    Args:
        server: The FastMCP server instance (unused but required by
            the lifespan protocol).

    Yields:
        Dict containing the ``"client"`` key with the active client.

    Raises:
        RuntimeError: If ``OTX_API_KEY`` is not set (fail-fast).
    """
    client = OTXAsyncClient.from_environment()
    async with client:
        logger.info("OTX MCP server started")
        yield {"client": client}
    logger.info("OTX MCP server stopped")


mcp = FastMCP("OTX", lifespan=otx_lifespan)


@mcp.custom_route("/health", methods=["GET"])
async def health_check(_request: Request) -> JSONResponse:
    """Liveness probe for Docker and orchestrators."""
    return JSONResponse({"status": "ok", "server": "otx-mcp"})


def get_client(ctx: Context) -> OTXAsyncClient:
    """Extract the ``OTXAsyncClient`` from the request context.

    Args:
        ctx: FastMCP context injected into tool functions.

    Returns:
        The active ``OTXAsyncClient`` instance.

    Raises:
        RuntimeError: If the client is not available in the context.
    """
    try:
        client = ctx.request_context.lifespan_context["client"]
    except (AttributeError, KeyError) as exc:
        raise RuntimeError(
            "OTXAsyncClient not found in lifespan context — "
            "is the server running with the correct lifespan?"
        ) from exc
    if not isinstance(client, OTXAsyncClient):
        raise RuntimeError(
            "Expected OTXAsyncClient in lifespan context, "
            f"got {type(client).__name__}"
        )
    return client


# Transport configuration — updated by configure() before mcp.run()
run_kwargs: dict[str, str | int] = {}


def configure(host: str = "127.0.0.1", port: int = 8000) -> None:
    """Configure transport settings for ``mcp.run()``.

    Args:
        host: Bind address (default: ``"127.0.0.1"``).
        port: Listen port (default: ``8000``).
    """
    run_kwargs["host"] = host
    run_kwargs["port"] = port
