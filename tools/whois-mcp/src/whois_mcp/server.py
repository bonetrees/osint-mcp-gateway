"""FastMCP server instance and lifespan for WHOIS MCP.

This module creates the shared ``FastMCP`` instance that tool modules
import to register ``@mcp.tool()`` decorated functions. The lifespan
creates and manages the ``WhoisClient`` lifecycle.
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastmcp import Context, FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse

from .client import WhoisClient
from .logging_config import setup_logging

logger = setup_logging("whois-mcp.server")


@asynccontextmanager
async def whois_lifespan(
    server: FastMCP,  # pylint: disable=unused-argument
) -> AsyncIterator[dict]:
    """Manage the WhoisClient lifecycle.

    Creates a ``WhoisClient`` from environment variables on startup,
    bootstraps whoisit's IANA routing data, and closes on shutdown.
    The client is yielded in a dict so tool functions can retrieve it
    via ``get_client(ctx)``.

    Sequence: from_environment() → async with client (creates httpx session)
    → await client.bootstrap() (whoisit IANA data) → yield.

    Args:
        server: The FastMCP server instance (unused but required by
            the lifespan protocol).

    Yields:
        Dict containing the ``"client"`` key with the active client.
    """
    client = WhoisClient.from_environment()
    async with client:
        await client.bootstrap()
        logger.info("WHOIS MCP server started")
        yield {"client": client}
    logger.info("WHOIS MCP server stopped")


mcp = FastMCP("WHOIS", lifespan=whois_lifespan)


@mcp.custom_route("/health", methods=["GET"])
async def health_check(_request: Request) -> JSONResponse:
    """Liveness probe for Docker and orchestrators."""
    return JSONResponse({"status": "ok", "server": "whois-mcp"})


def get_client(ctx: Context) -> WhoisClient:
    """Extract the ``WhoisClient`` from the request context.

    Args:
        ctx: FastMCP context injected into tool functions.

    Returns:
        The active ``WhoisClient`` instance.

    Raises:
        RuntimeError: If the client is not available in the context.
    """
    try:
        client = ctx.request_context.lifespan_context["client"]
    except (AttributeError, KeyError) as exc:
        raise RuntimeError(
            "WhoisClient not found in lifespan context — "
            "is the server running with the correct lifespan?"
        ) from exc
    if not isinstance(client, WhoisClient):
        raise RuntimeError(
            f"Expected WhoisClient, got {type(client).__name__}"
        )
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
