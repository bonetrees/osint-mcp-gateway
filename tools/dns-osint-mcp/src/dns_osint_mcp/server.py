"""
FastMCP server instance with lifespan-managed DNSClient.

Tools import `mcp` and `get_client` from this module.
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse

from .client import DNSClient
from .logging_config import setup_logging

logger = setup_logging("dns-mcp.server")


@asynccontextmanager
async def dns_lifespan(_server: FastMCP) -> AsyncIterator[dict]:
    """Create and manage DNSClient lifecycle."""
    client = DNSClient.from_environment()
    async with client:
        logger.info("DNS OSINT Server ready")
        yield {"client": client}
    logger.info("DNS OSINT Server shut down")


mcp = FastMCP("DNS OSINT Server", lifespan=dns_lifespan)


@mcp.custom_route("/health", methods=["GET"])
async def health_check(_request: Request) -> JSONResponse:
    """Liveness probe for Docker and orchestrators."""
    return JSONResponse({"status": "ok", "server": "dns-osint-mcp"})


# Transport configuration — mutable via configure()
_transport_config: dict[str, object] = {"host": "127.0.0.1", "port": 8001}


def configure(host: str = "127.0.0.1", port: int = 8001) -> None:
    """Configure host and port for HTTP transports."""
    _transport_config["host"] = host
    _transport_config["port"] = port


def run_kwargs(transport: str) -> dict:
    """Build kwargs for mcp.run() based on transport."""
    if transport == "stdio":
        return {"transport": "stdio"}
    return {
        "transport": transport,
        "host": _transport_config["host"],
        "port": _transport_config["port"],
    }


def get_client(ctx) -> DNSClient:
    """Extract DNSClient from tool context.

    Usage in tools:
        client = get_client(ctx)
    """
    client = ctx.request_context.lifespan_context["client"]
    if not isinstance(client, DNSClient):
        raise RuntimeError(f"Expected DNSClient, got {type(client).__name__}")
    return client
