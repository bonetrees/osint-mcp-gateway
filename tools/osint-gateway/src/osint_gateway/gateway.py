"""FastMCP gateway — composition hub for OSINT backend servers.

Creates the gateway FastMCP instance, mounts backend proxies with
namespace prefixes, and runs the HealthMonitor in the lifespan.
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastmcp import FastMCP
from fastmcp.server import create_proxy
from fastmcp.server.transforms.search import BM25SearchTransform
from starlette.requests import Request
from starlette.responses import JSONResponse

from .backends import BACKENDS
from .health import HealthMonitor
from .logging_config import setup_logging

logger = setup_logging("osint-gateway.gateway")

_health_interval: int = 60  # Set by configure()


@asynccontextmanager
async def gateway_lifespan(
    server: FastMCP,  # pylint: disable=unused-argument
) -> AsyncIterator[dict]:
    """Start health monitor, yield context, stop on shutdown."""
    monitor = HealthMonitor(interval=_health_interval)
    await monitor.start()
    try:
        yield {"health_monitor": monitor}
    finally:
        await monitor.stop()


gateway = FastMCP(
    "OSINT Gateway",
    lifespan=gateway_lifespan,
    transforms=[
        BM25SearchTransform(
            max_results=8,
            always_visible=["list_backends", "gateway_status"],
        ),
    ],
)


@gateway.custom_route("/health", methods=["GET"])
async def health_check(_request: Request) -> JSONResponse:
    """Liveness probe for Docker and orchestrators."""
    return JSONResponse({"status": "ok", "server": "osint-gateway"})


# Mount backend proxies — create_proxy() is lazy, no connection at mount time
for _key, _config in BACKENDS.items():
    logger.info("Mounting backend: %s → %s", _key, _config["url"])
    gateway.mount(create_proxy(_config["url"]), namespace=_key)


def get_health_monitor(ctx) -> HealthMonitor:
    """Extract HealthMonitor from lifespan context.

    Used by local tools (gateway_status, list_backends) to access
    health state without direct module coupling.
    """
    try:
        monitor = ctx.request_context.lifespan_context["health_monitor"]
    except (AttributeError, KeyError) as exc:
        raise RuntimeError(
            "HealthMonitor not found in lifespan context — "
            "is the gateway running with gateway_lifespan configured?"
        ) from exc
    if not isinstance(monitor, HealthMonitor):
        raise RuntimeError(
            "HealthMonitor not found in lifespan context — "
            f"got {type(monitor).__name__!r} instead"
        )
    return monitor


# Transport configuration — populated by configure(), consumed by __main__.py
run_kwargs: dict[str, str | int] = {}


def configure(
    host: str | None = None,
    port: int | None = None,
    health_interval: int = 60,
) -> None:
    """Set host/port for HTTP transports and health interval for all transports."""
    global _health_interval  # pylint: disable=global-statement
    if host is not None:
        run_kwargs["host"] = host
    if port is not None:
        run_kwargs["port"] = port
    _health_interval = health_interval
