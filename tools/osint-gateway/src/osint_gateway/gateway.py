"""FastMCP gateway — composition hub for OSINT backend servers.

Creates the gateway FastMCP instance, mounts backend proxies with
namespace prefixes, and runs the HealthMonitor in the lifespan.
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastmcp import FastMCP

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


gateway = FastMCP("OSINT Gateway", lifespan=gateway_lifespan)

# Mount backend proxies — as_proxy() is lazy, no connection at mount time
for _key, _config in BACKENDS.items():
    logger.info("Mounting backend: %s → %s", _key, _config["url"])
    gateway.mount(FastMCP.as_proxy(_config["url"]), prefix=_key)


def get_health_monitor(ctx) -> HealthMonitor:
    """Extract HealthMonitor from lifespan context.

    Used by local tools (gateway_status, list_backends) to access
    health state without direct module coupling.
    """
    try:
        return ctx.request_context.lifespan_context["health_monitor"]
    except (AttributeError, KeyError) as exc:
        raise RuntimeError("Health monitor not available") from exc


# Transport configuration — populated by configure(), consumed by __main__.py
run_kwargs: dict = {}


def configure(
    host: str = "0.0.0.0",
    port: int = 9000,
    health_interval: int = 60,
) -> None:
    """Set host/port/health interval for HTTP transports."""
    global _health_interval  # pylint: disable=global-statement
    run_kwargs["host"] = host
    run_kwargs["port"] = port
    _health_interval = health_interval
