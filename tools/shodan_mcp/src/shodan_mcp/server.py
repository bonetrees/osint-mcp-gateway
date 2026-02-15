"""Shodan MCP Server — FastMCP instance, client singleton, and transport config.

This module is the shared core imported by tool modules and __main__.py.
Tool modules import ``mcp`` and ``get_client`` to register @mcp.tool()
functions and access the Shodan API.  ``__main__.py`` imports ``mcp``,
``configure``, and ``run_kwargs`` to start the server.

Import order matters for circular-import safety:
  1. __main__.py  imports server  (creates mcp, exposes get_client)
  2. __main__.py  imports tools   (each tool imports mcp + get_client from here)
  3. __main__.py  calls mcp.run()
"""

import threading

from fastmcp import FastMCP

from .client import ShodanClient
from .logging_config import setup_logging

logger = setup_logging("shodan-mcp.server")

# ---------------------------------------------------------------------------
# FastMCP instance — sole tool-registration mechanism for all transports
# ---------------------------------------------------------------------------
mcp = FastMCP("Shodan MCP Server")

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


# ---------------------------------------------------------------------------
# Lazy-initialized ShodanClient singleton
# ---------------------------------------------------------------------------
_client: ShodanClient | None = None
_client_initialized: bool = False
_client_lock: threading.Lock = threading.Lock()


def get_client() -> ShodanClient | None:
    """Return the shared ShodanClient, initializing on first call.

    Thread-safe: a lock guards first initialization so concurrent calls
    (e.g. from asyncio.to_thread workers) cannot create duplicate clients.

    Returns:
        ShodanClient instance, or None if the API key is missing/invalid.
    """
    global _client, _client_initialized  # pylint: disable=global-statement
    if _client_initialized:
        return _client
    with _client_lock:
        if not _client_initialized:
            _client = ShodanClient.from_environment()
            _client_initialized = True
            if _client is None:
                logger.warning(
                    "ShodanClient not available — SHODAN_API_KEY missing or invalid."
                )
    return _client
