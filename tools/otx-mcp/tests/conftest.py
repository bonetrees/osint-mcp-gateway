"""Shared pytest fixtures for OTX MCP tool tests.

Provides a ``MockOTXClient`` with AsyncMock methods for all 8 client
operations, and a ``tool_client`` fixture that patches ``get_client``
in every auto-discovered tool module.
"""

import importlib
import json
import pkgutil
from unittest.mock import AsyncMock, patch

import pytest_asyncio
from fastmcp import Client

from otx_mcp.server import mcp
import otx_mcp.tools as tools_pkg


# ---------------------------------------------------------------------------
# MockOTXClient
# ---------------------------------------------------------------------------


class MockOTXClient:
    """Mock OTXAsyncClient with AsyncMock methods for all 8 operations.

    Callers set ``<method>.return_value`` per test.
    """

    def __init__(self) -> None:
        self.get_indicator_details_full = AsyncMock(return_value={})
        self.get_indicator_details_by_section = AsyncMock(return_value={})
        self.get_pulse_details = AsyncMock(return_value={})
        self.get_pulse_indicators = AsyncMock(return_value=[])
        self.search_pulses = AsyncMock(return_value={})
        self.get_subscribed_pulses = AsyncMock(return_value=[])
        self.create_pulse = AsyncMock(return_value={})
        self.get_my_pulses = AsyncMock(return_value=[])
        self.timeout = 60.0


# ---------------------------------------------------------------------------
# Auto-discovery and patching
# ---------------------------------------------------------------------------


def _get_tool_module_paths() -> list[str]:
    """Discover all tool modules (excluding private ones starting with _)."""
    paths = []
    for module_info in pkgutil.iter_modules(tools_pkg.__path__):
        if not module_info.name.startswith("_"):
            paths.append(f"otx_mcp.tools.{module_info.name}")
    return paths


@pytest_asyncio.fixture()
async def tool_client():
    """Yield a ``(fastmcp.Client, MockOTXClient)`` with ``get_client``
    patched in every auto-discovered tool module."""
    mock_client = MockOTXClient()
    module_paths = _get_tool_module_paths()

    patches = []
    for mod_path in module_paths:
        importlib.import_module(mod_path)
        p = patch(f"{mod_path}.get_client", return_value=mock_client)
        patches.append(p)

    started: list = []
    try:
        for p in patches:
            p.start()
            started.append(p)
        # Patch OTX_API_KEY so the lifespan's from_environment() succeeds,
        # and patch the OTXv2 constructor so no real SDK instance is created.
        with (
            patch.dict("os.environ", {"OTX_API_KEY": "test-key-for-fixture"}),
            patch("otx_mcp.client.OTXv2"),
        ):
            async with Client(mcp) as client:
                yield client, mock_client
    finally:
        for p in started:
            p.stop()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


async def call_tool(tool_client_pair: tuple, name: str, args: dict) -> dict:
    """Call a tool and return the parsed JSON content."""
    client, _ = tool_client_pair
    result = await client.call_tool(name, args)
    assert not result.is_error, f"Tool {name} returned error: {result.content}"
    return json.loads(result.content[0].text)


async def call_tool_expect_error(tool_client_pair: tuple, name: str, args: dict) -> str:
    """Call a tool expecting an error and return the error text."""
    client, _ = tool_client_pair
    try:
        result = await client.call_tool(name, args)
    except Exception as exc:  # noqa: BLE001
        return str(exc)
    assert result.is_error, f"Expected error from {name} but got success"
    return result.content[0].text
