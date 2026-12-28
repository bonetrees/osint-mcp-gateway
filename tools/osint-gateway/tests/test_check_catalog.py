"""Tests for scripts/check_catalog.py.

Uses in-process gateways with mock backends, so no network is needed.
"""

import importlib.util
import pathlib

import pytest
from fastmcp import Client, FastMCP
from fastmcp.server.transforms.search import BM25SearchTransform

from osint_gateway.backends import BACKENDS

_SCRIPT = pathlib.Path(__file__).parents[1] / "scripts" / "check_catalog.py"
_spec = importlib.util.spec_from_file_location("check_catalog", _SCRIPT)
check_catalog = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_catalog)

EXPECTED = check_catalog.EXPECTED_TOOLS


def _build_gateway(catalog: dict[str, tuple[str, ...]]) -> FastMCP:
    """Build a BM25 gateway that serves exactly the given tools."""
    gateway = FastMCP("Test Gateway", transforms=[BM25SearchTransform(max_results=8)])
    for namespace, tools in catalog.items():
        backend = FastMCP(namespace)
        for tool in tools:

            async def _stub() -> str:
                return "ok"

            backend.tool(_stub, name=tool, description=f"Mock {tool}")
        gateway.mount(backend, namespace=namespace)
    return gateway


def test_expected_tools_match_backend_counts() -> None:
    """The name list and tool_count in backends.py must not drift apart."""
    assert {key: len(tools) for key, tools in EXPECTED.items()} == {
        key: config["tool_count"] for key, config in BACKENDS.items()
    }


async def test_full_catalog_has_nothing_missing() -> None:
    """Every expected tool is findable when every backend contributes."""
    async with Client(_build_gateway(EXPECTED)) as client:
        assert await check_catalog.find_missing(client, EXPECTED) == {}


async def test_reports_a_backend_that_vanished() -> None:
    """A backend that contributes nothing is reported with all its tools."""
    catalog = {key: tools for key, tools in EXPECTED.items() if key != "dns"}
    async with Client(_build_gateway(catalog)) as client:
        missing = await check_catalog.find_missing(client, EXPECTED)
    assert missing == {"dns": [f"dns_{tool}" for tool in EXPECTED["dns"]]}


async def test_reports_a_single_missing_tool() -> None:
    """One missing tool is reported even though its backend is otherwise fine."""
    catalog = {**EXPECTED, "vt": EXPECTED["vt"][1:]}
    async with Client(_build_gateway(catalog)) as client:
        missing = await check_catalog.find_missing(client, EXPECTED)
    assert missing == {"vt": [f"vt_{EXPECTED['vt'][0]}"]}


async def test_empty_catalog_reports_everything() -> None:
    """An empty search result is a failure, not a crash."""
    async with Client(_build_gateway({})) as client:
        missing = await check_catalog.find_missing(client, EXPECTED)
    assert sum(len(tools) for tools in missing.values()) == sum(
        len(tools) for tools in EXPECTED.values()
    )


def test_unreachable_gateway_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """An unreachable gateway exits 2 instead of passing or skipping."""
    monkeypatch.setattr(
        "sys.argv", ["check_catalog", "--url", "http://127.0.0.1:1/mcp"]
    )
    assert check_catalog.main() == 2
