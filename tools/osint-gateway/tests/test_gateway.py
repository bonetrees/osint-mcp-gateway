"""Tests for gateway composition wiring, local tools, and unreachable backends.

Verifies tool namespacing, routing, gateway_status/list_backends responses,
and that unreachable backends are silently excluded from tool listings.
"""

import json
from contextlib import asynccontextmanager
from unittest.mock import patch

import httpx
import pytest_asyncio
from fastmcp import Client, FastMCP
from fastmcp.server.transforms.search import BM25SearchTransform

import osint_gateway.gateway as _gateway_mod
import osint_gateway.tools  # noqa: F401  # side-effect: registers local tools
from osint_gateway.backends import BACKENDS, LOCAL_TOOL_COUNT
from osint_gateway.gateway import gateway


# ── Helpers ──────────────────────────────────────────────────────────


def create_mock_backend(name: str, tool_name: str) -> FastMCP:
    """Minimal FastMCP server with one dummy tool for composition tests."""
    server = FastMCP(name)

    @server.tool(name=tool_name)
    async def dummy_tool() -> dict:
        return {"source": name}

    return server


def _ok_handler(request: httpx.Request) -> httpx.Response:
    """Return 200 for all requests."""
    return httpx.Response(200, json={"status": "ok"})


def _error_handler(request: httpx.Request) -> httpx.Response:
    """Return 500 for all requests."""
    return httpx.Response(500, json={"status": "error"})


def _mixed_handler(request: httpx.Request) -> httpx.Response:
    """Return 500 for shodan, 200 for others."""
    if "shodan" in str(request.url):
        return httpx.Response(500)
    return httpx.Response(200, json={"status": "ok"})


@asynccontextmanager
async def _run_with_monitor(handler):
    """Run gateway with mocked HTTP transport, yield Client.

    Drives the real gateway_lifespan while intercepting all
    httpx.AsyncClient instances with a MockTransport.  Health-check
    URLs are dispatched to *handler*; every other URL gets a fast
    ConnectError so proxy MCP handshakes never hang.  Sets
    health_interval=0 to disable the background health-check loop.
    """
    original_cls = httpx.AsyncClient

    def _health_only_handler(request: httpx.Request) -> httpx.Response:
        if "/health" in str(request.url):
            return handler(request)
        raise httpx.ConnectError("Test mock: backend not available")

    def patched_client(**kwargs):
        kwargs["transport"] = httpx.MockTransport(_health_only_handler)
        return original_cls(**kwargs)

    with (
        patch.object(httpx, "AsyncClient", patched_client),
        patch.object(_gateway_mod, "_health_interval", 0),
    ):
        try:
            async with Client(gateway) as client:
                yield client
        finally:
            # _lifespan_manager cleanup is outside its try/finally,
            # so task cancellation skips it — reset manually.
            #
            # NOTE: these are FastMCP private attributes. The Phase A.0
            # spike (`/Users/sim/repos/test_spike/test_phase_a0.py`)
            # confirmed they still exist on FastMCP 3.x, but the cleaner
            # reset targets it surfaced are `gateway._lifespan_manager`
            # and `gateway._lifespan_lock` — migrate to those if/when a
            # public reset hook lands or a future FastMCP version
            # changes these names.
            gateway._lifespan_result_set = False
            gateway._lifespan_result = None


# ── Fixtures ─────────────────────────────────────────────────────────


@pytest_asyncio.fixture()
async def composition_client():
    """Fresh test gateway with BM25 transform, mock backends, and stub local tools.

    Mirrors the production gateway's setup: BM25SearchTransform with the same
    pinned-tool list, plus stubs for list_backends and gateway_status so
    always_visible has something to pin. Mock backends are mounted directly
    (not via create_proxy) so their tools are reachable in tests without a
    network handshake.
    """
    test_gw = FastMCP(
        "Test Gateway",
        transforms=[
            BM25SearchTransform(
                max_results=8,
                always_visible=["list_backends", "gateway_status"],
            ),
        ],
    )

    @test_gw.tool(name="list_backends")
    async def _stub_list_backends() -> dict:
        return {"stub": "list_backends"}

    @test_gw.tool(name="gateway_status")
    async def _stub_gateway_status() -> dict:
        return {"stub": "gateway_status"}

    test_gw.mount(create_mock_backend("Shodan", "host_lookup"), namespace="shodan")
    test_gw.mount(create_mock_backend("DNS OSINT", "query"), namespace="dns")
    test_gw.mount(create_mock_backend("VirusTotal", "file_report"), namespace="vt")
    async with Client(test_gw) as client:
        yield client


@pytest_asyncio.fixture()
async def gateway_client():
    """Module-level gateway with all-healthy mock monitor."""
    async with _run_with_monitor(_ok_handler) as client:
        yield client


# ── Category A: Composition Tests ────────────────────────────────────


class TestComposition:
    """Verify tool namespacing and call routing under the BM25 transform.

    With BM25 active, namespaced backend tools are hidden from list_tools()
    and discovered via search_tools instead. Calls are routed through the
    call_tool proxy.
    """

    async def test_search_returns_namespaced_names(self, composition_client) -> None:
        # Tools are hidden from list_tools(), so search for them instead.
        result = await composition_client.call_tool(
            "search_tools", {"query": "host lookup query file report"}
        )
        # Use structured_content — result.content is an empty list when there
        # are no hits, so content[0] would raise IndexError.
        results = result.structured_content.get("result", [])
        names = {r["name"] for r in results}
        assert "shodan_host_lookup" in names
        assert "dns_query" in names
        assert "vt_file_report" in names

    async def test_tool_count_matches_backends(self, composition_client) -> None:
        # Under BM25, list_tools() returns the synthetic pair plus pinned
        # local tools — never the namespaced backend tools.
        tools = await composition_client.list_tools()
        names = {t.name for t in tools}
        assert names == {"search_tools", "call_tool", "list_backends", "gateway_status"}

    async def test_call_tool_routes_to_correct_backend(
        self, composition_client
    ) -> None:
        result = await composition_client.call_tool(
            "call_tool",
            {"name": "shodan_host_lookup", "arguments": {}},
        )
        data = json.loads(result.content[0].text)
        assert data["source"] == "Shodan"

    async def test_response_passes_through_intact(self, composition_client) -> None:
        for tool_name, expected_source in [
            ("shodan_host_lookup", "Shodan"),
            ("dns_query", "DNS OSINT"),
            ("vt_file_report", "VirusTotal"),
        ]:
            result = await composition_client.call_tool(
                "call_tool",
                {"name": tool_name, "arguments": {}},
            )
            data = json.loads(result.content[0].text)
            assert data["source"] == expected_source


# ── Category A: Tool Search (BM25) Tests ─────────────────────────────


class TestToolSearch:
    """Verify BM25SearchTransform behavior with mounted backends."""

    async def test_list_tools_returns_synthetic_plus_pinned(
        self, composition_client
    ) -> None:
        tools = await composition_client.list_tools()
        names = {t.name for t in tools}
        assert names == {
            "search_tools",
            "call_tool",
            "list_backends",
            "gateway_status",
        }

    async def test_search_finds_proxied_tools(self, composition_client) -> None:
        result = await composition_client.call_tool(
            "search_tools", {"query": "host lookup"}
        )
        # Use structured_content — result.content is an empty list when there
        # are no hits, so content[0] would raise IndexError.
        results = result.structured_content.get("result", [])
        names = {r["name"] for r in results}
        assert "shodan_host_lookup" in names

    async def test_call_tool_routes_through_proxy(self, composition_client) -> None:
        result = await composition_client.call_tool(
            "call_tool",
            {"name": "shodan_host_lookup", "arguments": {}},
        )
        data = json.loads(result.content[0].text)
        assert data["source"] == "Shodan"

    async def test_direct_call_to_hidden_tool_works(self, composition_client) -> None:
        """Tools hidden from list_tools() are still callable directly.

        Per FastMCP docs, the transform controls discovery, not access.
        Validates Path B — a client which already knows a tool name can
        invoke it without going through the call_tool proxy.
        """
        result = await composition_client.call_tool("shodan_host_lookup", {})
        data = json.loads(result.content[0].text)
        assert data["source"] == "Shodan"


# ── Category B: Gateway Status Tests ────────────────────────────────


class TestGatewayStatus:
    """Verify gateway_status tool responses with various health states."""

    async def test_all_healthy(self, gateway_client) -> None:
        result = await gateway_client.call_tool("gateway_status", {})
        data = json.loads(result.content[0].text)
        assert data["status"] == "healthy"
        assert data["summary"] == "all healthy"

    async def test_response_structure(self, gateway_client) -> None:
        result = await gateway_client.call_tool("gateway_status", {})
        data = json.loads(result.content[0].text)
        assert set(data.keys()) == {"status", "summary", "backends"}
        for key in ("shodan", "dns", "vt", "whois", "ripestat", "otx"):
            backend = data["backends"][key]
            assert set(backend.keys()) == {
                "status",
                "display_name",
                "last_check",
                "last_error",
            }

    async def test_all_down(self) -> None:
        async with _run_with_monitor(_error_handler) as client:
            result = await client.call_tool("gateway_status", {})
            data = json.loads(result.content[0].text)
            assert data["status"] == "all_down"

    async def test_degraded(self) -> None:
        async with _run_with_monitor(_mixed_handler) as client:
            result = await client.call_tool("gateway_status", {})
            data = json.loads(result.content[0].text)
            assert data["status"] == "degraded"


# ── Category B: List Backends Tests ──────────────────────────────────


class TestListBackends:
    """Verify list_backends tool responses."""

    async def test_response_structure(self, gateway_client) -> None:
        result = await gateway_client.call_tool("list_backends", {})
        data = json.loads(result.content[0].text)
        assert set(data.keys()) == {
            "gateway_version",
            "backend_count",
            "total_tools",
            "backends",
        }
        for key in ("shodan", "dns", "vt", "whois", "ripestat", "otx"):
            backend = data["backends"][key]
            assert set(backend.keys()) == {
                "display_name",
                "description",
                "status",
                "tool_count",
            }

    async def test_backend_count(self, gateway_client) -> None:
        result = await gateway_client.call_tool("list_backends", {})
        data = json.loads(result.content[0].text)
        assert data["backend_count"] == 6

    async def test_tool_count_from_config(self, gateway_client) -> None:
        """tool_count comes from BACKENDS, not introspection.

        Counts are pinned in config and updated alongside descriptions when
        a backend ships a new tool. total_tools sums those plus LOCAL_TOOL_COUNT.
        """
        result = await gateway_client.call_tool("list_backends", {})
        data = json.loads(result.content[0].text)
        for key, config in BACKENDS.items():
            assert data["backends"][key]["tool_count"] == config["tool_count"]
        expected_total = (
            sum(b["tool_count"] for b in BACKENDS.values()) + LOCAL_TOOL_COUNT
        )
        assert data["total_tools"] == expected_total


# ── Category B: Unreachable Backend Tests ────────────────────────────


class TestUnreachableProxyBehavior:
    """Verify gateway behavior when proxy backends are unreachable.

    Under BM25 there's no longer a get_tools() introspection path to
    test — the relevant assertions are that BM25 search and
    list_backends still behave correctly when upstream proxies can't
    be reached.
    """

    async def test_unreachable_backends_silently_excluded(self, gateway_client) -> None:
        """Unreachable proxies contribute no tools to list_tools() or search.

        Under BM25, list_tools() returns only synthetic + pinned tools by
        design — so its emptiness of namespaced names is invariant. The
        meaningful assertion now is that search_tools also surfaces no
        proxied tools when the upstream backends can't be reached: the
        BM25 catalog has nothing from those proxies to index.
        """
        tools = await gateway_client.list_tools()
        names = {t.name for t in tools}
        for prefix in ("shodan_", "dns_", "vt_", "whois_", "ripestat_", "otx_"):
            assert not any(n.startswith(prefix) for n in names)

        # Parallel assertion: search returns nothing from the unreachable
        # proxies. BM25 serializes the result list via structured_content;
        # an empty match list yields content=[] with structured_content
        # carrying the empty list.
        search_result = await gateway_client.call_tool(
            "search_tools",
            {"query": "host lookup query file report whois prefix asn pulse"},
        )
        search_hits = search_result.structured_content["result"]
        search_names = {hit["name"] for hit in search_hits}
        for prefix in ("shodan_", "dns_", "vt_", "whois_", "ripestat_", "otx_"):
            assert not any(n.startswith(prefix) for n in search_names)

    async def test_local_tools_always_present(self, gateway_client) -> None:
        tools = await gateway_client.list_tools()
        names = {t.name for t in tools}
        assert "list_backends" in names
        assert "gateway_status" in names

    async def test_list_backends_with_unreachable_shows_correct_status(
        self, gateway_client
    ) -> None:
        """tool_count comes from config regardless of MCP-handshake reachability.

        Post-redesign: tool_count reflects what backends offer when healthy,
        not what's reachable right now. status is the canonical reachability
        signal — and it tracks the health monitor, not the MCP handshake.
        The mock health handler returns 200 in this fixture, so all backends
        report status=up even though the proxy MCP handshake is unreachable.
        Test under a different fixture (e.g. _error_handler) to see status=down.
        """
        result = await gateway_client.call_tool("list_backends", {})
        data = json.loads(result.content[0].text)
        # total_tools comes from config, not introspection — unchanged regardless
        # of which backends respond to the MCP handshake
        expected_total = (
            sum(b["tool_count"] for b in BACKENDS.values()) + LOCAL_TOOL_COUNT
        )
        assert data["total_tools"] == expected_total
        # All 6 backends still listed; status reflects health monitor state
        assert len(data["backends"]) == 6
        for key in ("shodan", "dns", "vt", "whois", "ripestat", "otx"):
            backend = data["backends"][key]
            assert backend["status"] == "up"
            assert "tool_count" in backend
            assert "tools" not in backend  # field removed in v0.2.0
