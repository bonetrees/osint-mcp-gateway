"""Integration tests for DNS OSINT MCP tools.

Tests run via ``fastmcp.Client(mcp)`` in-process — no network, no real
DNS queries. The ``get_client`` function is patched in every tool module
to return a ``MockDNSClient`` with ``AsyncMock`` methods.
"""

import importlib
import json
import pkgutil
from unittest.mock import AsyncMock, patch

import pytest_asyncio
from fastmcp import Client

from dns_osint_mcp.client import DNSQueryError
from dns_osint_mcp.server import mcp
from dns_osint_mcp.tools import _curation_helpers  # noqa: F401 — ensure loaded
import dns_osint_mcp.tools as tools_pkg


class MockDNSClient:
    """Mock DNSClient with AsyncMock methods for query and reverse_lookup."""

    def __init__(self) -> None:
        self.query = AsyncMock(return_value=["93.184.216.34"])
        self.reverse_lookup = AsyncMock(
            return_value=("8.8.8.8.in-addr.arpa.", ["dns.google"])
        )


def _get_tool_module_paths() -> list[str]:
    """Discover all tool modules (excluding private ones starting with _)."""
    paths = []
    for module_info in pkgutil.iter_modules(tools_pkg.__path__):
        if not module_info.name.startswith("_"):
            paths.append(f"dns_osint_mcp.tools.{module_info.name}")
    return paths


@pytest_asyncio.fixture()
async def tool_client():
    """Yield a ``fastmcp.Client`` with ``get_client`` patched in all tool modules."""
    mock_client = MockDNSClient()
    module_paths = _get_tool_module_paths()

    patches = []
    for mod_path in module_paths:
        # Ensure the module is imported so the patch target exists
        importlib.import_module(mod_path)
        p = patch(f"{mod_path}.get_client", return_value=mock_client)
        patches.append(p)

    for p in patches:
        p.start()
    try:
        async with Client(mcp) as client:
            yield client, mock_client
    finally:
        for p in patches:
            p.stop()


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
        # FastMCP may raise on validation errors
        return str(exc)
    assert result.is_error, f"Expected error from {name} but got success"
    return result.content[0].text


# ── Tool Metadata ────────────────────────────────────────────────────


class TestToolMetadata:
    """Verify tool registration and annotations."""

    async def test_exactly_seven_tools_registered(self, tool_client: tuple) -> None:
        client, _ = tool_client
        tools = await client.list_tools()
        tool_names = {t.name for t in tools}
        expected = {
            "dns_query",
            "dns_reverse_lookup",
            "dns_query_all",
            "dns_bulk_query",
            "dns_bulk_reverse_lookup",
            "dns_propagation_check",
            "dns_wildcard_check",
        }
        assert tool_names == expected

    async def test_all_tools_readonly(self, tool_client: tuple) -> None:
        client, _ = tool_client
        tools = await client.list_tools()
        for tool in tools:
            assert (
                tool.annotations.readOnlyHint is True
            ), f"{tool.name} should be readOnlyHint=True"

    async def test_all_tools_open_world(self, tool_client: tuple) -> None:
        client, _ = tool_client
        tools = await client.list_tools()
        for tool in tools:
            assert (
                tool.annotations.openWorldHint is True
            ), f"{tool.name} should be openWorldHint=True"


# ── dns_query ────────────────────────────────────────────────────────


class TestDnsQueryTool:
    """Integration tests for dns_query."""

    async def test_happy_path(self, tool_client: tuple) -> None:
        result = await call_tool(
            tool_client,
            "dns_query",
            {"domain": "example.com"},
        )
        assert result["domain"] == "example.com"
        assert result["records"] == ["93.184.216.34"]
        assert result["record_count"] == 1

    async def test_dns_error(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.query.side_effect = DNSQueryError("Connection timed out", "TIMEOUT")
        error_text = await call_tool_expect_error(
            tool_client, "dns_query", {"domain": "example.com"}
        )
        assert "TIMEOUT" in error_text

    async def test_invalid_domain_rejected(self, tool_client: tuple) -> None:
        error_text = await call_tool_expect_error(
            tool_client, "dns_query", {"domain": "not a domain!!!"}
        )
        assert "domain" in error_text.lower() or "validation" in error_text.lower()

    async def test_client_method_called(self, tool_client: tuple) -> None:
        _, mock = tool_client
        await call_tool(
            tool_client, "dns_query", {"domain": "test.org", "record_type": "MX"}
        )
        mock.query.assert_called_once()
        call_args = mock.query.call_args
        assert call_args[0][0] == "test.org"
        assert call_args[0][1] == "MX"


# ── dns_reverse_lookup ───────────────────────────────────────────────


class TestDnsReverseLookupTool:
    """Integration tests for dns_reverse_lookup."""

    async def test_happy_path(self, tool_client: tuple) -> None:
        result = await call_tool(
            tool_client,
            "dns_reverse_lookup",
            {"ip": "8.8.8.8"},
        )
        assert result["ip"] == "8.8.8.8"
        assert result["reverse_domain"] == "8.8.8.8.in-addr.arpa."
        assert result["hostnames"] == ["dns.google"]

    async def test_dns_error(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.reverse_lookup.side_effect = DNSQueryError("No PTR record", "NXDOMAIN")
        error_text = await call_tool_expect_error(
            tool_client, "dns_reverse_lookup", {"ip": "192.0.2.1"}
        )
        assert "NXDOMAIN" in error_text

    async def test_invalid_ip_rejected(self, tool_client: tuple) -> None:
        error_text = await call_tool_expect_error(
            tool_client, "dns_reverse_lookup", {"ip": "999.999.999.999"}
        )
        assert "invalid" in error_text.lower() or "validation" in error_text.lower()

    async def test_client_method_called(self, tool_client: tuple) -> None:
        _, mock = tool_client
        await call_tool(tool_client, "dns_reverse_lookup", {"ip": "1.1.1.1"})
        mock.reverse_lookup.assert_called_once()
        assert mock.reverse_lookup.call_args[0][0] == "1.1.1.1"


# ── dns_query_all ────────────────────────────────────────────────────


class TestDnsQueryAllTool:
    """Integration tests for dns_query_all."""

    async def test_happy_path(self, tool_client: tuple) -> None:
        _, mock = tool_client

        async def query_side_effect(
            domain, record_type, nameserver=None, resolver_type="system", timeout=10.0
        ):
            if record_type == "A":
                return ["93.184.216.34"]
            if record_type == "MX":
                return ["10 mail.example.com"]
            raise DNSQueryError("No records", "NXDOMAIN")

        mock.query.side_effect = query_side_effect
        result = await call_tool(
            tool_client, "dns_query_all", {"domain": "example.com"}
        )
        assert result["domain"] == "example.com"
        assert "A" in result["records"]
        assert "MX" in result["records"]
        assert result["total_records"] >= 2
        assert result["failed_types"] == []

    async def test_all_types_timeout(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.query.side_effect = DNSQueryError("Timed out", "TIMEOUT")
        result = await call_tool(
            tool_client, "dns_query_all", {"domain": "example.com"}
        )
        assert result["records"] == {}
        assert len(result["failed_types"]) == 9

    async def test_client_called_for_all_types(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.query.side_effect = DNSQueryError("No records", "NXDOMAIN")
        await call_tool(tool_client, "dns_query_all", {"domain": "example.com"})
        assert mock.query.call_count == 9


# ── dns_bulk_query ───────────────────────────────────────────────────


class TestDnsBulkQueryTool:
    """Integration tests for dns_bulk_query."""

    async def test_happy_path(self, tool_client: tuple) -> None:
        result = await call_tool(
            tool_client,
            "dns_bulk_query",
            {"domains": ["example.com", "example.org"]},
        )
        assert result["domain_count"] == 2
        assert result["successful_queries"] == 2
        assert result["failed_queries"] == 0

    async def test_empty_list(self, tool_client: tuple) -> None:
        result = await call_tool(tool_client, "dns_bulk_query", {"domains": []})
        assert result["domain_count"] == 0

    async def test_per_item_validation_error(self, tool_client: tuple) -> None:
        result = await call_tool(
            tool_client,
            "dns_bulk_query",
            {"domains": ["example.com", ""]},
        )
        assert result["domain_count"] == 2
        assert result["successful_queries"] == 1
        assert result["failed_queries"] == 1
        errors = [r for r in result["results"] if "error" in r]
        assert errors[0]["error_type"] == "VALIDATION"

    async def test_client_called_per_valid_domain(self, tool_client: tuple) -> None:
        _, mock = tool_client
        await call_tool(
            tool_client,
            "dns_bulk_query",
            {"domains": ["a.com", "b.org", "c.net"]},
        )
        assert mock.query.call_count == 3


# ── dns_bulk_reverse_lookup ──────────────────────────────────────────


class TestDnsBulkReverseLookupTool:
    """Integration tests for dns_bulk_reverse_lookup."""

    async def test_happy_path(self, tool_client: tuple) -> None:
        result = await call_tool(
            tool_client,
            "dns_bulk_reverse_lookup",
            {"ips": ["8.8.8.8", "1.1.1.1"]},
        )
        assert result["ip_count"] == 2
        assert result["successful_queries"] == 2
        assert result["failed_queries"] == 0

    async def test_empty_list(self, tool_client: tuple) -> None:
        result = await call_tool(tool_client, "dns_bulk_reverse_lookup", {"ips": []})
        assert result["ip_count"] == 0

    async def test_per_item_validation_error(self, tool_client: tuple) -> None:
        result = await call_tool(
            tool_client,
            "dns_bulk_reverse_lookup",
            {"ips": ["8.8.8.8", "999.0.0.0"]},
        )
        assert result["ip_count"] == 2
        assert result["successful_queries"] == 1
        assert result["failed_queries"] == 1
        errors = [r for r in result["results"] if "error" in r]
        assert errors[0]["error_type"] == "VALIDATION"

    async def test_client_called_per_valid_ip(self, tool_client: tuple) -> None:
        _, mock = tool_client
        await call_tool(
            tool_client,
            "dns_bulk_reverse_lookup",
            {"ips": ["8.8.8.8", "1.1.1.1"]},
        )
        assert mock.reverse_lookup.call_count == 2


# ── dns_propagation_check ────────────────────────────────────────────


class TestDnsPropagationCheckTool:
    """Integration tests for dns_propagation_check."""

    async def test_consistent_results(self, tool_client: tuple) -> None:
        result = await call_tool(
            tool_client,
            "dns_propagation_check",
            {"domain": "example.com"},
        )
        assert result["domain"] == "example.com"
        assert result["is_consistent"] is True
        assert result["total_resolvers_queried"] == 6

    async def test_custom_resolvers(self, tool_client: tuple) -> None:
        result = await call_tool(
            tool_client,
            "dns_propagation_check",
            {
                "domain": "example.com",
                "resolvers": {"r1": "1.1.1.1", "r2": "8.8.8.8"},
            },
        )
        assert result["total_resolvers_queried"] == 2
        assert "r1" in result["resolver_results"]
        assert "r2" in result["resolver_results"]

    async def test_partial_failure(self, tool_client: tuple) -> None:
        _, mock = tool_client
        call_count = 0

        async def query_side_effect(
            domain, record_type, nameserver=None, resolver_type="system", timeout=10.0
        ):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                raise DNSQueryError("Timed out", "TIMEOUT")
            return ["93.184.216.34"]

        mock.query.side_effect = query_side_effect
        result = await call_tool(
            tool_client,
            "dns_propagation_check",
            {
                "domain": "example.com",
                "resolvers": {"fail": "10.0.0.1", "ok": "8.8.8.8"},
            },
        )
        assert result["successful_queries"] == 1
        assert result["failed_queries"] == 1

    async def test_response_time_stats(self, tool_client: tuple) -> None:
        result = await call_tool(
            tool_client,
            "dns_propagation_check",
            {"domain": "example.com"},
        )
        stats = result["response_time_stats"]
        assert "min_time" in stats
        assert "max_time" in stats
        assert "avg_time" in stats
        assert "median_time" in stats


# ── dns_wildcard_check ───────────────────────────────────────────────


class TestDnsWildcardCheckTool:
    """Integration tests for dns_wildcard_check."""

    async def test_wildcard_detected(self, tool_client: tuple) -> None:
        result = await call_tool(
            tool_client,
            "dns_wildcard_check",
            {"domain": "example.com"},
        )
        assert result["has_wildcard"] is True

    async def test_no_wildcard(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.query.side_effect = DNSQueryError("NXDOMAIN", "NXDOMAIN")
        result = await call_tool(
            tool_client,
            "dns_wildcard_check",
            {"domain": "example.com"},
        )
        assert result["has_wildcard"] is False

    async def test_servfail_treated_as_no_wildcard(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.query.side_effect = DNSQueryError("SERVFAIL", "SERVFAIL")
        result = await call_tool(
            tool_client,
            "dns_wildcard_check",
            {"domain": "example.com"},
        )
        assert result["has_wildcard"] is False

    async def test_cdn_detection(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.query.return_value = ["d1234.cloudfront.net"]
        result = await call_tool(
            tool_client,
            "dns_wildcard_check",
            {"domain": "example.com"},
        )
        assert result["cdn_pattern_detected"] is True
