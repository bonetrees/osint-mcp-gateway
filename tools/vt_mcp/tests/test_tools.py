"""Integration tests for VirusTotal MCP tools.

Tests run via ``fastmcp.Client(mcp)`` in-process — no network, no real
API calls. The ``get_client`` function is patched in every tool module
to return a ``MockVTClient`` with ``AsyncMock`` methods.
"""

import importlib
import pkgutil
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from fastmcp import Client

from vt_mcp.client import VirusTotalAPIError
from vt_mcp.server import mcp
from vt_mcp.tools import _curation_helpers  # noqa: F401 — ensure loaded
import vt_mcp.tools as tools_pkg


class MockVTClient:
    """Mock VirusTotalClient with AsyncMock methods for all 6 endpoints."""

    def __init__(self) -> None:
        self.get_file_report = AsyncMock(
            return_value={
                "type": "file",
                "id": "abc123",
                "attributes": {
                    "sha256": "abc123",
                    "sha1": "def456",
                    "md5": "789abc",
                    "last_analysis_stats": {
                        "malicious": 5,
                        "suspicious": 1,
                        "undetected": 60,
                        "harmless": 0,
                        "timeout": 0,
                    },
                    "last_analysis_results": {},
                    "reputation": -10,
                    "tags": [],
                },
            }
        )
        self.get_url_report = AsyncMock(
            return_value={
                "type": "url",
                "id": "encoded",
                "attributes": {
                    "url": "https://example.com",
                    "last_analysis_stats": {
                        "malicious": 0,
                        "suspicious": 0,
                        "undetected": 60,
                        "harmless": 5,
                        "timeout": 0,
                    },
                    "last_analysis_results": {},
                    "reputation": 0,
                    "categories": {},
                },
            }
        )
        self.get_domain_report = AsyncMock(
            return_value={
                "type": "domain",
                "id": "example.com",
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 0,
                        "suspicious": 0,
                        "undetected": 60,
                        "harmless": 10,
                        "timeout": 0,
                    },
                    "last_analysis_results": {},
                    "reputation": 50,
                    "registrar": "Test Registrar",
                },
            }
        )
        self.get_ip_report = AsyncMock(
            return_value={
                "type": "ip_address",
                "id": "8.8.8.8",
                "attributes": {
                    "as_owner": "GOOGLE",
                    "asn": 15169,
                    "country": "US",
                    "last_analysis_stats": {
                        "malicious": 1,
                        "suspicious": 0,
                        "undetected": 70,
                        "harmless": 5,
                        "timeout": 0,
                    },
                    "last_analysis_results": {},
                    "reputation": 10,
                },
            }
        )
        self.scan_url = AsyncMock(
            return_value={
                "type": "analysis",
                "id": "u-analysis-123",
                "attributes": {"status": "queued"},
            }
        )
        self.search = AsyncMock(
            return_value=[
                {
                    "type": "file",
                    "id": "searchhash",
                    "attributes": {
                        "sha256": "searchhash",
                        "last_analysis_stats": {"malicious": 10},
                        "reputation": -20,
                    },
                }
            ]
        )


def _get_tool_module_paths() -> list[str]:
    """Discover all tool modules (excluding private ones starting with _)."""
    paths = []
    for module_info in pkgutil.iter_modules(tools_pkg.__path__):
        if not module_info.name.startswith("_"):
            paths.append(f"vt_mcp.tools.{module_info.name}")
    return paths


@pytest_asyncio.fixture()
async def tool_client():
    """Yield a ``fastmcp.Client`` with ``get_client`` patched in all tool modules."""
    mock_client = MockVTClient()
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
        # The lifespan reads VT_API_KEY from os.environ and constructs a
        # real vt.Client; provide a dummy key and mock vt.Client so the
        # lifespan succeeds (tools use the mocked get_client, not this).
        with (
            patch.dict("os.environ", {"VT_API_KEY": "test-key-for-fixture"}),
            patch("vt_mcp.client.vt.Client") as mock_vt_cls,
        ):
            mock_vt_instance = AsyncMock()
            mock_vt_cls.return_value = mock_vt_instance
            async with Client(mcp) as client:
                yield client, mock_client
    finally:
        for p in patches:
            p.stop()


async def call_tool(tool_client_pair: tuple, name: str, args: dict) -> dict:
    """Call a tool and return the parsed JSON content."""
    import json

    client, _ = tool_client_pair
    result = await client.call_tool(name, args)
    assert not result.is_error, f"Tool {name} returned error: {result.content}"
    # FastMCP serializes dict return values as JSON TextContent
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

    async def test_exactly_six_tools_registered(self, tool_client: tuple) -> None:
        client, _ = tool_client
        tools = await client.list_tools()
        tool_names = {t.name for t in tools}
        expected = {
            "vt_file_report",
            "vt_url_report",
            "vt_domain_report",
            "vt_ip_report",
            "vt_url_scan",
            "vt_search",
        }
        assert tool_names == expected

    async def test_url_scan_not_readonly(self, tool_client: tuple) -> None:
        client, _ = tool_client
        tools = await client.list_tools()
        scan_tool = next(t for t in tools if t.name == "vt_url_scan")
        assert scan_tool.annotations.readOnlyHint is False

    async def test_readonly_tools(self, tool_client: tuple) -> None:
        client, _ = tool_client
        tools = await client.list_tools()
        readonly_names = {
            "vt_file_report",
            "vt_url_report",
            "vt_domain_report",
            "vt_ip_report",
            "vt_search",
        }
        for tool in tools:
            if tool.name in readonly_names:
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


# ── vt_file_report ──────────────────────────────────────────────────


class TestFileReportTool:
    """Integration tests for vt_file_report."""

    async def test_happy_path(self, tool_client: tuple) -> None:
        result = await call_tool(
            tool_client,
            "vt_file_report",
            {"file_hash": "a" * 64},
        )
        assert result["sha256"] == "abc123"
        assert result["detection_stats"]["malicious"] == 5

    async def test_api_error(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.get_file_report.side_effect = VirusTotalAPIError(
            "NotFoundError", "File not found"
        )
        error_text = await call_tool_expect_error(
            tool_client, "vt_file_report", {"file_hash": "b" * 64}
        )
        assert "File not found" in error_text

    async def test_invalid_hash_rejected(self, tool_client: tuple) -> None:
        error_text = await call_tool_expect_error(
            tool_client, "vt_file_report", {"file_hash": "not-a-hash"}
        )
        assert "Invalid file hash" in error_text or "validation" in error_text.lower()

    async def test_client_method_called(self, tool_client: tuple) -> None:
        _, mock = tool_client
        await call_tool(tool_client, "vt_file_report", {"file_hash": "c" * 64})
        mock.get_file_report.assert_called_once_with("c" * 64)


# ── vt_url_report ───────────────────────────────────────────────────


class TestUrlReportTool:
    """Integration tests for vt_url_report."""

    async def test_happy_path(self, tool_client: tuple) -> None:
        result = await call_tool(
            tool_client,
            "vt_url_report",
            {"url": "https://example.com"},
        )
        assert result["url"] == "https://example.com"
        assert result["detection_stats"]["malicious"] == 0

    async def test_api_error(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.get_url_report.side_effect = VirusTotalAPIError(
            "NotFoundError", "URL not found"
        )
        error_text = await call_tool_expect_error(
            tool_client, "vt_url_report", {"url": "https://notfound.com"}
        )
        assert "URL not found" in error_text

    async def test_invalid_url_rejected(self, tool_client: tuple) -> None:
        error_text = await call_tool_expect_error(
            tool_client, "vt_url_report", {"url": "not-a-url"}
        )
        assert "Invalid URL" in error_text or "validation" in error_text.lower()

    async def test_client_method_called(self, tool_client: tuple) -> None:
        _, mock = tool_client
        await call_tool(tool_client, "vt_url_report", {"url": "https://test.com"})
        mock.get_url_report.assert_called_once_with("https://test.com")


# ── vt_domain_report ────────────────────────────────────────────────


class TestDomainReportTool:
    """Integration tests for vt_domain_report."""

    async def test_happy_path(self, tool_client: tuple) -> None:
        result = await call_tool(
            tool_client,
            "vt_domain_report",
            {"domain": "example.com"},
        )
        assert result["domain"] == "example.com"
        assert result["reputation"] == 50

    async def test_api_error(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.get_domain_report.side_effect = VirusTotalAPIError(
            "NotFoundError", "Domain not found"
        )
        error_text = await call_tool_expect_error(
            tool_client, "vt_domain_report", {"domain": "notfound.com"}
        )
        assert "Domain not found" in error_text

    async def test_invalid_domain_rejected(self, tool_client: tuple) -> None:
        error_text = await call_tool_expect_error(
            tool_client, "vt_domain_report", {"domain": "not a domain!!!"}
        )
        assert "Invalid domain" in error_text or "validation" in error_text.lower()

    async def test_client_method_called(self, tool_client: tuple) -> None:
        _, mock = tool_client
        await call_tool(tool_client, "vt_domain_report", {"domain": "test.org"})
        mock.get_domain_report.assert_called_once_with("test.org")


# ── vt_ip_report ────────────────────────────────────────────────────


class TestIpReportTool:
    """Integration tests for vt_ip_report."""

    async def test_happy_path(self, tool_client: tuple) -> None:
        result = await call_tool(
            tool_client,
            "vt_ip_report",
            {"ip": "8.8.8.8"},
        )
        assert result["ip"] == "8.8.8.8"
        assert result["owner"] == "GOOGLE"

    async def test_api_error(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.get_ip_report.side_effect = VirusTotalAPIError(
            "NotFoundError", "IP not found"
        )
        error_text = await call_tool_expect_error(
            tool_client, "vt_ip_report", {"ip": "1.2.3.4"}
        )
        assert "IP not found" in error_text

    async def test_invalid_ip_rejected(self, tool_client: tuple) -> None:
        error_text = await call_tool_expect_error(
            tool_client, "vt_ip_report", {"ip": "999.999.999.999"}
        )
        assert "Invalid IPv4" in error_text or "validation" in error_text.lower()

    async def test_client_method_called(self, tool_client: tuple) -> None:
        _, mock = tool_client
        await call_tool(tool_client, "vt_ip_report", {"ip": "4.4.4.4"})
        mock.get_ip_report.assert_called_once_with("4.4.4.4")


# ── vt_url_scan ─────────────────────────────────────────────────────


class TestUrlScanTool:
    """Integration tests for vt_url_scan."""

    async def test_happy_path(self, tool_client: tuple) -> None:
        result = await call_tool(
            tool_client,
            "vt_url_scan",
            {"url": "https://example.com"},
        )
        assert result["analysis_id"] == "u-analysis-123"
        assert result["status"] == "queued"
        assert result["url"] == "https://example.com"

    async def test_api_error(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.scan_url.side_effect = VirusTotalAPIError(
            "ForbiddenError", "Scan forbidden"
        )
        error_text = await call_tool_expect_error(
            tool_client, "vt_url_scan", {"url": "https://forbidden.com"}
        )
        assert "Scan forbidden" in error_text

    async def test_invalid_url_rejected(self, tool_client: tuple) -> None:
        error_text = await call_tool_expect_error(
            tool_client, "vt_url_scan", {"url": "ftp://invalid"}
        )
        assert "Invalid URL" in error_text or "validation" in error_text.lower()

    async def test_client_method_called(self, tool_client: tuple) -> None:
        _, mock = tool_client
        await call_tool(tool_client, "vt_url_scan", {"url": "https://scan.me"})
        mock.scan_url.assert_called_once_with("https://scan.me")


# ── vt_search ────────────────────────────────────────────────────────


class TestSearchTool:
    """Integration tests for vt_search."""

    async def test_happy_path(self, tool_client: tuple) -> None:
        result = await call_tool(
            tool_client,
            "vt_search",
            {"query": "type:peexe positives:10+"},
        )
        assert result["total_results"] == 1
        assert result["results"][0]["type"] == "file"

    async def test_api_error(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.search.side_effect = VirusTotalAPIError(
            "ForbiddenError", "Premium feature"
        )
        error_text = await call_tool_expect_error(
            tool_client, "vt_search", {"query": "tag:ransomware"}
        )
        assert "Premium feature" in error_text

    async def test_empty_query_rejected(self, tool_client: tuple) -> None:
        error_text = await call_tool_expect_error(
            tool_client, "vt_search", {"query": "   "}
        )
        assert "empty" in error_text.lower() or "validation" in error_text.lower()

    async def test_client_method_called_with_limit(self, tool_client: tuple) -> None:
        _, mock = tool_client
        await call_tool(tool_client, "vt_search", {"query": "test", "limit": 25})
        mock.search.assert_called_once_with("test", limit=25)
