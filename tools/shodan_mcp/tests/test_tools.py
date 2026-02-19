"""Integration tests for Shodan MCP tool functions.

Tests the full tool pipeline: FastMCP validation → tool function →
get_client(ctx) → client call → _curate_*() → return dict.

Uses FastMCP's in-memory Client(mcp) pattern with a mock ShodanAsyncClient.
The production mcp instance, lifespan, get_client(), and tool registration
all run untouched — only the HTTP client is replaced.
"""

import json
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from fastmcp import Client

from shodan_mcp.client import ShodanAPIError


# ---------------------------------------------------------------------------
# Mock client
# ---------------------------------------------------------------------------
class MockShodanClient:
    """Test double for ShodanAsyncClient."""

    def __init__(self):
        self.host = AsyncMock()
        self.search = AsyncMock()
        self.count = AsyncMock()
        self.info = AsyncMock()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        pass


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
@pytest.fixture()
def mock_shodan():
    """Create a fresh MockShodanClient instance."""
    return MockShodanClient()


@pytest_asyncio.fixture()
async def tool_client(mock_shodan):
    """Yield (fastmcp_client, mock_shodan) with the mock patched in.

    Patches ShodanAsyncClient.from_environment (for the lifespan) and
    get_client in each tool module (so each test gets a fresh mock).
    The FastMCP mcp instance caches its lifespan result, so patching
    from_environment alone isn't enough for per-test isolation.
    """
    from shodan_mcp.server import mcp  # noqa: E402
    import shodan_mcp.tools  # noqa: F401, E402 — triggers tool registration

    with (
        patch(
            "shodan_mcp.server.ShodanAsyncClient.from_environment",
            return_value=mock_shodan,
        ),
        patch(
            "shodan_mcp.tools.host_lookup.get_client",
            return_value=mock_shodan,
        ),
        patch("shodan_mcp.tools.search.get_client", return_value=mock_shodan),
        patch("shodan_mcp.tools.count.get_client", return_value=mock_shodan),
        patch("shodan_mcp.tools.info.get_client", return_value=mock_shodan),
    ):
        async with Client(mcp) as client:
            yield client, mock_shodan


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
async def call_tool(client: Client, name: str, args: dict | None = None) -> dict:
    """Call an MCP tool and parse the JSON text response."""
    result = await client.call_tool(name, args or {})
    # FastMCP Client.call_tool returns CallToolResult with .content list
    assert len(result.content) > 0
    return json.loads(result.content[0].text)


async def call_tool_expect_error(
    client: Client, name: str, args: dict | None = None
) -> str:
    """Call an MCP tool expecting is_error=True; return the error text."""
    result = await client.call_tool(name, args or {}, raise_on_error=False)
    assert result.is_error
    assert len(result.content) > 0
    return result.content[0].text


# ---------------------------------------------------------------------------
# TestShodanHostLookup
# ---------------------------------------------------------------------------
class TestShodanHostLookup:
    """Tests for shodan_host_lookup tool."""

    @pytest.mark.asyncio
    async def test_happy_path(self, tool_client):
        client, mock = tool_client
        mock.host.return_value = {
            "ip_str": "8.8.8.8",
            "country_name": "United States",
            "city": "Mountain View",
            "org": "Google LLC",
            "isp": "Google LLC",
            "asn": "AS15169",
            "ports": [53, 443],
            "hostnames": ["dns.google"],
            "last_update": "2025-01-01T00:00:00",
            "data": [
                {
                    "port": 53,
                    "transport": "udp",
                    "product": "Google DNS",
                    "version": None,
                    "data": "DNS response",
                }
            ],
        }

        result = await call_tool(client, "shodan_host_lookup", {"ip": "8.8.8.8"})

        assert result["ip"] == "8.8.8.8"
        assert result["country"] == "United States"
        assert result["organization"] == "Google LLC"
        assert result["ports"] == [53, 443]
        assert len(result["services"]) == 1
        assert result["services"][0]["port"] == 53
        # Tool calls: client.host(ip, history=history, minify=minify)
        mock.host.assert_awaited_once_with("8.8.8.8", history=False, minify=False)

    @pytest.mark.asyncio
    async def test_forwards_history_and_minify(self, tool_client):
        client, mock = tool_client
        mock.host.return_value = {
            "ip_str": "1.1.1.1",
            "ports": [],
        }

        await call_tool(
            client,
            "shodan_host_lookup",
            {"ip": "1.1.1.1", "history": True, "minify": True},
        )

        mock.host.assert_awaited_once_with("1.1.1.1", history=True, minify=True)

    @pytest.mark.asyncio
    async def test_api_error_returns_error_response(self, tool_client):
        client, mock = tool_client
        mock.host.side_effect = ShodanAPIError("No information available for that IP.")

        text = await call_tool_expect_error(
            client, "shodan_host_lookup", {"ip": "8.8.8.8"}
        )

        assert "Failed to look up host" in text

    @pytest.mark.asyncio
    async def test_invalid_ip_rejected(self, tool_client):
        client, _ = tool_client

        text = await call_tool_expect_error(
            client, "shodan_host_lookup", {"ip": "not-an-ip"}
        )

        assert "Invalid IPv4 address" in text or "validation" in text.lower()

    @pytest.mark.asyncio
    async def test_missing_ip_rejected(self, tool_client):
        client, _ = tool_client

        text = await call_tool_expect_error(client, "shodan_host_lookup", {})

        # FastMCP rejects missing required param
        assert text  # some error text returned


# ---------------------------------------------------------------------------
# TestShodanSearch
# ---------------------------------------------------------------------------
class TestShodanSearch:
    """Tests for shodan_search tool."""

    @pytest.mark.asyncio
    async def test_happy_path(self, tool_client):
        client, mock = tool_client
        mock.search.return_value = {
            "total": 5000,
            "matches": [
                {
                    "ip_str": "1.2.3.4",
                    "port": 80,
                    "transport": "tcp",
                    "location": {"country_name": "US", "city": "New York"},
                    "org": "Example Corp",
                    "product": "nginx",
                    "version": "1.18.0",
                    "timestamp": "2025-01-01T00:00:00",
                }
            ],
        }

        result = await call_tool(client, "shodan_search", {"query": "nginx"})

        assert result["query"] == "nginx"
        assert result["total_results"] == 5000
        assert result["results_returned"] == 1
        assert result["matches"][0]["ip"] == "1.2.3.4"
        assert result["matches"][0]["service"] == "nginx"

    @pytest.mark.asyncio
    async def test_default_limit(self, tool_client):
        client, mock = tool_client
        mock.search.return_value = {"total": 0, "matches": []}

        await call_tool(client, "shodan_search", {"query": "apache"})

        # Tool calls: client.search(query, limit=limit)
        mock.search.assert_awaited_once_with("apache", limit=10)

    @pytest.mark.asyncio
    async def test_custom_limit_forwarded(self, tool_client):
        client, mock = tool_client
        mock.search.return_value = {"total": 0, "matches": []}

        await call_tool(client, "shodan_search", {"query": "apache", "limit": 50})

        mock.search.assert_awaited_once_with("apache", limit=50)

    @pytest.mark.asyncio
    async def test_api_error_returns_error_response(self, tool_client):
        client, mock = tool_client
        mock.search.side_effect = ShodanAPIError("Access denied")

        text = await call_tool_expect_error(client, "shodan_search", {"query": "test"})

        assert "Failed to search Shodan" in text

    @pytest.mark.asyncio
    async def test_empty_query_rejected(self, tool_client):
        client, _ = tool_client

        text = await call_tool_expect_error(client, "shodan_search", {"query": ""})

        assert "required" in text.lower() or "empty" in text.lower() or text

    @pytest.mark.asyncio
    async def test_limit_clamped_to_max(self, tool_client):
        """Limit > 100 is clamped to 100 by ClampedLimit validator."""
        client, mock = tool_client
        mock.search.return_value = {"total": 0, "matches": []}

        await call_tool(client, "shodan_search", {"query": "test", "limit": 500})

        mock.search.assert_awaited_once_with("test", limit=100)


# ---------------------------------------------------------------------------
# TestShodanCount
# ---------------------------------------------------------------------------
class TestShodanCount:
    """Tests for shodan_count tool."""

    @pytest.mark.asyncio
    async def test_happy_path(self, tool_client):
        client, mock = tool_client
        mock.count.return_value = {
            "total": 12345,
            "facets": {"country": [{"value": "US", "count": 5000}]},
        }

        result = await call_tool(client, "shodan_count", {"query": "apache"})

        assert result["query"] == "apache"
        assert result["total_results"] == 12345
        assert result["facets"]["country"][0]["value"] == "US"
        # Tool calls: client.count(query)
        mock.count.assert_awaited_once_with("apache")

    @pytest.mark.asyncio
    async def test_api_error_returns_error_response(self, tool_client):
        client, mock = tool_client
        mock.count.side_effect = ShodanAPIError("Rate limit exceeded")

        text = await call_tool_expect_error(client, "shodan_count", {"query": "test"})

        assert "Failed to count results" in text

    @pytest.mark.asyncio
    async def test_empty_query_rejected(self, tool_client):
        client, _ = tool_client

        text = await call_tool_expect_error(client, "shodan_count", {"query": ""})

        assert "required" in text.lower() or "empty" in text.lower() or text


# ---------------------------------------------------------------------------
# TestShodanInfo
# ---------------------------------------------------------------------------
class TestShodanInfo:
    """Tests for shodan_info tool."""

    @pytest.mark.asyncio
    async def test_happy_path(self, tool_client):
        client, mock = tool_client
        mock.info.return_value = {
            "query_credits": 100,
            "scan_credits": 50,
            "monitored_ips": 16,
            "plan": "oss",
            "https": True,
            "unlocked": True,
            "unlocked_left": 100,
        }

        result = await call_tool(client, "shodan_info", {})

        assert result["query_credits"] == 100
        assert result["scan_credits"] == 50
        assert result["plan"] == "oss"
        assert result["unlocked"] is True
        mock.info.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_api_error_returns_error_response(self, tool_client):
        client, mock = tool_client
        mock.info.side_effect = ShodanAPIError("Invalid API key")

        text = await call_tool_expect_error(client, "shodan_info", {})

        assert "Failed to retrieve account information" in text
