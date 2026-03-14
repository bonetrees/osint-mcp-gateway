"""Integration tests for WHOIS MCP tools.

Tests run via ``fastmcp.Client(mcp)`` in-process — no network, no real
RDAP calls. The ``get_client`` function is patched in every tool module
to return a ``MockWhoisClient`` with ``AsyncMock`` methods.
"""

import whoisit.errors

from tests.conftest import call_tool, call_tool_expect_error


# ── Tool Metadata ────────────────────────────────────────────────────


class TestToolMetadata:
    """Verify tool registration and annotations."""

    async def test_exactly_four_tools_registered(self, tool_client: tuple) -> None:
        client, _ = tool_client
        tools = await client.list_tools()
        tool_names = {t.name for t in tools}
        expected = {"domain", "ip", "asn", "prefix"}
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


# ── whois_domain ─────────────────────────────────────────────────────


class TestDomainTool:
    """Integration tests for whois_domain."""

    async def test_happy_path(self, tool_client: tuple) -> None:
        result = await call_tool(tool_client, "domain", {"domain": "example.com"})
        assert result["domain"] == "example.com"
        assert result["registry"] == "VeriSign, Inc."
        assert result["registrant_name"] == "Example Corp"

    async def test_query_error_404(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.domain.side_effect = whoisit.errors.QueryError(
            "Not found", status_code=404
        )
        error = await call_tool_expect_error(
            tool_client, "domain", {"domain": "notfound.com"}
        )
        assert "not found" in error.lower()

    async def test_query_error_429(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.domain.side_effect = whoisit.errors.QueryError(
            "Rate limited", status_code=429
        )
        error = await call_tool_expect_error(
            tool_client, "domain", {"domain": "ratelimited.com"}
        )
        assert "rate limited" in error.lower()

    async def test_unsupported_error(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.domain.side_effect = whoisit.errors.UnsupportedError("No RDAP for .xyz")
        error = await call_tool_expect_error(
            tool_client, "domain", {"domain": "test.xyz"}
        )
        assert "No RDAP service" in error

    async def test_timeout_error(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.domain.side_effect = TimeoutError("deadline exceeded")
        error = await call_tool_expect_error(
            tool_client, "domain", {"domain": "slow.com"}
        )
        assert "timed out" in error.lower()

    async def test_client_method_called(self, tool_client: tuple) -> None:
        _, mock = tool_client
        await call_tool(tool_client, "domain", {"domain": "test.org"})
        mock.domain.assert_called_once_with("test.org")


# ── whois_ip ─────────────────────────────────────────────────────────


class TestIPTool:
    """Integration tests for whois_ip."""

    async def test_happy_path(self, tool_client: tuple) -> None:
        result = await call_tool(tool_client, "ip", {"ip": "1.1.1.1"})
        assert result["ip"] == "1.1.1.1"
        assert result["rir"] == "apnic"
        assert result["network"] == "1.1.1.0/24"

    async def test_query_error_404(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.ip.side_effect = whoisit.errors.QueryError("Not found", status_code=404)
        error = await call_tool_expect_error(tool_client, "ip", {"ip": "8.8.4.4"})
        assert "not found" in error.lower()

    async def test_query_error_429(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.ip.side_effect = whoisit.errors.QueryError("Rate limited", status_code=429)
        error = await call_tool_expect_error(tool_client, "ip", {"ip": "8.8.8.8"})
        assert "rate limited" in error.lower()

    async def test_unsupported_error(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.ip.side_effect = whoisit.errors.UnsupportedError("No RDAP")
        error = await call_tool_expect_error(tool_client, "ip", {"ip": "4.4.4.4"})
        assert "No RDAP service" in error

    async def test_timeout_error(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.ip.side_effect = TimeoutError("deadline exceeded")
        error = await call_tool_expect_error(tool_client, "ip", {"ip": "9.9.9.9"})
        assert "timed out" in error.lower()

    async def test_client_method_called(self, tool_client: tuple) -> None:
        _, mock = tool_client
        await call_tool(tool_client, "ip", {"ip": "4.4.4.4"})
        mock.ip.assert_called_once_with("4.4.4.4")


# ── whois_asn ────────────────────────────────────────────────────────


class TestASNTool:
    """Integration tests for whois_asn."""

    async def test_happy_path(self, tool_client: tuple) -> None:
        result = await call_tool(tool_client, "asn", {"asn": "AS15169"})
        assert result["asn"] == 15169
        assert result["name"] == "GOOGLE"
        assert result["rir"] == "arin"

    async def test_numeric_input(self, tool_client: tuple) -> None:
        result = await call_tool(tool_client, "asn", {"asn": "15169"})
        assert result["asn"] == 15169

    async def test_query_error_404(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.asn.side_effect = whoisit.errors.QueryError("Not found", status_code=404)
        error = await call_tool_expect_error(tool_client, "asn", {"asn": "AS99999"})
        assert "not found" in error.lower()

    async def test_query_error_429(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.asn.side_effect = whoisit.errors.QueryError(
            "Rate limited", status_code=429
        )
        error = await call_tool_expect_error(tool_client, "asn", {"asn": "AS15169"})
        assert "rate limited" in error.lower()

    async def test_unsupported_error(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.asn.side_effect = whoisit.errors.UnsupportedError("No RDAP")
        error = await call_tool_expect_error(tool_client, "asn", {"asn": "AS12345"})
        assert "No RDAP service" in error

    async def test_timeout_error(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.asn.side_effect = TimeoutError("deadline exceeded")
        error = await call_tool_expect_error(tool_client, "asn", {"asn": "AS15169"})
        assert "timed out" in error.lower()

    async def test_client_method_called(self, tool_client: tuple) -> None:
        _, mock = tool_client
        await call_tool(tool_client, "asn", {"asn": "15169"})
        # ASNStr validates to int
        mock.asn.assert_called_once_with(15169)


# ── whois_prefix ─────────────────────────────────────────────────────


class TestPrefixTool:
    """Integration tests for whois_prefix."""

    async def test_happy_path(self, tool_client: tuple) -> None:
        result = await call_tool(tool_client, "prefix", {"prefix": "1.1.1.0/24"})
        assert result["prefix"] == "1.1.1.0/24"
        assert result["rir"] == "apnic"
        assert result["announced"] is True
        assert result["announcing_asns"] == [13335]
        assert result["routing_error"] is None

    async def test_rdap_failure_raises_tool_error(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.prefix_registration.side_effect = whoisit.errors.QueryError(
            "Not found", status_code=404
        )
        error = await call_tool_expect_error(
            tool_client, "prefix", {"prefix": "192.0.2.0/24"}
        )
        assert "not found" in error.lower()

    async def test_rdap_unsupported_error(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.prefix_registration.side_effect = whoisit.errors.UnsupportedError(
            "No RDAP"
        )
        error = await call_tool_expect_error(
            tool_client, "prefix", {"prefix": "10.0.0.0/8"}
        )
        assert "No RDAP service" in error

    async def test_rdap_timeout_raises_tool_error(self, tool_client: tuple) -> None:
        _, mock = tool_client
        mock.prefix_registration.side_effect = TimeoutError("deadline exceeded")
        error = await call_tool_expect_error(
            tool_client, "prefix", {"prefix": "1.1.1.0/24"}
        )
        assert "timed out" in error.lower()

    async def test_ripestat_failure_returns_partial_data(
        self, tool_client: tuple
    ) -> None:
        """RIPEstat failure is non-fatal — RDAP data still returned."""
        _, mock = tool_client
        mock.prefix_routing.side_effect = TimeoutError("RIPEstat timeout")
        result = await call_tool(tool_client, "prefix", {"prefix": "1.1.1.0/24"})
        assert result["prefix"] == "1.1.1.0/24"
        assert result["rir"] == "apnic"
        assert result["announced"] is None
        assert result["announcing_asns"] is None
        assert result["routing_error"] is not None
        assert "timed out" in result["routing_error"].lower()

    async def test_ripestat_http_error_returns_partial_data(
        self, tool_client: tuple
    ) -> None:
        """RIPEstat HTTP error is non-fatal."""
        import httpx

        _, mock = tool_client
        request = httpx.Request("GET", "https://stat.ripe.net/test")
        response = httpx.Response(500, request=request)
        mock.prefix_routing.side_effect = httpx.HTTPStatusError(
            "Server Error", request=request, response=response
        )
        result = await call_tool(tool_client, "prefix", {"prefix": "1.1.1.0/24"})
        assert result["routing_error"] == "RIPEstat HTTP 500"
        assert result["announced"] is None

    async def test_ripestat_httpx_timeout_returns_partial_data(
        self, tool_client: tuple
    ) -> None:
        """httpx.ReadTimeout (real timeout type) produces friendly message."""
        import httpx

        _, mock = tool_client
        mock.prefix_routing.side_effect = httpx.ReadTimeout(
            "timed out reading response"
        )
        result = await call_tool(tool_client, "prefix", {"prefix": "1.1.1.0/24"})
        assert result["routing_error"] == "RIPEstat request timed out"
        assert result["announced"] is None

    async def test_both_succeed(self, tool_client: tuple) -> None:
        """Both RDAP and RIPEstat succeed — full data returned."""
        result = await call_tool(tool_client, "prefix", {"prefix": "1.1.1.0/24"})
        assert result["prefix"] is not None
        assert result["announced"] is True
        assert result["routing_error"] is None

    async def test_client_methods_called(self, tool_client: tuple) -> None:
        _, mock = tool_client
        await call_tool(tool_client, "prefix", {"prefix": "1.1.1.0/24"})
        mock.prefix_registration.assert_called_once_with("1.1.1.0/24")
        mock.prefix_routing.assert_called_once_with("1.1.1.0/24")
