"""Tests for WhoisClient — async wrapper around whoisit (RDAP) and httpx (RIPEstat).

Mock strategy per CLAUDE.md:
- whoisit calls: mock via unittest.mock.patch("whois_mcp.client.whoisit")
- RIPEstat calls: mock via httpx.MockTransport
"""

from contextlib import contextmanager
from unittest.mock import patch, MagicMock

import httpx
import pytest
import pytest_asyncio
import whoisit.errors

from whois_mcp.client import WhoisClient


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


async def _passthrough_run_sync(fn):
    """Replacement for anyio.to_thread.run_sync that calls fn directly."""
    return fn()


def _fake_fail_after():
    """Create a fake anyio.fail_after that captures the deadline.

    Returns:
        Tuple of (fake_fail_after context manager, dict with "deadline" key
        populated after the context manager is entered).
    """
    captured = {}

    @contextmanager
    def fake(seconds):
        captured["deadline"] = seconds
        yield

    return fake, captured


def _ripestat_transport(
    response_data: dict | None = None,
    status_code: int = 200,
) -> httpx.MockTransport:
    """Create an httpx.MockTransport returning a RIPEstat JSON response."""
    body = (
        response_data
        if response_data is not None
        else {
            "data": {
                "announced": True,
                "asns": [{"asn": 13335, "holder": "CLOUDFLARENET"}],
                "resource": "1.1.1.0/24",
            }
        }
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status_code=status_code,
            json=body,
            request=request,
        )

    return httpx.MockTransport(handler)


@pytest_asyncio.fixture()
async def ripestat_client():
    """Factory fixture: create a WhoisClient with mock RIPEstat transport.

    Tracks all created clients and closes their httpx sessions after the
    test completes, so individual tests don't need manual ``aclose()`` calls.
    """
    clients: list[WhoisClient] = []

    def _make(
        response_data: dict | None = None,
        status_code: int = 200,
        timeout: float = 5,
    ) -> WhoisClient:
        transport = _ripestat_transport(response_data, status_code)
        client = WhoisClient(timeout=timeout)
        client._http = httpx.AsyncClient(transport=transport)
        clients.append(client)
        return client

    yield _make

    for client in clients:
        if client._http is not None:
            await client._http.aclose()


# ---------------------------------------------------------------------------
# from_environment
# ---------------------------------------------------------------------------


class TestFromEnvironment:
    """WhoisClient.from_environment() reads env vars."""

    @patch.dict("os.environ", {}, clear=True)
    def test_default_timeout(self) -> None:
        client = WhoisClient.from_environment()
        assert client._timeout == 10.0

    def test_custom_timeout(self) -> None:
        with patch.dict("os.environ", {"WHOIS_MCP_HTTP_TIMEOUT": "30"}):
            client = WhoisClient.from_environment()
        assert client._timeout == 30.0

    def test_float_timeout(self) -> None:
        with patch.dict("os.environ", {"WHOIS_MCP_HTTP_TIMEOUT": "5.5"}):
            client = WhoisClient.from_environment()
        assert client._timeout == 5.5

    def test_invalid_timeout_raises(self) -> None:
        with patch.dict("os.environ", {"WHOIS_MCP_HTTP_TIMEOUT": "abc"}):
            with pytest.raises(ValueError):
                WhoisClient.from_environment()


# ---------------------------------------------------------------------------
# Async context manager lifecycle
# ---------------------------------------------------------------------------


class TestLifecycle:
    """Async context manager creates and tears down httpx.AsyncClient."""

    async def test_httpx_client_created_on_enter(self) -> None:
        client = WhoisClient(timeout=5)
        assert client._http is None
        async with client:
            assert client._http is not None
            assert isinstance(client._http, httpx.AsyncClient)
        assert client._http is None

    async def test_double_exit_safe(self) -> None:
        client = WhoisClient(timeout=5)
        async with client:
            pass
        # Second exit should not raise
        await client.__aexit__(None, None, None)
        assert client._http is None


# ---------------------------------------------------------------------------
# bootstrap
# ---------------------------------------------------------------------------


class TestBootstrap:
    """bootstrap() calls whoisit.bootstrap(overrides=True) via anyio thread."""

    @patch("whois_mcp.client.whoisit")
    async def test_bootstrap_calls_whoisit(self, mock_whoisit: MagicMock) -> None:
        mock_whoisit.bootstrap = MagicMock()
        client = WhoisClient(timeout=5)
        async with client:
            await client.bootstrap()
        mock_whoisit.bootstrap.assert_called_once_with(overrides=True)

    @patch("whois_mcp.client.anyio")
    @patch("whois_mcp.client.whoisit")
    async def test_bootstrap_timeout_is_3x(
        self, mock_whoisit: MagicMock, mock_anyio: MagicMock
    ) -> None:
        """Bootstrap timeout is 3x the per-query timeout."""
        mock_whoisit.bootstrap = MagicMock()
        fake, captured = _fake_fail_after()
        mock_anyio.fail_after = fake
        mock_anyio.to_thread.run_sync = _passthrough_run_sync

        client = WhoisClient(timeout=7)
        async with client:
            await client.bootstrap()
        assert captured["deadline"] == 21  # 7 * 3

    @patch("whois_mcp.client.whoisit")
    async def test_bootstrap_propagates_errors(self, mock_whoisit: MagicMock) -> None:
        mock_whoisit.bootstrap = MagicMock(
            side_effect=whoisit.errors.BootstrapError("corrupt data")
        )
        client = WhoisClient(timeout=5)
        async with client:
            with pytest.raises(whoisit.errors.BootstrapError, match="corrupt data"):
                await client.bootstrap()


# ---------------------------------------------------------------------------
# domain
# ---------------------------------------------------------------------------


class TestDomain:
    """client.domain() with follow_related fallback."""

    @patch("whois_mcp.client.whoisit")
    async def test_domain_success(self, mock_whoisit: MagicMock) -> None:
        expected = {"name": "example.com", "rir": "verisign"}
        mock_whoisit.domain = MagicMock(return_value=expected)
        client = WhoisClient(timeout=5)
        async with client:
            result = await client.domain("example.com")
        assert result == expected
        mock_whoisit.domain.assert_called_once_with("example.com", follow_related=True)

    @patch("whois_mcp.client.whoisit")
    async def test_domain_fallback_on_parse_error(
        self, mock_whoisit: MagicMock
    ) -> None:
        """Falls back to follow_related=False on first attempt failure."""
        fallback_result = {"name": "example.com", "rir": "verisign"}

        call_count = 0

        def mock_domain(domain, follow_related=True):
            nonlocal call_count
            call_count += 1
            if follow_related:
                raise KeyError("malformed RDAP")
            return fallback_result

        mock_whoisit.domain = MagicMock(side_effect=mock_domain)
        client = WhoisClient(timeout=5)
        async with client:
            result = await client.domain("example.com")
        assert result == fallback_result
        assert call_count == 2

    @patch("whois_mcp.client.whoisit")
    async def test_domain_fallback_on_non_whoisit_exception(
        self, mock_whoisit: MagicMock
    ) -> None:
        """Bare except catches untyped parse errors (TypeError, AttributeError, etc.)."""
        fallback_result = {"name": "example.com", "rir": "verisign"}

        call_count = 0

        def mock_domain(domain, follow_related=True):
            nonlocal call_count
            call_count += 1
            if follow_related:
                raise AttributeError("'NoneType' has no attribute 'get'")
            return fallback_result

        mock_whoisit.domain = MagicMock(side_effect=mock_domain)
        client = WhoisClient(timeout=5)
        async with client:
            result = await client.domain("example.com")
        assert result == fallback_result
        assert call_count == 2

    @patch("whois_mcp.client.whoisit")
    async def test_domain_both_attempts_fail(self, mock_whoisit: MagicMock) -> None:
        """If both attempts fail, the second exception propagates."""
        mock_whoisit.domain = MagicMock(
            side_effect=whoisit.errors.QueryError("RDAP server error", status_code=500)
        )
        client = WhoisClient(timeout=5)
        async with client:
            with pytest.raises(whoisit.errors.QueryError, match="RDAP server error"):
                await client.domain("broken.example")

    @patch("whois_mcp.client.anyio")
    @patch("whois_mcp.client.whoisit")
    async def test_domain_uses_fail_after(
        self, mock_whoisit: MagicMock, mock_anyio: MagicMock
    ) -> None:
        """domain() wraps in fail_after(self._timeout)."""
        fake, captured = _fake_fail_after()
        mock_anyio.fail_after = fake
        mock_anyio.to_thread.run_sync = _passthrough_run_sync
        mock_whoisit.domain = MagicMock(return_value={"name": "example.com"})

        client = WhoisClient(timeout=12)
        async with client:
            await client.domain("example.com")
        assert captured["deadline"] == 12

    @patch("whois_mcp.client.whoisit")
    async def test_domain_unsupported_tld(self, mock_whoisit: MagicMock) -> None:
        mock_whoisit.domain = MagicMock(
            side_effect=whoisit.errors.UnsupportedError("No RDAP service for .xyz")
        )
        client = WhoisClient(timeout=5)
        async with client:
            with pytest.raises(whoisit.errors.UnsupportedError):
                await client.domain("example.xyz")


# ---------------------------------------------------------------------------
# ip
# ---------------------------------------------------------------------------


class TestIP:
    """client.ip() wraps whoisit.ip() with timeout."""

    @patch("whois_mcp.client.whoisit")
    async def test_ip_success(self, mock_whoisit: MagicMock) -> None:
        expected = {"name": "APNIC-LABS", "rir": "apnic", "ip_version": 4}
        mock_whoisit.ip = MagicMock(return_value=expected)
        client = WhoisClient(timeout=5)
        async with client:
            result = await client.ip("1.1.1.1")
        assert result == expected
        mock_whoisit.ip.assert_called_once_with("1.1.1.1")

    @patch("whois_mcp.client.whoisit")
    async def test_ip_not_found(self, mock_whoisit: MagicMock) -> None:
        mock_whoisit.ip = MagicMock(
            side_effect=whoisit.errors.QueryError("Not found", status_code=404)
        )
        client = WhoisClient(timeout=5)
        async with client:
            with pytest.raises(whoisit.errors.QueryError) as exc_info:
                await client.ip("203.0.113.1")
        assert exc_info.value.status_code == 404

    @patch("whois_mcp.client.anyio")
    @patch("whois_mcp.client.whoisit")
    async def test_ip_uses_fail_after(
        self, mock_whoisit: MagicMock, mock_anyio: MagicMock
    ) -> None:
        """ip() wraps in fail_after(self._timeout)."""
        fake, captured = _fake_fail_after()
        mock_anyio.fail_after = fake
        mock_anyio.to_thread.run_sync = _passthrough_run_sync
        mock_whoisit.ip = MagicMock(return_value={"name": "NET"})

        client = WhoisClient(timeout=8)
        async with client:
            await client.ip("1.1.1.1")
        assert captured["deadline"] == 8

    @patch("whois_mcp.client.whoisit")
    async def test_ip_ipv6(self, mock_whoisit: MagicMock) -> None:
        expected = {"name": "CLOUDFLARENET", "rir": "arin", "ip_version": 6}
        mock_whoisit.ip = MagicMock(return_value=expected)
        client = WhoisClient(timeout=5)
        async with client:
            result = await client.ip("2606:4700::1111")
        assert result == expected


# ---------------------------------------------------------------------------
# asn
# ---------------------------------------------------------------------------


class TestASN:
    """client.asn() wraps whoisit.asn() with timeout."""

    @patch("whois_mcp.client.whoisit")
    async def test_asn_success(self, mock_whoisit: MagicMock) -> None:
        expected = {"name": "GOOGLE", "handle": "AS15169", "asn_range": [15169, 15169]}
        mock_whoisit.asn = MagicMock(return_value=expected)
        client = WhoisClient(timeout=5)
        async with client:
            result = await client.asn(15169)
        assert result == expected
        mock_whoisit.asn.assert_called_once_with(15169)

    @patch("whois_mcp.client.whoisit")
    async def test_asn_rate_limited(self, mock_whoisit: MagicMock) -> None:
        mock_whoisit.asn = MagicMock(
            side_effect=whoisit.errors.QueryError("Rate limited", status_code=429)
        )
        client = WhoisClient(timeout=5)
        async with client:
            with pytest.raises(whoisit.errors.QueryError) as exc_info:
                await client.asn(15169)
        assert exc_info.value.status_code == 429

    @patch("whois_mcp.client.anyio")
    @patch("whois_mcp.client.whoisit")
    async def test_asn_uses_fail_after(
        self, mock_whoisit: MagicMock, mock_anyio: MagicMock
    ) -> None:
        """asn() wraps in fail_after(self._timeout)."""
        fake, captured = _fake_fail_after()
        mock_anyio.fail_after = fake
        mock_anyio.to_thread.run_sync = _passthrough_run_sync
        mock_whoisit.asn = MagicMock(return_value={"name": "GOOGLE"})

        client = WhoisClient(timeout=15)
        async with client:
            await client.asn(15169)
        assert captured["deadline"] == 15


# ---------------------------------------------------------------------------
# prefix_registration
# ---------------------------------------------------------------------------


class TestPrefixRegistration:
    """client.prefix_registration() wraps whoisit.ip() for CIDR blocks."""

    @patch("whois_mcp.client.whoisit")
    async def test_prefix_registration_success(self, mock_whoisit: MagicMock) -> None:
        expected = {"name": "APNIC-LABS", "rir": "apnic"}
        mock_whoisit.ip = MagicMock(return_value=expected)
        client = WhoisClient(timeout=5)
        async with client:
            result = await client.prefix_registration("1.1.1.0/24")
        assert result == expected
        mock_whoisit.ip.assert_called_once_with("1.1.1.0/24")

    @patch("whois_mcp.client.anyio")
    @patch("whois_mcp.client.whoisit")
    async def test_prefix_registration_uses_fail_after(
        self, mock_whoisit: MagicMock, mock_anyio: MagicMock
    ) -> None:
        """prefix_registration() wraps in fail_after(self._timeout)."""
        fake, captured = _fake_fail_after()
        mock_anyio.fail_after = fake
        mock_anyio.to_thread.run_sync = _passthrough_run_sync
        mock_whoisit.ip = MagicMock(return_value={"name": "NET"})

        client = WhoisClient(timeout=20)
        async with client:
            await client.prefix_registration("1.1.1.0/24")
        assert captured["deadline"] == 20


# ---------------------------------------------------------------------------
# prefix_routing (RIPEstat via httpx)
# ---------------------------------------------------------------------------


class TestPrefixRouting:
    """client.prefix_routing() queries RIPEstat via httpx."""

    async def test_prefix_routing_success(self, ripestat_client) -> None:
        ripestat_data = {
            "data": {
                "announced": True,
                "asns": [{"asn": 13335, "holder": "CLOUDFLARENET"}],
                "resource": "1.1.1.0/24",
            }
        }
        client = ripestat_client(response_data=ripestat_data)
        result = await client.prefix_routing("1.1.1.0/24")
        assert result["data"]["announced"] is True
        assert result["data"]["asns"][0]["asn"] == 13335

    async def test_prefix_routing_not_announced(self, ripestat_client) -> None:
        ripestat_data = {
            "data": {
                "announced": False,
                "asns": [],
                "resource": "192.0.2.0/24",
            }
        }
        client = ripestat_client(response_data=ripestat_data)
        result = await client.prefix_routing("192.0.2.0/24")
        assert result["data"]["announced"] is False
        assert result["data"]["asns"] == []

    async def test_prefix_routing_http_error(self, ripestat_client) -> None:
        client = ripestat_client(status_code=500)
        with pytest.raises(httpx.HTTPStatusError):
            await client.prefix_routing("1.1.1.0/24")

    async def test_prefix_routing_requires_context(self) -> None:
        """Raises RuntimeError if called without entering async context."""
        client = WhoisClient(timeout=5)
        with pytest.raises(RuntimeError, match="Client not entered"):
            await client.prefix_routing("1.1.1.0/24")

    async def test_prefix_routing_sourceapp_param(self) -> None:
        """Verify sourceapp=whois-mcp is included in requests."""
        captured_url = None

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal captured_url
            captured_url = str(request.url)
            return httpx.Response(
                status_code=200,
                json={
                    "data": {"announced": True, "asns": [], "resource": "1.1.1.0/24"}
                },
                request=request,
            )

        # Custom transport for URL capture (not from fixture)
        transport = httpx.MockTransport(handler)
        client = WhoisClient(timeout=5)
        client._http = httpx.AsyncClient(transport=transport)
        try:
            await client.prefix_routing("1.1.1.0/24")
            assert "sourceapp=whois-mcp" in captured_url
            assert "resource=1.1.1.0" in captured_url
        finally:
            await client._http.aclose()

    async def test_prefix_routing_ipv6(self, ripestat_client) -> None:
        ripestat_data = {
            "data": {
                "announced": True,
                "asns": [{"asn": 13335}],
                "resource": "2606:4700::/32",
            }
        }
        client = ripestat_client(response_data=ripestat_data)
        result = await client.prefix_routing("2606:4700::/32")
        assert result["data"]["announced"] is True
