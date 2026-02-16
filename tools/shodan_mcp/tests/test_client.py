"""Tests for ShodanAsyncClient and ShodanAPIError.

Uses httpx.MockTransport for deterministic, network-free testing.
"""

import json
from unittest.mock import patch

import httpx
import pytest
import pytest_asyncio

from shodan_mcp.client import ShodanAPIError, ShodanAsyncClient


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _make_transport(handler):
    """Create an httpx.MockTransport from a request handler function."""
    return httpx.MockTransport(handler)


def _json_response(data, status_code=200):
    """Build an httpx.Response with JSON body."""
    return httpx.Response(status_code, json=data)


def _text_response(text, status_code=200):
    """Build an httpx.Response with plain text body."""
    return httpx.Response(status_code, text=text)


def _inject_transport(client: ShodanAsyncClient, handler) -> None:
    """Replace the client's internal httpx client with a mock transport."""
    client._http = httpx.AsyncClient(
        transport=_make_transport(handler),
        base_url="https://api.shodan.io",
    )


# ---------------------------------------------------------------------------
# ShodanAPIError
# ---------------------------------------------------------------------------
class TestShodanAPIError:
    """Tests for ShodanAPIError exception class."""

    def test_message_attribute(self):
        err = ShodanAPIError("something went wrong")
        assert err.message == "something went wrong"
        assert str(err) == "something went wrong"

    def test_status_code_attribute(self):
        err = ShodanAPIError("unauthorized", status_code=401)
        assert err.status_code == 401

    def test_status_code_defaults_to_none(self):
        err = ShodanAPIError("no code")
        assert err.status_code is None

    def test_is_exception(self):
        assert issubclass(ShodanAPIError, Exception)


# ---------------------------------------------------------------------------
# _request()
# ---------------------------------------------------------------------------
class TestRequest:
    """Tests for ShodanAsyncClient._request()."""

    @pytest.mark.asyncio
    async def test_success(self):
        expected = {"ports": [80, 443], "ip_str": "1.2.3.4"}

        def handler(request: httpx.Request):
            assert request.url.params["key"] == "test-key"
            return _json_response(expected)

        client = ShodanAsyncClient(api_key="test-key")
        _inject_transport(client, handler)

        async with client:
            result = await client._request("/test")
        assert result == expected

    @pytest.mark.asyncio
    async def test_extra_params_forwarded(self):
        def handler(request: httpx.Request):
            assert request.url.params["query"] == "apache"
            assert request.url.params["key"] == "test-key"
            return _json_response({"total": 42})

        client = ShodanAsyncClient(api_key="test-key")
        _inject_transport(client, handler)

        async with client:
            result = await client._request("/test", {"query": "apache"})
        assert result["total"] == 42

    @pytest.mark.asyncio
    async def test_401_raises(self):
        def handler(request: httpx.Request):
            return _json_response({"error": "Invalid API key"}, status_code=401)

        client = ShodanAsyncClient(api_key="bad-key")
        _inject_transport(client, handler)

        async with client:
            with pytest.raises(ShodanAPIError, match="Invalid API key or insufficient"):
                await client._request("/test")

    @pytest.mark.asyncio
    async def test_403_raises(self):
        def handler(request: httpx.Request):
            return _json_response({"error": "Access denied"}, status_code=403)

        client = ShodanAsyncClient(api_key="bad-key")
        _inject_transport(client, handler)

        async with client:
            with pytest.raises(ShodanAPIError) as exc_info:
                await client._request("/test")
            assert exc_info.value.status_code == 403

    @pytest.mark.asyncio
    async def test_502_raises(self):
        def handler(request: httpx.Request):
            return _text_response("Bad Gateway", status_code=502)

        client = ShodanAsyncClient(api_key="test-key")
        _inject_transport(client, handler)

        async with client:
            with pytest.raises(ShodanAPIError, match="temporarily unavailable"):
                await client._request("/test")

    @pytest.mark.asyncio
    async def test_unexpected_status_code(self):
        def handler(request: httpx.Request):
            return _text_response("Not Found", status_code=404)

        client = ShodanAsyncClient(api_key="test-key")
        _inject_transport(client, handler)

        async with client:
            with pytest.raises(ShodanAPIError, match="Unexpected HTTP 404"):
                await client._request("/test")

    @pytest.mark.asyncio
    async def test_invalid_json_raises(self):
        def handler(request: httpx.Request):
            return httpx.Response(
                200, content=b"not json", headers={"content-type": "text/plain"}
            )

        client = ShodanAsyncClient(api_key="test-key")
        _inject_transport(client, handler)

        async with client:
            with pytest.raises(ShodanAPIError, match="Invalid JSON"):
                await client._request("/test")

    @pytest.mark.asyncio
    async def test_api_error_in_body(self):
        def handler(request: httpx.Request):
            return _json_response({"error": "No information available for that IP."})

        client = ShodanAsyncClient(api_key="test-key")
        _inject_transport(client, handler)

        async with client:
            with pytest.raises(ShodanAPIError, match="No information available"):
                await client._request("/test")

    @pytest.mark.asyncio
    async def test_connection_error(self):
        def handler(request: httpx.Request):
            raise httpx.ConnectError("Connection refused")

        client = ShodanAsyncClient(api_key="test-key")
        _inject_transport(client, handler)

        async with client:
            with pytest.raises(ShodanAPIError, match="Connection error"):
                await client._request("/test")


# ---------------------------------------------------------------------------
# Endpoint methods — verify correct paths and params
# ---------------------------------------------------------------------------
class TestHost:
    """Tests for ShodanAsyncClient.host()."""

    @pytest.mark.asyncio
    async def test_correct_endpoint(self):
        def handler(request: httpx.Request):
            assert request.url.path == "/shodan/host/8.8.8.8"
            return _json_response({"ip_str": "8.8.8.8", "ports": [53, 443]})

        client = ShodanAsyncClient(api_key="test-key")
        _inject_transport(client, handler)

        async with client:
            result = await client.host("8.8.8.8")
        assert result["ip_str"] == "8.8.8.8"

    @pytest.mark.asyncio
    async def test_history_and_minify_params(self):
        def handler(request: httpx.Request):
            assert "history" in request.url.params
            assert "minify" in request.url.params
            return _json_response({"ip_str": "1.1.1.1", "ports": []})

        client = ShodanAsyncClient(api_key="test-key")
        _inject_transport(client, handler)

        async with client:
            await client.host("1.1.1.1", history=True, minify=True)

    @pytest.mark.asyncio
    async def test_no_optional_params_by_default(self):
        def handler(request: httpx.Request):
            assert "history" not in request.url.params
            assert "minify" not in request.url.params
            return _json_response({"ip_str": "1.1.1.1", "ports": []})

        client = ShodanAsyncClient(api_key="test-key")
        _inject_transport(client, handler)

        async with client:
            await client.host("1.1.1.1")


class TestSearch:
    """Tests for ShodanAsyncClient.search()."""

    @pytest.mark.asyncio
    async def test_correct_endpoint_and_params(self):
        def handler(request: httpx.Request):
            assert request.url.path == "/shodan/host/search"
            assert request.url.params["query"] == "apache"
            assert request.url.params["minify"] == "True"
            return _json_response({"matches": [], "total": 0})

        client = ShodanAsyncClient(api_key="test-key")
        _inject_transport(client, handler)

        async with client:
            result = await client.search("apache")
        assert result["total"] == 0


class TestCount:
    """Tests for ShodanAsyncClient.count()."""

    @pytest.mark.asyncio
    async def test_correct_endpoint_and_params(self):
        def handler(request: httpx.Request):
            assert request.url.path == "/shodan/host/count"
            assert request.url.params["query"] == "nginx"
            return _json_response({"total": 12345})

        client = ShodanAsyncClient(api_key="test-key")
        _inject_transport(client, handler)

        async with client:
            result = await client.count("nginx")
        assert result["total"] == 12345


class TestInfo:
    """Tests for ShodanAsyncClient.info()."""

    @pytest.mark.asyncio
    async def test_correct_endpoint(self):
        expected = {"query_credits": 100, "scan_credits": 50, "plan": "dev"}

        def handler(request: httpx.Request):
            assert request.url.path == "/api-info"
            return _json_response(expected)

        client = ShodanAsyncClient(api_key="test-key")
        _inject_transport(client, handler)

        async with client:
            result = await client.info()
        assert result == expected


# ---------------------------------------------------------------------------
# from_environment()
# ---------------------------------------------------------------------------
class TestFromEnvironment:
    """Tests for ShodanAsyncClient.from_environment()."""

    def test_missing_key_raises(self):
        with patch(
            "shodan_mcp.client.config",
            side_effect=__import__("decouple").UndefinedValueError("SHODAN_API_KEY"),
        ):
            with pytest.raises(ShodanAPIError, match="SHODAN_API_KEY"):
                ShodanAsyncClient.from_environment()

    def test_valid_key_returns_client(self):
        with patch("shodan_mcp.client.config", return_value="test-api-key"):
            client = ShodanAsyncClient.from_environment()
            assert isinstance(client, ShodanAsyncClient)


# ---------------------------------------------------------------------------
# Context manager lifecycle
# ---------------------------------------------------------------------------
class TestContextManager:
    """Tests for async context manager behavior."""

    @pytest.mark.asyncio
    async def test_aclose_called_on_exit(self):
        client = ShodanAsyncClient(api_key="test-key")
        async with client:
            assert not client._http.is_closed
        assert client._http.is_closed
