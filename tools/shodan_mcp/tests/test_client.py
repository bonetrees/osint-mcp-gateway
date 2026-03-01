"""Tests for ShodanAsyncClient and ShodanAPIError.

Uses httpx.MockTransport for deterministic, network-free testing.
"""

import os
from unittest.mock import patch

import httpx
import pytest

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


def _make_client(handler, *, api_key="test-key") -> ShodanAsyncClient:
    """Create a ShodanAsyncClient with a mock transport for testing."""
    return ShodanAsyncClient(
        api_key=api_key,
        _transport=_make_transport(handler),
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

    async def test_success(self):
        expected = {"ports": [80, 443], "ip_str": "1.2.3.4"}

        def handler(request: httpx.Request):
            assert request.url.params["key"] == "test-key"
            return _json_response(expected)

        client = _make_client(handler)
        async with client:
            result = await client._request("/test")
        assert result == expected

    async def test_extra_params_forwarded(self):
        def handler(request: httpx.Request):
            assert request.url.params["query"] == "apache"
            assert request.url.params["key"] == "test-key"
            return _json_response({"total": 42})

        client = _make_client(handler)
        async with client:
            result = await client._request("/test", {"query": "apache"})
        assert result["total"] == 42

    async def test_401_raises(self):
        def handler(request: httpx.Request):
            return _json_response({"error": "Invalid API key"}, status_code=401)

        client = _make_client(handler, api_key="bad-key")
        async with client:
            with pytest.raises(ShodanAPIError, match="Invalid API key or insufficient"):
                await client._request("/test")

    async def test_403_raises(self):
        def handler(request: httpx.Request):
            return _json_response({"error": "Access denied"}, status_code=403)

        client = _make_client(handler, api_key="bad-key")
        async with client:
            with pytest.raises(ShodanAPIError) as exc_info:
                await client._request("/test")
            assert exc_info.value.status_code == 403

    async def test_502_raises(self):
        def handler(request: httpx.Request):
            return _text_response("Bad Gateway", status_code=502)

        client = _make_client(handler)
        async with client:
            with pytest.raises(ShodanAPIError, match="temporarily unavailable"):
                await client._request("/test")

    async def test_unexpected_status_code(self):
        def handler(request: httpx.Request):
            return _text_response("Not Found", status_code=404)

        client = _make_client(handler)
        async with client:
            with pytest.raises(ShodanAPIError, match="Unexpected HTTP 404"):
                await client._request("/test")

    async def test_invalid_json_raises(self):
        def handler(request: httpx.Request):
            return httpx.Response(
                200, content=b"not json", headers={"content-type": "text/plain"}
            )

        client = _make_client(handler)
        async with client:
            with pytest.raises(ShodanAPIError, match="Invalid JSON"):
                await client._request("/test")

    async def test_api_error_in_body(self):
        def handler(request: httpx.Request):
            return _json_response({"error": "No information available for that IP."})

        client = _make_client(handler)
        async with client:
            with pytest.raises(ShodanAPIError, match="No information available"):
                await client._request("/test")

    async def test_connection_error(self):
        def handler(request: httpx.Request):
            raise httpx.ConnectError("Connection refused")

        client = _make_client(handler)
        async with client:
            with pytest.raises(
                ShodanAPIError, match="Connection error while communicating"
            ):
                await client._request("/test")

    async def test_missing_api_key_raises(self):
        def handler(request: httpx.Request):
            return _json_response({})

        client = _make_client(handler, api_key=None)
        async with client:
            with pytest.raises(ShodanAPIError, match="SHODAN_API_KEY"):
                await client._request("/test")


# ---------------------------------------------------------------------------
# Endpoint methods — verify correct paths and params
# ---------------------------------------------------------------------------
class TestHost:
    """Tests for ShodanAsyncClient.host()."""

    async def test_correct_endpoint(self):
        def handler(request: httpx.Request):
            assert request.url.path == "/shodan/host/8.8.8.8"
            return _json_response({"ip_str": "8.8.8.8", "ports": [53, 443]})

        client = _make_client(handler)
        async with client:
            result = await client.host("8.8.8.8")
        assert result["ip_str"] == "8.8.8.8"

    async def test_history_and_minify_params(self):
        def handler(request: httpx.Request):
            assert "history" in request.url.params
            assert "minify" in request.url.params
            return _json_response({"ip_str": "1.1.1.1", "ports": []})

        client = _make_client(handler)
        async with client:
            await client.host("1.1.1.1", history=True, minify=True)

    async def test_no_optional_params_by_default(self):
        def handler(request: httpx.Request):
            assert "history" not in request.url.params
            assert "minify" not in request.url.params
            return _json_response({"ip_str": "1.1.1.1", "ports": []})

        client = _make_client(handler)
        async with client:
            await client.host("1.1.1.1")


class TestSearch:
    """Tests for ShodanAsyncClient.search()."""

    async def test_correct_endpoint_and_params(self):
        def handler(request: httpx.Request):
            assert request.url.path == "/shodan/host/search"
            assert request.url.params["query"] == "apache"
            assert request.url.params["minify"] == "true"
            return _json_response({"matches": [], "total": 0})

        client = _make_client(handler)
        async with client:
            result = await client.search("apache")
        assert result["total"] == 0


class TestCount:
    """Tests for ShodanAsyncClient.count()."""

    async def test_correct_endpoint_and_params(self):
        def handler(request: httpx.Request):
            assert request.url.path == "/shodan/host/count"
            assert request.url.params["query"] == "nginx"
            return _json_response({"total": 12345})

        client = _make_client(handler)
        async with client:
            result = await client.count("nginx")
        assert result["total"] == 12345


class TestInfo:
    """Tests for ShodanAsyncClient.info()."""

    async def test_correct_endpoint(self):
        expected = {"query_credits": 100, "scan_credits": 50, "plan": "dev"}

        def handler(request: httpx.Request):
            assert request.url.path == "/api-info"
            return _json_response(expected)

        client = _make_client(handler)
        async with client:
            result = await client.info()
        assert result == expected


# ---------------------------------------------------------------------------
# from_environment()
# ---------------------------------------------------------------------------
class TestFromEnvironment:
    """Tests for ShodanAsyncClient.from_environment()."""

    def test_missing_key_returns_client_with_none_key(self):
        with patch.dict(os.environ, {}, clear=True):
            client = ShodanAsyncClient.from_environment()
            assert isinstance(client, ShodanAsyncClient)
            assert client._api_key is None

    def test_empty_key_returns_client_with_none_key(self):
        with patch.dict(os.environ, {"SHODAN_API_KEY": ""}, clear=True):
            client = ShodanAsyncClient.from_environment()
            assert isinstance(client, ShodanAsyncClient)
            assert client._api_key is None

    def test_whitespace_key_returns_client_with_none_key(self):
        with patch.dict(os.environ, {"SHODAN_API_KEY": "  "}, clear=True):
            client = ShodanAsyncClient.from_environment()
            assert isinstance(client, ShodanAsyncClient)
            assert client._api_key is None

    def test_valid_key_returns_client(self):
        with patch.dict(os.environ, {"SHODAN_API_KEY": "test-api-key"}, clear=True):
            client = ShodanAsyncClient.from_environment()
            assert isinstance(client, ShodanAsyncClient)
            assert client._api_key == "test-api-key"


# ---------------------------------------------------------------------------
# Context manager lifecycle
# ---------------------------------------------------------------------------
class TestContextManager:
    """Tests for async context manager behavior."""

    async def test_aclose_called_on_exit(self):
        client = ShodanAsyncClient(api_key="test-key")
        async with client:
            assert not client._http.is_closed
        assert client._http.is_closed
