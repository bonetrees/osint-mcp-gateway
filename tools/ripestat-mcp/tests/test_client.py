"""Tests for RIPEStatClient — async HTTP client for the RIPEstat Data API.

Mock strategy per CLAUDE.md:
- httpx.MockTransport returning pre-built JSON envelopes
- Cover: ok response, error envelope, HTTP 500, timeout
"""

import httpx
import pytest

from ripestat_mcp.client import RIPEStatClient, RIPEStatAPIError


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_transport(
    response_data: dict | None = None,
    status: str = "ok",
    status_code: int = 200,
    http_status: int = 200,
) -> httpx.MockTransport:
    """Create an httpx.MockTransport returning a RIPEstat JSON envelope."""

    def handler(request: httpx.Request) -> httpx.Response:
        envelope = {
            "status": status,
            "status_code": status_code,
            "data": response_data or {},
        }
        return httpx.Response(
            status_code=http_status,
            json=envelope,
            request=request,
        )

    return httpx.MockTransport(handler)


def _timeout_transport() -> httpx.MockTransport:
    """Create a transport that raises a timeout."""

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.TimeoutException("timed out", request=request)

    return httpx.MockTransport(handler)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestRIPEStatClientFromEnvironment:
    """Tests for from_environment() factory."""

    def test_defaults(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("RIPESTAT_TIMEOUT", raising=False)
        monkeypatch.delenv("RIPESTAT_SOURCEAPP", raising=False)
        client = RIPEStatClient.from_environment()
        assert client.timeout == 30.0

    def test_custom_timeout(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("RIPESTAT_TIMEOUT", "15.0")
        client = RIPEStatClient.from_environment()
        assert client.timeout == 15.0

    def test_invalid_timeout_falls_back_to_default(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("RIPESTAT_TIMEOUT", "not-a-number")
        client = RIPEStatClient.from_environment()
        assert client.timeout == 30.0

    def test_zero_timeout_falls_back_to_default(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("RIPESTAT_TIMEOUT", "0")
        client = RIPEStatClient.from_environment()
        assert client.timeout == 30.0

    def test_negative_timeout_falls_back_to_default(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("RIPESTAT_TIMEOUT", "-5")
        client = RIPEStatClient.from_environment()
        assert client.timeout == 30.0

    def test_custom_sourceapp(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("RIPESTAT_SOURCEAPP", "my-app")
        client = RIPEStatClient.from_environment()
        assert client._sourceapp == "my-app"  # noqa: SLF001


class TestRIPEStatClientQuery:
    """Tests for the query() method."""

    async def test_ok_response(self) -> None:
        """Successful query returns the inner data dict."""
        inner_data = {"resource": "3333", "neighbours": []}
        transport = _make_transport(response_data=inner_data)

        client = RIPEStatClient(timeout=10.0)
        async with httpx.AsyncClient(transport=transport) as http:
            client._http = http  # noqa: SLF001
            result = await client.query("asn-neighbours", {"resource": "3333"})
        assert result == inner_data

    async def test_sourceapp_appended(self) -> None:
        """The sourceapp param is appended to every request."""
        captured_params: dict = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured_params.update(dict(request.url.params))
            envelope = {"status": "ok", "status_code": 200, "data": {}}
            return httpx.Response(200, json=envelope, request=request)

        transport = httpx.MockTransport(handler)
        client = RIPEStatClient(timeout=10.0, sourceapp="test-app")
        async with httpx.AsyncClient(transport=transport) as http:
            client._http = http  # noqa: SLF001
            await client.query("test-endpoint", {"resource": "3333"})
        assert captured_params["sourceapp"] == "test-app"

    async def test_error_envelope_raises(self) -> None:
        """Non-ok status in envelope raises RIPEStatAPIError."""
        transport = _make_transport(
            status="error",
            status_code=400,
        )
        client = RIPEStatClient(timeout=10.0)
        async with httpx.AsyncClient(transport=transport) as http:
            client._http = http  # noqa: SLF001
            with pytest.raises(RIPEStatAPIError, match="status 'error'"):
                await client.query("bad-endpoint", {"resource": "invalid"})

    async def test_http_500_raises(self) -> None:
        """HTTP 500 raises httpx.HTTPStatusError."""

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text="Internal Server Error", request=request)

        transport = httpx.MockTransport(handler)
        client = RIPEStatClient(timeout=10.0)
        async with httpx.AsyncClient(transport=transport) as http:
            client._http = http  # noqa: SLF001
            with pytest.raises(httpx.HTTPStatusError):
                await client.query("failing-endpoint", {"resource": "3333"})

    async def test_timeout_raises(self) -> None:
        """Timeout raises httpx.TimeoutException."""
        transport = _timeout_transport()
        client = RIPEStatClient(timeout=10.0)
        async with httpx.AsyncClient(transport=transport) as http:
            client._http = http  # noqa: SLF001
            with pytest.raises(httpx.TimeoutException):
                await client.query("slow-endpoint", {"resource": "3333"})

    async def test_not_entered_raises(self) -> None:
        """Calling query() without entering context raises RuntimeError."""
        client = RIPEStatClient(timeout=10.0)
        with pytest.raises(RuntimeError, match="not entered"):
            await client.query("test", {"resource": "3333"})


class TestRIPEStatClientContextManager:
    """Tests for async context manager behavior."""

    async def test_enter_exit(self) -> None:
        """Client creates and closes httpx session."""
        client = RIPEStatClient(timeout=10.0)
        assert client._http is None  # noqa: SLF001

        async with client:
            assert client._http is not None  # noqa: SLF001

        assert client._http is None  # noqa: SLF001
