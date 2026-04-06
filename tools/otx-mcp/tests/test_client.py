"""Tests for OTXAsyncClient.

Mocks the OTXv2 SDK constructor and methods to test async wrapping,
error handling, and indicator type resolution.
"""

import pytest
from unittest.mock import patch, MagicMock

from OTXv2 import InvalidAPIKey, BadRequest, NotFound, RetryError
import requests

from otx_mcp.client import (
    OTXAsyncClient,
    OTXAPIError,
    INDICATOR_TYPE_MAP,
)
from otx_mcp.server import get_client


# ---------------------------------------------------------------------------
# from_environment()
# ---------------------------------------------------------------------------


class TestFromEnvironment:
    """Tests for OTXAsyncClient.from_environment()."""

    def test_valid_key(self) -> None:
        with patch.dict("os.environ", {"OTX_API_KEY": "test-key-123"}):
            client = OTXAsyncClient.from_environment()
            assert client._api_key == "test-key-123"
            assert client._timeout == 60.0

    def test_missing_key(self) -> None:
        with patch.dict("os.environ", {}, clear=True):
            with pytest.raises(RuntimeError, match="OTX_API_KEY"):
                OTXAsyncClient.from_environment()

    def test_empty_key(self) -> None:
        with patch.dict("os.environ", {"OTX_API_KEY": "  "}):
            with pytest.raises(RuntimeError, match="OTX_API_KEY"):
                OTXAsyncClient.from_environment()

    def test_custom_timeout(self) -> None:
        with patch.dict("os.environ", {"OTX_API_KEY": "key", "OTX_TIMEOUT": "30.0"}):
            client = OTXAsyncClient.from_environment()
            assert client._timeout == 30.0

    def test_invalid_timeout_defaults(self) -> None:
        with patch.dict("os.environ", {"OTX_API_KEY": "key", "OTX_TIMEOUT": "invalid"}):
            client = OTXAsyncClient.from_environment()
            assert client._timeout == 60.0

    def test_negative_timeout_defaults(self) -> None:
        with patch.dict("os.environ", {"OTX_API_KEY": "key", "OTX_TIMEOUT": "-5"}):
            client = OTXAsyncClient.from_environment()
            assert client._timeout == 60.0

    def test_zero_timeout_defaults(self) -> None:
        with patch.dict("os.environ", {"OTX_API_KEY": "key", "OTX_TIMEOUT": "0"}):
            client = OTXAsyncClient.from_environment()
            assert client._timeout == 60.0


# ---------------------------------------------------------------------------
# Context manager
# ---------------------------------------------------------------------------


class TestContextManager:
    """Tests for OTXAsyncClient async context manager."""

    @patch("otx_mcp.client.OTXv2")
    async def test_aenter_creates_otx(self, mock_otx_cls: MagicMock) -> None:
        client = OTXAsyncClient(api_key="test-key")
        async with client:
            mock_otx_cls.assert_called_once_with("test-key")
            assert client._otx is not None

    @patch("otx_mcp.client.OTXv2")
    async def test_aexit_closes_session(self, mock_otx_cls: MagicMock) -> None:
        mock_otx = mock_otx_cls.return_value
        mock_session = MagicMock()
        mock_otx.request_session = mock_session

        client = OTXAsyncClient(api_key="test-key")
        async with client:
            pass

        mock_session.close.assert_called_once()
        assert client._otx is None

    @patch("otx_mcp.client.OTXv2")
    async def test_aexit_no_session(self, mock_otx_cls: MagicMock) -> None:
        mock_otx = mock_otx_cls.return_value
        mock_otx.request_session = None

        client = OTXAsyncClient(api_key="test-key")
        async with client:
            pass

        assert client._otx is None

    def test_otx_property_outside_context(self) -> None:
        client = OTXAsyncClient(api_key="test-key")
        with pytest.raises(RuntimeError, match="async with"):
            _ = client.otx


# ---------------------------------------------------------------------------
# _resolve_indicator_type()
# ---------------------------------------------------------------------------


class TestResolveIndicatorType:
    """Tests for indicator type resolution."""

    def test_indicator_type_map_contains_expected_types(self) -> None:
        expected_types = {
            "IPv4",
            "IPv6",
            "domain",
            "hostname",
            "URL",
            "FileHash-MD5",
            "FileHash-SHA1",
            "FileHash-SHA256",
            "CVE",
        }
        assert expected_types.issubset(INDICATOR_TYPE_MAP.keys())

    @pytest.mark.parametrize(
        "type_str",
        [
            "IPv4",
            "IPv6",
            "domain",
            "hostname",
            "URL",
            "FileHash-MD5",
            "FileHash-SHA1",
            "FileHash-SHA256",
            "CVE",
        ],
    )
    def test_valid_types(self, type_str: str) -> None:
        client = OTXAsyncClient(api_key="test-key")
        result = client._resolve_indicator_type(type_str)
        assert result is not None
        assert result.name == type_str

    def test_invalid_type(self) -> None:
        client = OTXAsyncClient(api_key="test-key")
        with pytest.raises(OTXAPIError, match="Unknown indicator type"):
            client._resolve_indicator_type("invalid")

    def test_error_message_lists_valid_types(self) -> None:
        client = OTXAsyncClient(api_key="test-key")
        with pytest.raises(OTXAPIError) as exc_info:
            client._resolve_indicator_type("bad")
        msg = str(exc_info.value)
        assert "IPv4" in msg
        assert "domain" in msg


# ---------------------------------------------------------------------------
# Async method tests
# ---------------------------------------------------------------------------


class TestGetIndicatorDetailsFull:
    """Tests for get_indicator_details_full()."""

    @patch("otx_mcp.client.OTXv2")
    async def test_success(self, mock_otx_cls: MagicMock) -> None:
        expected = {"general": {"key": "value"}}
        mock_otx = mock_otx_cls.return_value
        mock_otx.get_indicator_details_full.return_value = expected

        client = OTXAsyncClient(api_key="test-key")
        async with client:
            result = await client.get_indicator_details_full("IPv4", "8.8.8.8")

        assert result == expected
        args = mock_otx.get_indicator_details_full.call_args
        assert args[0][0].name == "IPv4"  # resolved IndicatorType object
        assert args[0][1] == "8.8.8.8"

    async def test_invalid_indicator_type(self) -> None:
        client = OTXAsyncClient(api_key="test-key")
        client._otx = MagicMock()
        with pytest.raises(OTXAPIError, match="Unknown indicator type"):
            await client.get_indicator_details_full("bad_type", "8.8.8.8")

    @patch("otx_mcp.client.OTXv2")
    async def test_invalid_api_key(self, mock_otx_cls: MagicMock) -> None:
        mock_otx = mock_otx_cls.return_value
        mock_otx.get_indicator_details_full.side_effect = InvalidAPIKey()

        client = OTXAsyncClient(api_key="test-key")
        async with client:
            with pytest.raises(OTXAPIError, match="invalid or expired"):
                await client.get_indicator_details_full("IPv4", "8.8.8.8")

    @patch("otx_mcp.client.OTXv2")
    async def test_bad_request(self, mock_otx_cls: MagicMock) -> None:
        mock_otx = mock_otx_cls.return_value
        mock_otx.get_indicator_details_full.side_effect = BadRequest(
            "invalid indicator"
        )

        client = OTXAsyncClient(api_key="test-key")
        async with client:
            with pytest.raises(OTXAPIError, match="bad request"):
                await client.get_indicator_details_full("IPv4", "bad")

    @patch("otx_mcp.client.OTXv2")
    async def test_not_found(self, mock_otx_cls: MagicMock) -> None:
        mock_otx = mock_otx_cls.return_value
        mock_otx.get_indicator_details_full.side_effect = NotFound()

        client = OTXAsyncClient(api_key="test-key")
        async with client:
            with pytest.raises(OTXAPIError, match="not found"):
                await client.get_indicator_details_full("IPv4", "0.0.0.0")

    @patch("otx_mcp.client.OTXv2")
    async def test_retry_error(self, mock_otx_cls: MagicMock) -> None:
        mock_otx = mock_otx_cls.return_value
        mock_otx.get_indicator_details_full.side_effect = RetryError()

        client = OTXAsyncClient(api_key="test-key")
        async with client:
            with pytest.raises(OTXAPIError, match="unavailable after retries"):
                await client.get_indicator_details_full("IPv4", "8.8.8.8")

    @patch("otx_mcp.client.OTXv2")
    async def test_connection_error(self, mock_otx_cls: MagicMock) -> None:
        mock_otx = mock_otx_cls.return_value
        mock_otx.get_indicator_details_full.side_effect = requests.ConnectionError()

        client = OTXAsyncClient(api_key="test-key")
        async with client:
            with pytest.raises(OTXAPIError, match="Cannot reach OTX API"):
                await client.get_indicator_details_full("IPv4", "8.8.8.8")


class TestGetIndicatorDetailsBySection:
    """Tests for get_indicator_details_by_section()."""

    @patch("otx_mcp.client.OTXv2")
    async def test_success(self, mock_otx_cls: MagicMock) -> None:
        expected = {"pulse_info": {"count": 5}}
        mock_otx = mock_otx_cls.return_value
        mock_otx.get_indicator_details_by_section.return_value = expected

        client = OTXAsyncClient(api_key="test-key")
        async with client:
            result = await client.get_indicator_details_by_section(
                "IPv4", "8.8.8.8", "general"
            )

        assert result == expected

    @patch("otx_mcp.client.OTXv2")
    async def test_invalid_section_raises_otx_error(
        self, mock_otx_cls: MagicMock
    ) -> None:
        mock_otx = mock_otx_cls.return_value
        mock_otx.get_indicator_details_by_section.side_effect = TypeError(
            "Section analysis is not supported for IPv4"
        )

        client = OTXAsyncClient(api_key="test-key")
        async with client:
            with pytest.raises(OTXAPIError, match="Invalid section"):
                await client.get_indicator_details_by_section(
                    "IPv4", "8.8.8.8", "analysis"
                )


class TestGetPulseDetails:
    """Tests for get_pulse_details()."""

    @patch("otx_mcp.client.OTXv2")
    async def test_success(self, mock_otx_cls: MagicMock) -> None:
        expected = {"id": "abc123def456ghi789jkl012", "name": "Test Pulse"}
        mock_otx = mock_otx_cls.return_value
        mock_otx.get_pulse_details.return_value = expected

        client = OTXAsyncClient(api_key="test-key")
        async with client:
            result = await client.get_pulse_details("abc123def456ghi789jkl012")

        assert result == expected

    @patch("otx_mcp.client.OTXv2")
    async def test_not_found(self, mock_otx_cls: MagicMock) -> None:
        mock_otx = mock_otx_cls.return_value
        mock_otx.get_pulse_details.side_effect = NotFound()

        client = OTXAsyncClient(api_key="test-key")
        async with client:
            with pytest.raises(OTXAPIError, match="not found"):
                await client.get_pulse_details("abc123def456ghi789jkl012")


class TestGetPulseIndicators:
    """Tests for get_pulse_indicators()."""

    @patch("otx_mcp.client.OTXv2")
    async def test_success(self, mock_otx_cls: MagicMock) -> None:
        expected = [{"indicator": "8.8.8.8", "type": "IPv4"}]
        mock_otx = mock_otx_cls.return_value
        mock_otx.get_pulse_indicators.return_value = expected

        client = OTXAsyncClient(api_key="test-key")
        async with client:
            result = await client.get_pulse_indicators(
                "abc123def456ghi789jkl012", limit=100
            )

        assert result == expected
        mock_otx.get_pulse_indicators.assert_called_once_with(
            "abc123def456ghi789jkl012", limit=100
        )


class TestSearchPulses:
    """Tests for search_pulses()."""

    @patch("otx_mcp.client.OTXv2")
    async def test_success(self, mock_otx_cls: MagicMock) -> None:
        expected = {
            "results": [{"id": "abc", "name": "Test"}],
            "count": 1,
            "exact_match": None,
        }
        mock_otx = mock_otx_cls.return_value
        mock_otx.search_pulses.return_value = expected

        client = OTXAsyncClient(api_key="test-key")
        async with client:
            result = await client.search_pulses("ransomware", max_results=10)

        assert result == expected
        mock_otx.search_pulses.assert_called_once_with("ransomware", max_results=10)


class TestGetSubscribedPulses:
    """Tests for get_subscribed_pulses()."""

    @patch("otx_mcp.client.OTXv2")
    async def test_success(self, mock_otx_cls: MagicMock) -> None:
        expected = [{"id": "abc", "name": "Feed Pulse"}]
        mock_otx = mock_otx_cls.return_value
        mock_otx.getall.return_value = expected

        client = OTXAsyncClient(api_key="test-key")
        async with client:
            result = await client.get_subscribed_pulses(limit=20)

        assert result == expected
        mock_otx.getall.assert_called_once_with(
            modified_since=None, limit=20, max_page=1
        )

    @patch("otx_mcp.client.OTXv2")
    async def test_with_modified_since(self, mock_otx_cls: MagicMock) -> None:
        mock_otx = mock_otx_cls.return_value
        mock_otx.getall.return_value = []

        client = OTXAsyncClient(api_key="test-key")
        async with client:
            await client.get_subscribed_pulses(
                modified_since="2025-01-15T00:00:00", limit=10
            )

        mock_otx.getall.assert_called_once_with(
            modified_since="2025-01-15T00:00:00", limit=10, max_page=1
        )


class TestCreatePulse:
    """Tests for create_pulse()."""

    @patch("otx_mcp.client.OTXv2")
    async def test_success(self, mock_otx_cls: MagicMock) -> None:
        expected = {"id": "new123", "name": "My Pulse"}
        mock_otx = mock_otx_cls.return_value
        mock_otx.create_pulse.return_value = expected

        client = OTXAsyncClient(api_key="test-key")
        async with client:
            result = await client.create_pulse(
                name="My Pulse",
                indicators=[{"indicator": "8.8.8.8", "type": "IPv4"}],
                tlp="green",
            )

        assert result == expected
        mock_otx.create_pulse.assert_called_once_with(
            name="My Pulse",
            description="",
            indicators=[{"indicator": "8.8.8.8", "type": "IPv4"}],
            tags=[],
            references=[],
            TLP="green",
            public=True,
        )

    @patch("otx_mcp.client.OTXv2")
    async def test_empty_name_raises(self, mock_otx_cls: MagicMock) -> None:
        mock_otx = mock_otx_cls.return_value
        mock_otx.create_pulse.side_effect = ValueError("Name required.")

        client = OTXAsyncClient(api_key="test-key")
        async with client:
            with pytest.raises(OTXAPIError, match="Name required"):
                await client.create_pulse(name="")


class TestGetMyPulses:
    """Tests for get_my_pulses()."""

    @patch("otx_mcp.client.OTXv2")
    async def test_success(self, mock_otx_cls: MagicMock) -> None:
        expected = [{"id": "abc", "name": "My Pulse"}]
        mock_otx = mock_otx_cls.return_value
        mock_otx.get_my_pulses.return_value = expected

        client = OTXAsyncClient(api_key="test-key")
        async with client:
            result = await client.get_my_pulses(max_items=10)

        assert result == expected
        mock_otx.get_my_pulses.assert_called_once_with(max_items=10)


# ---------------------------------------------------------------------------
# Timeout property
# ---------------------------------------------------------------------------


class TestTimeoutProperty:
    """Tests for the timeout property."""

    def test_default_timeout(self) -> None:
        client = OTXAsyncClient(api_key="test-key")
        assert client.timeout == 60.0

    def test_custom_timeout(self) -> None:
        client = OTXAsyncClient(api_key="test-key", timeout=30.0)
        assert client.timeout == 30.0


# ---------------------------------------------------------------------------
# get_client()
# ---------------------------------------------------------------------------


class TestGetClient:
    """Tests for get_client() context extraction."""

    def test_returns_client(self) -> None:
        mock_client = OTXAsyncClient(api_key="test-key")
        ctx = MagicMock()
        ctx.request_context.lifespan_context = {"client": mock_client}
        assert get_client(ctx) is mock_client

    def test_missing_lifespan_context(self) -> None:
        ctx = MagicMock()
        ctx.request_context.lifespan_context = {}
        with pytest.raises(RuntimeError, match="not found in lifespan context"):
            get_client(ctx)

    def test_no_request_context(self) -> None:
        ctx = MagicMock(spec=[])  # no attributes
        with pytest.raises(RuntimeError, match="not found in lifespan context"):
            get_client(ctx)

    def test_wrong_type(self) -> None:
        ctx = MagicMock()
        ctx.request_context.lifespan_context = {"client": "not-a-client"}
        with pytest.raises(RuntimeError, match="Expected OTXAsyncClient"):
            get_client(ctx)
