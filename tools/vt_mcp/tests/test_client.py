"""Tests for VirusTotalClient.

Covers environment loading, async context lifecycle, all 6 API methods,
and error translation from ``vt.APIError`` to ``VirusTotalAPIError``.

All mocking is at the ``vt.Client`` level. Since ``@patch("vt_mcp.client.vt.Client")``
replaces the class reference with a mock, per-test we create ``AsyncMock()`` instances
(without ``spec``) as return values so we don't reapply a spec on top of the patched
class, which would be redundant and leads to ``InvalidSpecError``.
"""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import vt

import vt_mcp
from vt_mcp.client import VirusTotalClient, VirusTotalAPIError


# ---------------------------------------------------------------------------
# Environment tests
# ---------------------------------------------------------------------------


class TestFromEnvironment:
    """Tests for VirusTotalClient.from_environment()."""

    @patch.dict("os.environ", {"VT_API_KEY": "test-api-key-123"})
    def test_valid_key_creates_client(self) -> None:
        client = VirusTotalClient.from_environment()
        assert isinstance(client, VirusTotalClient)

    @patch.dict("os.environ", {}, clear=True)
    def test_missing_key_raises_runtime_error(self) -> None:
        with pytest.raises(RuntimeError, match="VT_API_KEY.*not set or empty"):
            VirusTotalClient.from_environment()

    @patch.dict("os.environ", {"VT_API_KEY": ""})
    def test_empty_key_raises_runtime_error(self) -> None:
        with pytest.raises(RuntimeError, match="VT_API_KEY.*not set or empty"):
            VirusTotalClient.from_environment()

    @patch.dict("os.environ", {"VT_API_KEY": "   "})
    def test_whitespace_only_key_raises_runtime_error(self) -> None:
        with pytest.raises(RuntimeError, match="VT_API_KEY.*not set or empty"):
            VirusTotalClient.from_environment()


# ---------------------------------------------------------------------------
# Lifecycle tests
# ---------------------------------------------------------------------------


class TestLifecycle:
    """Tests for async context manager lifecycle."""

    @patch("vt_mcp.client.vt.Client")
    async def test_client_usable_inside_context(self, mock_vt_cls: MagicMock) -> None:
        mock_instance = AsyncMock()
        mock_vt_cls.return_value = mock_instance

        client = VirusTotalClient(api_key="test-key")
        async with client:
            assert client._vt_client is not None  # noqa: SLF001
            assert client.vt is mock_instance

        mock_vt_cls.assert_called_once_with(
            "test-key", agent=f"virustotal-mcp/{vt_mcp.__version__}"
        )

    @patch("vt_mcp.client.vt.Client")
    async def test_vt_client_none_after_exit(self, mock_vt_cls: MagicMock) -> None:
        mock_instance = AsyncMock()
        mock_vt_cls.return_value = mock_instance

        client = VirusTotalClient(api_key="test-key")
        async with client:
            pass

        assert client._vt_client is None  # noqa: SLF001
        mock_instance.close_async.assert_awaited_once()

    def test_vt_property_outside_context_raises(self) -> None:
        client = VirusTotalClient(api_key="test-key")
        with pytest.raises(RuntimeError, match="async with"):
            _ = client.vt


# ---------------------------------------------------------------------------
# Method tests
# ---------------------------------------------------------------------------


class TestGetFileReport:
    """Tests for get_file_report()."""

    @patch("vt_mcp.client.vt.Client")
    async def test_calls_correct_endpoint(
        self, mock_vt_cls: MagicMock, mock_vt_object: MagicMock
    ) -> None:
        mock_instance = AsyncMock()
        mock_instance.get_object_async.return_value = mock_vt_object
        mock_vt_cls.return_value = mock_instance

        client = VirusTotalClient(api_key="test-key")
        async with client:
            result = await client.get_file_report("abc123")

        mock_instance.get_object_async.assert_awaited_once_with("/files/abc123")
        assert result == mock_vt_object.to_dict()


class TestGetUrlReport:
    """Tests for get_url_report()."""

    @patch("vt_mcp.client.vt.url_id")
    @patch("vt_mcp.client.vt.Client")
    async def test_uses_url_id_encoding(
        self,
        mock_vt_cls: MagicMock,
        mock_url_id: MagicMock,
        mock_vt_object: MagicMock,
    ) -> None:
        mock_url_id.return_value = "encoded-url-id"
        mock_instance = AsyncMock()
        mock_instance.get_object_async.return_value = mock_vt_object
        mock_vt_cls.return_value = mock_instance

        client = VirusTotalClient(api_key="test-key")
        async with client:
            result = await client.get_url_report("https://example.com")

        mock_url_id.assert_called_once_with("https://example.com")
        mock_instance.get_object_async.assert_awaited_once_with("/urls/encoded-url-id")
        assert result == mock_vt_object.to_dict()


class TestGetDomainReport:
    """Tests for get_domain_report()."""

    @patch("vt_mcp.client.vt.Client")
    async def test_calls_correct_endpoint(
        self, mock_vt_cls: MagicMock, mock_vt_object: MagicMock
    ) -> None:
        mock_instance = AsyncMock()
        mock_instance.get_object_async.return_value = mock_vt_object
        mock_vt_cls.return_value = mock_instance

        client = VirusTotalClient(api_key="test-key")
        async with client:
            result = await client.get_domain_report("example.com")

        mock_instance.get_object_async.assert_awaited_once_with(
            "/domains/example.com?relationships=subdomains"
        )
        assert result == mock_vt_object.to_dict()


class TestGetIpReport:
    """Tests for get_ip_report()."""

    @patch("vt_mcp.client.vt.Client")
    async def test_calls_correct_endpoint(
        self, mock_vt_cls: MagicMock, mock_vt_object: MagicMock
    ) -> None:
        mock_instance = AsyncMock()
        mock_instance.get_object_async.return_value = mock_vt_object
        mock_vt_cls.return_value = mock_instance

        client = VirusTotalClient(api_key="test-key")
        async with client:
            result = await client.get_ip_report("8.8.8.8")

        mock_instance.get_object_async.assert_awaited_once_with(
            "/ip_addresses/8.8.8.8?relationships=resolutions"
        )
        assert result == mock_vt_object.to_dict()


class TestScanUrl:
    """Tests for scan_url()."""

    @patch("vt_mcp.client.vt.Client")
    async def test_calls_scan_url_async(
        self, mock_vt_cls: MagicMock, mock_vt_object: MagicMock
    ) -> None:
        mock_instance = AsyncMock()
        mock_instance.scan_url_async.return_value = mock_vt_object
        mock_vt_cls.return_value = mock_instance

        client = VirusTotalClient(api_key="test-key")
        async with client:
            result = await client.scan_url("https://example.com")

        mock_instance.scan_url_async.assert_awaited_once_with("https://example.com")
        assert result == mock_vt_object.to_dict()

    @patch("vt_mcp.client.vt.Client")
    async def test_does_not_use_wait_for_completion(
        self, mock_vt_cls: MagicMock, mock_vt_object: MagicMock
    ) -> None:
        """Verify scan_url does NOT pass wait_for_completion."""
        mock_instance = AsyncMock()
        mock_instance.scan_url_async.return_value = mock_vt_object
        mock_vt_cls.return_value = mock_instance

        client = VirusTotalClient(api_key="test-key")
        async with client:
            await client.scan_url("https://example.com")

        # scan_url_async should be called with just the URL, no extra kwargs
        call_args = mock_instance.scan_url_async.call_args
        assert call_args.args == ("https://example.com",)
        assert call_args.kwargs == {}


class TestSearch:
    """Tests for search()."""

    @patch("vt_mcp.client.vt.Client")
    async def test_iterator_pattern_with_limit(self, mock_vt_cls: MagicMock) -> None:
        obj1 = MagicMock(spec=vt.Object)
        obj1.to_dict.return_value = {"id": "result1"}
        obj2 = MagicMock(spec=vt.Object)
        obj2.to_dict.return_value = {"id": "result2"}

        mock_instance = AsyncMock()

        # vt.Client.iterator() is synchronous, returns an async iterable.
        # Override with MagicMock so it doesn't become an awaitable.
        async def mock_async_iter():
            for obj in [obj1, obj2]:
                yield obj

        mock_instance.iterator = MagicMock(return_value=mock_async_iter())
        mock_vt_cls.return_value = mock_instance

        client = VirusTotalClient(api_key="test-key")
        async with client:
            results = await client.search("type:peexe", limit=10)

        assert results == [{"id": "result1"}, {"id": "result2"}]
        mock_instance.iterator.assert_called_once_with(
            "/intelligence/search",
            params={"query": "type:peexe"},
            limit=10,
        )

    @patch("vt_mcp.client.vt.Client")
    async def test_search_default_limit(self, mock_vt_cls: MagicMock) -> None:
        mock_instance = AsyncMock()

        async def mock_empty_iter():
            if False:
                yield  # makes this an async generator

        mock_instance.iterator = MagicMock(return_value=mock_empty_iter())
        mock_vt_cls.return_value = mock_instance

        client = VirusTotalClient(api_key="test-key")
        async with client:
            results = await client.search("malware")

        assert results == []
        mock_instance.iterator.assert_called_once_with(
            "/intelligence/search",
            params={"query": "malware"},
            limit=10,
        )


class TestGetIpResolutionsEnriched:
    """Tests for get_ip_resolutions_enriched()."""

    @patch("vt_mcp.client.vt.Client")
    async def test_iterator_pattern_with_limit(self, mock_vt_cls: MagicMock) -> None:
        obj1 = MagicMock(spec=vt.Object)
        obj1.to_dict.return_value = {
            "attributes": {"host_name": "dns.google", "date": 1700000000},
        }

        mock_instance = AsyncMock()

        async def mock_async_iter():
            for obj in [obj1]:
                yield obj

        mock_instance.iterator = MagicMock(return_value=mock_async_iter())
        mock_vt_cls.return_value = mock_instance

        client = VirusTotalClient(api_key="test-key")
        async with client:
            results = await client.get_ip_resolutions_enriched("8.8.8.8", limit=100)

        assert results == [obj1.to_dict.return_value]
        mock_instance.iterator.assert_called_once_with(
            "/ip_addresses/8.8.8.8/resolutions",
            limit=100,
        )

    @patch("vt_mcp.client.vt.Client")
    async def test_error_translation(self, mock_vt_cls: MagicMock) -> None:
        mock_instance = AsyncMock()

        async def mock_iterator_error():
            if False:
                yield
            raise vt.APIError("QuotaExceededError", "Rate limit exceeded")

        mock_instance.iterator = MagicMock(return_value=mock_iterator_error())
        mock_vt_cls.return_value = mock_instance

        client = VirusTotalClient(api_key="test-key")
        async with client:
            with pytest.raises(VirusTotalAPIError) as exc_info:
                await client.get_ip_resolutions_enriched("8.8.8.8")

        assert exc_info.value.code == "QuotaExceededError"


class TestGetDomainSubdomainsEnriched:
    """Tests for get_domain_subdomains_enriched()."""

    @patch("vt_mcp.client.vt.Client")
    async def test_iterator_pattern_with_limit(self, mock_vt_cls: MagicMock) -> None:
        obj1 = MagicMock(spec=vt.Object)
        obj1.to_dict.return_value = {
            "type": "domain",
            "id": "www.example.com",
            "attributes": {"reputation": 10},
        }

        mock_instance = AsyncMock()

        async def mock_async_iter():
            for obj in [obj1]:
                yield obj

        mock_instance.iterator = MagicMock(return_value=mock_async_iter())
        mock_vt_cls.return_value = mock_instance

        client = VirusTotalClient(api_key="test-key")
        async with client:
            results = await client.get_domain_subdomains_enriched(
                "example.com", limit=75
            )

        assert results == [obj1.to_dict.return_value]
        mock_instance.iterator.assert_called_once_with(
            "/domains/example.com/subdomains",
            limit=75,
        )

    @patch("vt_mcp.client.vt.Client")
    async def test_error_translation(self, mock_vt_cls: MagicMock) -> None:
        mock_instance = AsyncMock()

        async def mock_iterator_error():
            if False:
                yield
            raise vt.APIError("ForbiddenError", "Access denied")

        mock_instance.iterator = MagicMock(return_value=mock_iterator_error())
        mock_vt_cls.return_value = mock_instance

        client = VirusTotalClient(api_key="test-key")
        async with client:
            with pytest.raises(VirusTotalAPIError) as exc_info:
                await client.get_domain_subdomains_enriched("example.com")

        assert exc_info.value.code == "ForbiddenError"


# ---------------------------------------------------------------------------
# Error translation tests
# ---------------------------------------------------------------------------


class TestErrorTranslation:
    """Tests that vt.APIError is translated to VirusTotalAPIError."""

    @patch("vt_mcp.client.vt.Client")
    async def test_not_found_error(self, mock_vt_cls: MagicMock) -> None:
        mock_instance = AsyncMock()
        mock_instance.get_object_async.side_effect = vt.APIError(
            "NotFoundError", "Resource not found"
        )
        mock_vt_cls.return_value = mock_instance

        client = VirusTotalClient(api_key="test-key")
        async with client:
            with pytest.raises(VirusTotalAPIError) as exc_info:
                await client.get_file_report("nonexistent")

        assert exc_info.value.code == "NotFoundError"
        assert "not found" in exc_info.value.message.lower()

    @patch("vt_mcp.client.vt.Client")
    async def test_wrong_credentials_error(self, mock_vt_cls: MagicMock) -> None:
        mock_instance = AsyncMock()
        mock_instance.get_object_async.side_effect = vt.APIError(
            "WrongCredentialsError", "Invalid API key"
        )
        mock_vt_cls.return_value = mock_instance

        client = VirusTotalClient(api_key="bad-key")
        async with client:
            with pytest.raises(VirusTotalAPIError) as exc_info:
                await client.get_domain_report("example.com")

        assert exc_info.value.code == "WrongCredentialsError"

    @patch("vt_mcp.client.vt.Client")
    async def test_quota_exceeded_error(self, mock_vt_cls: MagicMock) -> None:
        mock_instance = AsyncMock()
        mock_instance.get_object_async.side_effect = vt.APIError(
            "QuotaExceededError", "API rate limit exceeded"
        )
        mock_vt_cls.return_value = mock_instance

        client = VirusTotalClient(api_key="test-key")
        async with client:
            with pytest.raises(VirusTotalAPIError) as exc_info:
                await client.get_ip_report("8.8.8.8")

        assert exc_info.value.code == "QuotaExceededError"
        assert "rate limit" in exc_info.value.message.lower()

    @patch("vt_mcp.client.vt.Client")
    async def test_scan_url_error_translation(self, mock_vt_cls: MagicMock) -> None:
        mock_instance = AsyncMock()
        mock_instance.scan_url_async.side_effect = vt.APIError(
            "BadRequestError", "Invalid URL"
        )
        mock_vt_cls.return_value = mock_instance

        client = VirusTotalClient(api_key="test-key")
        async with client:
            with pytest.raises(VirusTotalAPIError) as exc_info:
                await client.scan_url("not-a-url")

        assert exc_info.value.code == "BadRequestError"

    @patch("vt_mcp.client.vt.Client")
    async def test_search_error_translation(self, mock_vt_cls: MagicMock) -> None:
        mock_instance = AsyncMock()

        async def mock_iterator_error():
            if False:
                yield  # makes this an async generator
            raise vt.APIError(
                "ForbiddenError", "Premium feature requires enterprise key"
            )

        mock_instance.iterator = MagicMock(return_value=mock_iterator_error())
        mock_vt_cls.return_value = mock_instance

        client = VirusTotalClient(api_key="test-key")
        async with client:
            with pytest.raises(VirusTotalAPIError) as exc_info:
                await client.search("malware")

        assert exc_info.value.code == "ForbiddenError"

    @patch("vt_mcp.client.vt.url_id")
    @patch("vt_mcp.client.vt.Client")
    async def test_url_report_error_translation(
        self, mock_vt_cls: MagicMock, mock_url_id: MagicMock
    ) -> None:
        mock_url_id.return_value = "encoded-id"
        mock_instance = AsyncMock()
        mock_instance.get_object_async.side_effect = vt.APIError(
            "NotFoundError", "URL not found in dataset"
        )
        mock_vt_cls.return_value = mock_instance

        client = VirusTotalClient(api_key="test-key")
        async with client:
            with pytest.raises(VirusTotalAPIError) as exc_info:
                await client.get_url_report("https://unknown.com")

        assert exc_info.value.code == "NotFoundError"

    def test_virustotal_api_error_attributes(self) -> None:
        """Verify VirusTotalAPIError stores code and message correctly."""
        err = VirusTotalAPIError(code="TestError", message="Test message")
        assert err.code == "TestError"
        assert err.message == "Test message"
        assert str(err) == "Test message"
