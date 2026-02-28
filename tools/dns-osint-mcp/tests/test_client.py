"""
Tests for dns_osint_mcp.client — DNSClient, DNSRateLimiter, error classification,
and record formatting.

All DNS calls are mocked via patching aiodns.DNSResolver at the class level.
"""

import os
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from dns_osint_mcp.client import (
    RESOLVER_CONFIGS,
    SUPPORTED_RECORD_TYPES,
    DNSClient,
    DNSQueryError,
    DNSRateLimiter,
    _classify_aiodns_error,
)


# ---------------------------------------------------------------------------
# Helper: mock pycares record objects
# ---------------------------------------------------------------------------


def _mock_record(**kwargs):
    """Create a mock DNS record with pycares-style attributes."""
    return SimpleNamespace(**kwargs)


# ---------------------------------------------------------------------------
# RESOLVER_CONFIGS and SUPPORTED_RECORD_TYPES constants
# ---------------------------------------------------------------------------


class TestConstants:
    def test_resolver_configs_keys(self):
        expected = {"public", "google", "cloudflare", "quad9", "opendns"}
        assert set(RESOLVER_CONFIGS.keys()) == expected

    def test_google_ips(self):
        assert RESOLVER_CONFIGS["google"] == ["8.8.8.8", "8.8.4.4"]

    def test_cloudflare_ips(self):
        assert RESOLVER_CONFIGS["cloudflare"] == ["1.1.1.1", "1.0.0.1"]

    def test_supported_record_types(self):
        expected = [
            "A",
            "AAAA",
            "MX",
            "TXT",
            "NS",
            "SOA",
            "CNAME",
            "CAA",
            "SRV",
            "PTR",
        ]
        assert SUPPORTED_RECORD_TYPES == expected


# ---------------------------------------------------------------------------
# DNSQueryError
# ---------------------------------------------------------------------------


class TestDNSQueryError:
    def test_attributes(self):
        err = DNSQueryError("not found", "NXDOMAIN")
        assert err.error_type == "NXDOMAIN"
        assert err.message == "not found"

    def test_str_representation(self):
        err = DNSQueryError("timed out", "TIMEOUT")
        assert str(err) == "[TIMEOUT] timed out"

    def test_default_error_type(self):
        err = DNSQueryError("something broke")
        assert err.error_type == "UNKNOWN"

    def test_is_exception(self):
        assert issubclass(DNSQueryError, Exception)


# ---------------------------------------------------------------------------
# _classify_aiodns_error
# ---------------------------------------------------------------------------


class TestClassifyAiodnsError:
    def test_nxdomain(self):
        assert _classify_aiodns_error(Exception("NXDOMAIN")) == "NXDOMAIN"

    def test_nxdomain_case_insensitive(self):
        assert _classify_aiodns_error(Exception("nxdomain in msg")) == "NXDOMAIN"

    def test_nodata(self):
        assert _classify_aiodns_error(Exception("NODATA")) == "NODATA"

    def test_no_answer(self):
        assert _classify_aiodns_error(Exception("No answer")) == "NODATA"

    def test_timeout(self):
        assert _classify_aiodns_error(Exception("Timeout")) == "TIMEOUT"

    def test_servfail(self):
        assert _classify_aiodns_error(Exception("SERVFAIL")) == "SERVFAIL"

    def test_servfail_general_failure(self):
        """pycares error code 3 uses this wording instead of 'SERVFAIL'."""
        err = Exception("(3, 'DNS server returned general failure')")
        assert _classify_aiodns_error(err) == "SERVFAIL"

    def test_refused(self):
        assert _classify_aiodns_error(Exception("Refused")) == "REFUSED"

    def test_unknown(self):
        assert _classify_aiodns_error(Exception("Something else")) == "UNKNOWN"


# ---------------------------------------------------------------------------
# DNSRateLimiter
# ---------------------------------------------------------------------------


class TestDNSRateLimiter:
    async def test_acquire_creates_throttler(self):
        limiter = DNSRateLimiter(rate_limit=30)
        await limiter.acquire("google")
        assert "google" in limiter._throttlers

    async def test_acquire_reuses_throttler(self):
        limiter = DNSRateLimiter(rate_limit=30)
        await limiter.acquire("google")
        throttler = limiter._throttlers["google"]
        await limiter.acquire("google")
        assert limiter._throttlers["google"] is throttler

    async def test_separate_throttlers_per_resolver(self):
        limiter = DNSRateLimiter(rate_limit=30)
        await limiter.acquire("google")
        await limiter.acquire("cloudflare")
        assert limiter._throttlers["google"] is not limiter._throttlers["cloudflare"]

    def test_custom_rate_limit(self):
        limiter = DNSRateLimiter(rate_limit=60)
        assert limiter.rate_limit == 60


# ---------------------------------------------------------------------------
# DNSClient.from_environment
# ---------------------------------------------------------------------------


class TestFromEnvironment:
    def test_defaults(self):
        with patch.dict(os.environ, {}, clear=True):
            client = DNSClient.from_environment()
            assert client._rate_limiter.rate_limit == 30

    def test_custom_rate_limit(self):
        with patch.dict(os.environ, {"DNS_MCP_RATE_LIMIT": "60"}):
            client = DNSClient.from_environment()
            assert client._rate_limiter.rate_limit == 60

    def test_invalid_rate_limit_falls_back_to_default(self):
        with patch.dict(os.environ, {"DNS_MCP_RATE_LIMIT": "not_a_number"}):
            client = DNSClient.from_environment()
            assert client._rate_limiter.rate_limit == 30


# ---------------------------------------------------------------------------
# DNSClient async context manager
# ---------------------------------------------------------------------------


class TestClientContextManager:
    async def test_aenter_returns_self(self):
        client = DNSClient()
        result = await client.__aenter__()
        assert result is client
        await client.__aexit__(None, None, None)

    async def test_async_with(self):
        async with DNSClient() as client:
            assert isinstance(client, DNSClient)


# ---------------------------------------------------------------------------
# DNSClient._make_resolver
# ---------------------------------------------------------------------------


class TestMakeResolver:
    @patch("dns_osint_mcp.client.aiodns.DNSResolver")
    def test_custom_nameserver(self, mock_resolver_cls):
        mock_resolver = MagicMock()
        mock_resolver_cls.return_value = mock_resolver

        client = DNSClient()
        resolver, resolver_id = client._make_resolver("1.2.3.4", "system", 10.0)

        assert resolver_id == "custom-1.2.3.4"
        assert resolver.nameservers == ["1.2.3.4"]
        mock_resolver_cls.assert_called_once_with(timeout=10.0)

    @patch("dns_osint_mcp.client.aiodns.DNSResolver")
    def test_named_resolver_type(self, mock_resolver_cls):
        mock_resolver = MagicMock()
        mock_resolver_cls.return_value = mock_resolver

        client = DNSClient()
        resolver, resolver_id = client._make_resolver(None, "google", 5.0)

        assert resolver_id == "google"
        assert resolver.nameservers == ["8.8.8.8", "8.8.4.4"]

    @patch("dns_osint_mcp.client.aiodns.DNSResolver")
    def test_system_resolver(self, mock_resolver_cls):
        mock_resolver = MagicMock()
        mock_resolver_cls.return_value = mock_resolver

        client = DNSClient()
        _, resolver_id = client._make_resolver(None, "system", 10.0)

        assert resolver_id == "system"

    @patch("dns_osint_mcp.client.aiodns.DNSResolver")
    def test_nameserver_overrides_resolver_type(self, mock_resolver_cls):
        mock_resolver = MagicMock()
        mock_resolver_cls.return_value = mock_resolver

        client = DNSClient()
        _, resolver_id = client._make_resolver("9.9.9.9", "google", 10.0)

        # nameserver takes precedence
        assert resolver_id == "custom-9.9.9.9"
        assert mock_resolver.nameservers == ["9.9.9.9"]


# ---------------------------------------------------------------------------
# DNSClient._format_record — one test per record type
# ---------------------------------------------------------------------------


class TestFormatRecord:
    def setup_method(self):
        self.client = DNSClient()

    def test_a_record(self):
        record = _mock_record(host="93.184.216.34")
        assert self.client._format_record("A", record) == "93.184.216.34"

    def test_aaaa_record(self):
        record = _mock_record(host="2606:2800:220:1:248:1893:25c8:1946")
        assert (
            self.client._format_record("AAAA", record)
            == "2606:2800:220:1:248:1893:25c8:1946"
        )

    def test_mx_record(self):
        record = _mock_record(priority=10, host="mail.example.com")
        assert self.client._format_record("MX", record) == "10 mail.example.com"

    def test_txt_record_string(self):
        record = _mock_record(text="v=spf1 include:_spf.google.com ~all")
        assert (
            self.client._format_record("TXT", record)
            == "v=spf1 include:_spf.google.com ~all"
        )

    def test_txt_record_bytes(self):
        record = _mock_record(text=b"v=spf1 include:example.com ~all")
        assert (
            self.client._format_record("TXT", record)
            == "v=spf1 include:example.com ~all"
        )

    def test_txt_record_bytes_with_invalid_utf8(self):
        record = _mock_record(text=b"\xff\xfe invalid")
        result = self.client._format_record("TXT", record)
        assert isinstance(result, str)

    def test_ns_record(self):
        record = _mock_record(host="ns1.example.com")
        assert self.client._format_record("NS", record) == "ns1.example.com"

    def test_soa_record(self):
        record = _mock_record(
            nsname="ns1.example.com",
            hostmaster="admin.example.com",
            serial=2024010101,
            refresh=3600,
            retry=900,
            expires=604800,
            minttl=86400,
        )
        expected = "ns1.example.com admin.example.com 2024010101 3600 900 604800 86400"
        assert self.client._format_record("SOA", record) == expected

    def test_cname_record(self):
        record = _mock_record(host="www.example.com")
        assert self.client._format_record("CNAME", record) == "www.example.com"

    def test_caa_record(self):
        record = _mock_record(critical=0, property="issue", value="letsencrypt.org")
        assert self.client._format_record("CAA", record) == "0 issue letsencrypt.org"

    def test_srv_record(self):
        record = _mock_record(
            priority=10, weight=60, port=5060, target="sip.example.com"
        )
        assert self.client._format_record("SRV", record) == "10 60 5060 sip.example.com"

    def test_ptr_record(self):
        record = _mock_record(host="host.example.com")
        assert self.client._format_record("PTR", record) == "host.example.com"

    def test_record_without_host_attr(self):
        """Fallback for unknown record objects without .host."""
        result = self.client._format_record("A", "93.184.216.34")
        assert result == "93.184.216.34"

    def test_case_insensitive_record_type(self):
        record = _mock_record(host="93.184.216.34")
        assert self.client._format_record("a", record) == "93.184.216.34"
        assert self.client._format_record("A", record) == "93.184.216.34"


# ---------------------------------------------------------------------------
# DNSClient.query
# ---------------------------------------------------------------------------


class TestQuery:
    async def test_happy_path(self):
        mock_records = [_mock_record(host="93.184.216.34")]

        with patch("dns_osint_mcp.client.aiodns.DNSResolver") as mock_cls:
            mock_resolver = MagicMock()
            mock_resolver.query = AsyncMock(return_value=mock_records)
            mock_cls.return_value = mock_resolver

            client = DNSClient()
            result = await client.query("example.com", "A")

            assert result == ["93.184.216.34"]
            mock_resolver.query.assert_awaited_once_with("example.com", "A")

    async def test_multiple_records(self):
        mock_records = [
            _mock_record(host="93.184.216.34"),
            _mock_record(host="93.184.216.35"),
        ]

        with patch("dns_osint_mcp.client.aiodns.DNSResolver") as mock_cls:
            mock_resolver = MagicMock()
            mock_resolver.query = AsyncMock(return_value=mock_records)
            mock_cls.return_value = mock_resolver

            client = DNSClient()
            result = await client.query("example.com", "A")

            assert result == ["93.184.216.34", "93.184.216.35"]

    async def test_single_result_not_list(self):
        """Some record types (SOA) return a single object, not a list."""
        mock_record = _mock_record(
            nsname="ns1.example.com",
            hostmaster="admin.example.com",
            serial=1,
            refresh=3600,
            retry=900,
            expires=604800,
            minttl=86400,
        )

        with patch("dns_osint_mcp.client.aiodns.DNSResolver") as mock_cls:
            mock_resolver = MagicMock()
            mock_resolver.query = AsyncMock(return_value=mock_record)
            mock_cls.return_value = mock_resolver

            client = DNSClient()
            result = await client.query("example.com", "SOA")

            assert len(result) == 1
            assert "ns1.example.com" in result[0]

    async def test_custom_nameserver(self):
        with patch("dns_osint_mcp.client.aiodns.DNSResolver") as mock_cls:
            mock_resolver = MagicMock()
            mock_resolver.query = AsyncMock(return_value=[_mock_record(host="1.2.3.4")])
            mock_cls.return_value = mock_resolver

            client = DNSClient()
            await client.query("example.com", "A", nameserver="8.8.8.8")

            assert mock_resolver.nameservers == ["8.8.8.8"]

    async def test_resolver_type_google(self):
        with patch("dns_osint_mcp.client.aiodns.DNSResolver") as mock_cls:
            mock_resolver = MagicMock()
            mock_resolver.query = AsyncMock(return_value=[_mock_record(host="1.2.3.4")])
            mock_cls.return_value = mock_resolver

            client = DNSClient()
            await client.query("example.com", "A", resolver_type="google")

            assert mock_resolver.nameservers == ["8.8.8.8", "8.8.4.4"]

    async def test_aiodns_error_raises_dns_query_error(self):
        import aiodns.error

        with patch("dns_osint_mcp.client.aiodns.DNSResolver") as mock_cls:
            mock_resolver = MagicMock()
            mock_resolver.query = AsyncMock(
                side_effect=aiodns.error.DNSError(1, "NXDOMAIN")
            )
            mock_cls.return_value = mock_resolver

            client = DNSClient()
            with pytest.raises(DNSQueryError) as exc_info:
                await client.query("nonexistent.example.com", "A")

            assert exc_info.value.error_type == "NXDOMAIN"

    async def test_rate_limiter_acquire_called(self):
        with patch("dns_osint_mcp.client.aiodns.DNSResolver") as mock_cls:
            mock_resolver = MagicMock()
            mock_resolver.query = AsyncMock(return_value=[_mock_record(host="1.2.3.4")])
            mock_cls.return_value = mock_resolver

            client = DNSClient()
            client._rate_limiter.acquire = AsyncMock()

            await client.query("example.com", "A")

            client._rate_limiter.acquire.assert_awaited_once_with("system")

    async def test_rate_limiter_resolver_id_for_named_resolver(self):
        with patch("dns_osint_mcp.client.aiodns.DNSResolver") as mock_cls:
            mock_resolver = MagicMock()
            mock_resolver.query = AsyncMock(return_value=[_mock_record(host="1.2.3.4")])
            mock_cls.return_value = mock_resolver

            client = DNSClient()
            client._rate_limiter.acquire = AsyncMock()

            await client.query("example.com", "A", resolver_type="cloudflare")

            client._rate_limiter.acquire.assert_awaited_once_with("cloudflare")


# ---------------------------------------------------------------------------
# DNSClient.reverse_lookup
# ---------------------------------------------------------------------------


class TestReverseLookup:
    async def test_happy_path(self):
        with patch("dns_osint_mcp.client.aiodns.DNSResolver") as mock_cls:
            mock_resolver = MagicMock()
            mock_resolver.query = AsyncMock(
                return_value=[_mock_record(host="dns.google")]
            )
            mock_cls.return_value = mock_resolver

            client = DNSClient()
            reverse_domain, hostnames = await client.reverse_lookup("8.8.8.8")

            assert "8.8.8.8.in-addr.arpa." in reverse_domain
            assert hostnames == ["dns.google"]

    async def test_reverse_domain_format(self):
        """Verify dns.reversename produces correct PTR domain."""
        with patch("dns_osint_mcp.client.aiodns.DNSResolver") as mock_cls:
            mock_resolver = MagicMock()
            mock_resolver.query = AsyncMock(
                return_value=[_mock_record(host="one.one.one.one")]
            )
            mock_cls.return_value = mock_resolver

            client = DNSClient()
            reverse_domain, _ = await client.reverse_lookup("1.1.1.1")

            assert reverse_domain == "1.1.1.1.in-addr.arpa."

    async def test_error_propagates_as_dns_query_error(self):
        import aiodns.error

        with patch("dns_osint_mcp.client.aiodns.DNSResolver") as mock_cls:
            mock_resolver = MagicMock()
            mock_resolver.query = AsyncMock(
                side_effect=aiodns.error.DNSError(1, "NXDOMAIN")
            )
            mock_cls.return_value = mock_resolver

            client = DNSClient()
            with pytest.raises(DNSQueryError) as exc_info:
                await client.reverse_lookup("192.0.2.1")

            assert exc_info.value.error_type == "NXDOMAIN"
