"""Tests for curation helpers and tool-level curators.

All pure function tests — no async, no mocking, no I/O.
"""

from dns_osint_mcp.tools._curation_helpers import (
    CDN_INDICATORS,
    curate_resolver_result,
    derive_resolver_id,
    detect_cdn_pattern,
)
from dns_osint_mcp.tools.dns_query import _curate_query_result
from dns_osint_mcp.tools.dns_query_all import (
    _ALL_RECORD_TYPES,
    _SILENT_ERROR_TYPES,
    _curate_query_all_result,
)
from dns_osint_mcp.tools.dns_reverse_lookup import _curate_reverse_result


# ---------------------------------------------------------------------------
# CDN_INDICATORS constant
# ---------------------------------------------------------------------------


class TestCDNIndicators:
    def test_is_list(self):
        assert isinstance(CDN_INDICATORS, list)

    def test_contains_cloudflare(self):
        assert "cloudflare" in CDN_INDICATORS

    def test_contains_amazonaws(self):
        assert "amazonaws" in CDN_INDICATORS

    def test_all_lowercase(self):
        for indicator in CDN_INDICATORS:
            assert indicator == indicator.lower()


# ---------------------------------------------------------------------------
# detect_cdn_pattern
# ---------------------------------------------------------------------------


class TestDetectCDNPattern:
    def test_cloudflare_detected(self):
        assert detect_cdn_pattern(["cdn.cloudflare.net"]) is True

    def test_amazonaws_detected(self):
        assert detect_cdn_pattern(["ec2-1-2-3-4.amazonaws.com"]) is True

    def test_bare_ips_not_detected(self):
        assert detect_cdn_pattern(["93.184.216.34"]) is False

    def test_empty_list(self):
        assert detect_cdn_pattern([]) is False

    def test_case_insensitive(self):
        assert detect_cdn_pattern(["CDN.CLOUDFLARE.NET"]) is True

    def test_multiple_records_one_match(self):
        assert detect_cdn_pattern(["1.2.3.4", "x.cloudfront.net"]) is True

    def test_no_match(self):
        assert detect_cdn_pattern(["ns1.example.com", "ns2.example.com"]) is False


# ---------------------------------------------------------------------------
# curate_resolver_result
# ---------------------------------------------------------------------------


class TestCurateResolverResult:
    def test_success_shape(self):
        result = curate_resolver_result(
            nameserver="8.8.8.8",
            records=["93.184.216.34"],
            query_time=0.0456,
        )
        assert result == {
            "nameserver": "8.8.8.8",
            "query_time_seconds": 0.046,
            "records": ["93.184.216.34"],
            "record_count": 1,
        }

    def test_failure_shape(self):
        result = curate_resolver_result(
            nameserver="1.1.1.1",
            records=None,
            query_time=5.0,
            error="TIMEOUT",
        )
        assert result["error"] == "TIMEOUT"
        assert result["records"] == []
        assert result["record_count"] == 0

    def test_rounding_to_3_decimals(self):
        result = curate_resolver_result(
            nameserver="8.8.8.8",
            records=["1.2.3.4"],
            query_time=0.12345678,
        )
        assert result["query_time_seconds"] == 0.123

    def test_none_records_defaults_to_empty(self):
        result = curate_resolver_result(
            nameserver="8.8.8.8",
            records=None,
            query_time=0.01,
        )
        assert result["records"] == []
        assert result["record_count"] == 0

    def test_multiple_records(self):
        result = curate_resolver_result(
            nameserver="8.8.8.8",
            records=["1.2.3.4", "5.6.7.8"],
            query_time=0.05,
        )
        assert result["record_count"] == 2


# ---------------------------------------------------------------------------
# derive_resolver_id
# ---------------------------------------------------------------------------


class TestDeriveResolverId:
    def test_custom_nameserver(self):
        assert derive_resolver_id("1.2.3.4") == "custom-1.2.3.4"

    def test_named_type_google(self):
        assert derive_resolver_id(None, "google") == "google"

    def test_named_type_cloudflare(self):
        assert derive_resolver_id(None, "cloudflare") == "cloudflare"

    def test_named_type_quad9(self):
        assert derive_resolver_id(None, "quad9") == "quad9"

    def test_named_type_opendns(self):
        assert derive_resolver_id(None, "opendns") == "opendns"

    def test_named_type_public(self):
        assert derive_resolver_id(None, "public") == "public"

    def test_system_fallback(self):
        assert derive_resolver_id(None, "system") == "system"

    def test_unknown_type_falls_back_to_system(self):
        assert derive_resolver_id(None, "unknown_provider") == "system"

    def test_nameserver_overrides_type(self):
        assert derive_resolver_id("9.9.9.9", "google") == "custom-9.9.9.9"


# ---------------------------------------------------------------------------
# _curate_query_result (from dns_query.py)
# ---------------------------------------------------------------------------


class TestCurateQueryResult:
    def test_happy_path(self):
        result = _curate_query_result(
            domain="example.com",
            record_type="A",
            records=["93.184.216.34"],
            query_time=0.045,
            resolver_id="system",
        )
        assert result == {
            "domain": "example.com",
            "record_type": "A",
            "records": ["93.184.216.34"],
            "record_count": 1,
            "query_time_seconds": 0.045,
            "resolver": "system",
        }

    def test_all_fields_present(self):
        result = _curate_query_result("x.com", "MX", ["10 mail.x.com"], 0.1, "google")
        expected_keys = {
            "domain",
            "record_type",
            "records",
            "record_count",
            "query_time_seconds",
            "resolver",
        }
        assert set(result.keys()) == expected_keys

    def test_empty_records(self):
        result = _curate_query_result("x.com", "AAAA", [], 0.01, "system")
        assert result["record_count"] == 0
        assert result["records"] == []

    def test_rounding(self):
        result = _curate_query_result("x.com", "A", ["1.2.3.4"], 0.12345, "system")
        assert result["query_time_seconds"] == 0.123

    def test_multiple_records(self):
        records = ["93.184.216.34", "93.184.216.35"]
        result = _curate_query_result("x.com", "A", records, 0.05, "system")
        assert result["record_count"] == 2


# ---------------------------------------------------------------------------
# _curate_reverse_result (from dns_reverse_lookup.py)
# ---------------------------------------------------------------------------


class TestCurateReverseResult:
    def test_happy_path(self):
        result = _curate_reverse_result(
            ip="8.8.8.8",
            reverse_domain="8.8.8.8.in-addr.arpa.",
            hostnames=["dns.google"],
            query_time=0.032,
            resolver_id="system",
        )
        assert result == {
            "ip": "8.8.8.8",
            "reverse_domain": "8.8.8.8.in-addr.arpa.",
            "hostnames": ["dns.google"],
            "hostname_count": 1,
            "query_time_seconds": 0.032,
            "resolver": "system",
        }

    def test_all_fields_present(self):
        result = _curate_reverse_result(
            "1.1.1.1", "1.1.1.1.in-addr.arpa.", ["one.one.one.one"], 0.05, "cloudflare"
        )
        expected_keys = {
            "ip",
            "reverse_domain",
            "hostnames",
            "hostname_count",
            "query_time_seconds",
            "resolver",
        }
        assert set(result.keys()) == expected_keys

    def test_multiple_hostnames(self):
        result = _curate_reverse_result(
            "1.2.3.4", "4.3.2.1.in-addr.arpa.", ["a.com", "b.com"], 0.05, "system"
        )
        assert result["hostname_count"] == 2
        assert result["hostnames"] == ["a.com", "b.com"]

    def test_empty_hostnames(self):
        result = _curate_reverse_result(
            "1.2.3.4", "4.3.2.1.in-addr.arpa.", [], 0.01, "system"
        )
        assert result["hostname_count"] == 0

    def test_rounding(self):
        result = _curate_reverse_result("1.2.3.4", "ptr", ["h.com"], 0.99999, "system")
        assert result["query_time_seconds"] == 1.0


# ---------------------------------------------------------------------------
# _curate_query_all_result (from dns_query_all.py)
# ---------------------------------------------------------------------------


class TestCurateQueryAllResult:
    def test_happy_path(self):
        records = {"A": ["1.2.3.4"], "MX": ["10 mail.x.com"]}
        result = _curate_query_all_result(
            domain="example.com",
            resolver_id="system",
            total_query_time=0.5,
            records=records,
            failed_types=[],
        )
        assert result["domain"] == "example.com"
        assert result["resolver"] == "system"
        assert result["total_query_time_seconds"] == 0.5
        assert result["records"] == records
        assert result["record_types_found"] == ["A", "MX"]
        assert result["total_records"] == 2
        assert result["failed_types"] == []

    def test_empty_records(self):
        result = _curate_query_all_result("x.com", "system", 0.1, {}, [])
        assert result["record_types_found"] == []
        assert result["total_records"] == 0

    def test_failed_types_present(self):
        result = _curate_query_all_result(
            "x.com", "system", 0.2, {"A": ["1.2.3.4"]}, ["SRV"]
        )
        assert result["failed_types"] == ["SRV"]

    def test_total_records_counts_all(self):
        records = {
            "A": ["1.2.3.4", "5.6.7.8"],
            "NS": ["ns1.x.com", "ns2.x.com"],
            "TXT": ["v=spf1"],
        }
        result = _curate_query_all_result("x.com", "system", 0.3, records, [])
        assert result["total_records"] == 5

    def test_record_types_found_sorted(self):
        records = {"TXT": ["v=spf1"], "A": ["1.2.3.4"], "MX": ["10 mail"]}
        result = _curate_query_all_result("x.com", "system", 0.1, records, [])
        assert result["record_types_found"] == ["A", "MX", "TXT"]

    def test_rounding(self):
        result = _curate_query_all_result("x.com", "system", 1.23456, {}, [])
        assert result["total_query_time_seconds"] == 1.235


# ---------------------------------------------------------------------------
# _ALL_RECORD_TYPES and _SILENT_ERROR_TYPES constants
# ---------------------------------------------------------------------------


class TestQueryAllConstants:
    def test_all_record_types_count(self):
        assert len(_ALL_RECORD_TYPES) == 9

    def test_ptr_excluded(self):
        assert "PTR" not in _ALL_RECORD_TYPES

    def test_expected_types_present(self):
        for rt in ["A", "AAAA", "MX", "TXT", "NS", "SOA", "CNAME", "CAA", "SRV"]:
            assert rt in _ALL_RECORD_TYPES

    def test_nxdomain_is_silent(self):
        assert "NXDOMAIN" in _SILENT_ERROR_TYPES

    def test_nodata_is_silent(self):
        assert "NODATA" in _SILENT_ERROR_TYPES

    def test_servfail_not_silent(self):
        assert "SERVFAIL" not in _SILENT_ERROR_TYPES

    def test_timeout_not_silent(self):
        assert "TIMEOUT" not in _SILENT_ERROR_TYPES

    def test_silent_error_types_is_set(self):
        assert isinstance(_SILENT_ERROR_TYPES, set)
