"""Tests for curation helpers and tool-level curators.

All pure function tests — no async, no mocking, no I/O.
"""

from dns_osint_mcp.tools._curation_helpers import (
    CDN_INDICATORS,
    curate_resolver_result,
    derive_resolver_id,
    detect_cdn_pattern,
)
from dns_osint_mcp.tools.dns_bulk_query import _curate_bulk_query_result
from dns_osint_mcp.tools.dns_bulk_reverse_lookup import _curate_bulk_reverse_result
from dns_osint_mcp.tools.dns_propagation_check import _curate_propagation_result
from dns_osint_mcp.tools.dns_query import _curate_query_result
from dns_osint_mcp.tools.dns_query_all import (
    _ALL_RECORD_TYPES,
    _SILENT_ERROR_TYPES,
    _curate_query_all_result,
)
from dns_osint_mcp.tools.dns_reverse_lookup import _curate_reverse_result
from dns_osint_mcp.tools.dns_wildcard_check import (
    _SILENT_ERROR_TYPES as _WILDCARD_SILENT_ERROR_TYPES,
    _WILDCARD_QUERY_TYPES,
    _curate_wildcard_result,
)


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


# ---------------------------------------------------------------------------
# _curate_bulk_query_result (from dns_bulk_query.py)
# ---------------------------------------------------------------------------


class TestCurateBulkQueryResult:
    def test_happy_path(self):
        results = [
            {
                "domain": "a.com",
                "record_type": "A",
                "records": ["1.2.3.4"],
                "record_count": 1,
                "query_time_seconds": 0.05,
            },
            {
                "domain": "b.com",
                "record_type": "A",
                "error": "NXDOMAIN",
                "error_type": "NXDOMAIN",
                "query_time_seconds": 0.03,
            },
        ]
        result = _curate_bulk_query_result("A", "system", results, 0.1)
        assert result["record_type"] == "A"
        assert result["resolver"] == "system"
        assert result["domain_count"] == 2
        assert result["successful_queries"] == 1
        assert result["failed_queries"] == 1
        assert result["total_query_time_seconds"] == 0.1
        assert result["results"] == results

    def test_empty_domains(self):
        result = _curate_bulk_query_result("A", "system", [], 0.001)
        assert result["domain_count"] == 0
        assert result["successful_queries"] == 0
        assert result["failed_queries"] == 0
        assert result["results"] == []

    def test_all_fields_present(self):
        result = _curate_bulk_query_result("MX", "google", [], 0.0)
        expected_keys = {
            "record_type",
            "resolver",
            "domain_count",
            "successful_queries",
            "failed_queries",
            "total_query_time_seconds",
            "average_query_time_seconds",
            "results",
        }
        assert set(result.keys()) == expected_keys

    def test_average_query_time_rounding(self):
        # Per-item query_time_seconds are already rounded to 3 decimals by the
        # tool before reaching the curator, so test data uses pre-rounded values.
        results = [
            {
                "domain": "a.com",
                "record_type": "A",
                "records": ["1.2.3.4"],
                "record_count": 1,
                "query_time_seconds": 0.111,
            },
            {
                "domain": "b.com",
                "record_type": "A",
                "records": ["5.6.7.8"],
                "record_count": 1,
                "query_time_seconds": 0.222,
            },
        ]
        result = _curate_bulk_query_result("A", "system", results, 0.5)
        # Average of 0.111 and 0.222 = 0.1665, rounded to 0.167
        assert result["average_query_time_seconds"] == 0.167

    def test_average_time_zero_when_all_failed(self):
        results = [
            {
                "domain": "bad.com",
                "record_type": "A",
                "error": "TIMEOUT",
                "error_type": "TIMEOUT",
                "query_time_seconds": 5.0,
            },
        ]
        result = _curate_bulk_query_result("A", "system", results, 5.0)
        assert result["average_query_time_seconds"] == 0.0
        assert result["successful_queries"] == 0
        assert result["failed_queries"] == 1


# ---------------------------------------------------------------------------
# _curate_bulk_reverse_result (from dns_bulk_reverse_lookup.py)
# ---------------------------------------------------------------------------


class TestCurateBulkReverseResult:
    def test_happy_path(self):
        results = [
            {
                "ip": "8.8.8.8",
                "reverse_domain": "8.8.8.8.in-addr.arpa.",
                "hostnames": ["dns.google"],
                "hostname_count": 1,
                "query_time_seconds": 0.04,
            },
            {
                "ip": "999.999.999.999",
                "error": "Invalid IPv4",
                "error_type": "VALIDATION",
            },
        ]
        result = _curate_bulk_reverse_result("system", results, 0.08)
        assert result["ip_count"] == 2
        assert result["successful_queries"] == 1
        assert result["failed_queries"] == 1

    def test_empty_ips(self):
        result = _curate_bulk_reverse_result("system", [], 0.001)
        assert result["ip_count"] == 0
        assert result["successful_queries"] == 0
        assert result["failed_queries"] == 0
        assert result["results"] == []

    def test_all_fields_present(self):
        result = _curate_bulk_reverse_result("google", [], 0.0)
        expected_keys = {
            "resolver",
            "ip_count",
            "successful_queries",
            "failed_queries",
            "total_query_time_seconds",
            "average_query_time_seconds",
            "results",
        }
        assert set(result.keys()) == expected_keys

    def test_average_query_time_rounding(self):
        # Per-item query_time_seconds are already rounded to 3 decimals by the
        # tool before reaching the curator, so test data uses pre-rounded values.
        results = [
            {
                "ip": "1.1.1.1",
                "reverse_domain": "1.1.1.1.in-addr.arpa.",
                "hostnames": ["one.one.one.one"],
                "hostname_count": 1,
                "query_time_seconds": 0.033,
            },
            {
                "ip": "8.8.8.8",
                "reverse_domain": "8.8.8.8.in-addr.arpa.",
                "hostnames": ["dns.google"],
                "hostname_count": 1,
                "query_time_seconds": 0.067,
            },
        ]
        result = _curate_bulk_reverse_result("system", results, 0.1)
        # Average of 0.033 and 0.067 = 0.05
        assert result["average_query_time_seconds"] == 0.05

    def test_uses_ip_count_not_domain_count(self):
        results = [
            {
                "ip": "1.2.3.4",
                "reverse_domain": "4.3.2.1.in-addr.arpa.",
                "hostnames": [],
                "hostname_count": 0,
                "query_time_seconds": 0.01,
            },
        ]
        result = _curate_bulk_reverse_result("system", results, 0.02)
        assert "ip_count" in result
        assert "domain_count" not in result


# ---------------------------------------------------------------------------
# _curate_propagation_result (from dns_propagation_check.py)
# ---------------------------------------------------------------------------


class TestCuratePropagationResult:
    def test_consistent_results(self):
        resolver_results = {
            "google": {
                "nameserver": "8.8.8.8",
                "query_time_seconds": 0.03,
                "records": ["93.184.216.34"],
                "record_count": 1,
            },
            "cloudflare": {
                "nameserver": "1.1.1.1",
                "query_time_seconds": 0.02,
                "records": ["93.184.216.34"],
                "record_count": 1,
            },
        }
        result = _curate_propagation_result("example.com", "A", resolver_results, 0.05)
        assert result["is_consistent"] is True
        assert result["consistency_status"] == "CONSISTENT"
        assert result["unique_response_count"] == 1

    def test_inconsistent_results(self):
        resolver_results = {
            "google": {
                "nameserver": "8.8.8.8",
                "query_time_seconds": 0.03,
                "records": ["1.2.3.4"],
                "record_count": 1,
            },
            "cloudflare": {
                "nameserver": "1.1.1.1",
                "query_time_seconds": 0.02,
                "records": ["5.6.7.8"],
                "record_count": 1,
            },
        }
        result = _curate_propagation_result("example.com", "A", resolver_results, 0.06)
        assert result["is_consistent"] is False
        assert result["consistency_status"] == "INCONSISTENT"
        assert result["unique_response_count"] == 2

    def test_std_dev_none_when_fewer_than_two(self):
        resolver_results = {
            "google": {
                "nameserver": "8.8.8.8",
                "query_time_seconds": 0.03,
                "records": ["1.2.3.4"],
                "record_count": 1,
            },
            "cloudflare": {
                "nameserver": "1.1.1.1",
                "query_time_seconds": 5.0,
                "records": [],
                "record_count": 0,
                "error": "TIMEOUT: query timed out",
            },
        }
        result = _curate_propagation_result("example.com", "A", resolver_results, 5.1)
        assert result["response_time_stats"]["std_dev"] is None
        assert result["successful_queries"] == 1
        assert result["failed_queries"] == 1

    def test_response_time_stats_rounding(self):
        resolver_results = {
            "google": {
                "nameserver": "8.8.8.8",
                "query_time_seconds": 0.02345,
                "records": ["1.2.3.4"],
                "record_count": 1,
            },
            "cloudflare": {
                "nameserver": "1.1.1.1",
                "query_time_seconds": 0.04567,
                "records": ["1.2.3.4"],
                "record_count": 1,
            },
        }
        result = _curate_propagation_result("example.com", "A", resolver_results, 0.07)
        stats = result["response_time_stats"]
        assert stats["min_time"] == 0.023
        assert stats["max_time"] == 0.046
        # mean of 0.02345 + 0.04567 = 0.03456, rounds to 0.035
        assert stats["avg_time"] == 0.035

    def test_all_fields_present(self):
        result = _curate_propagation_result("x.com", "A", {}, 0.0)
        expected_keys = {
            "domain",
            "record_type",
            "total_resolvers_queried",
            "successful_queries",
            "failed_queries",
            "is_consistent",
            "consistency_status",
            "unique_response_count",
            "resolver_results",
            "response_time_stats",
            "total_query_time_seconds",
        }
        assert set(result.keys()) == expected_keys

    def test_empty_resolvers_consistent(self):
        result = _curate_propagation_result("x.com", "A", {}, 0.0)
        assert result["is_consistent"] is True
        assert result["unique_response_count"] == 0
        assert result["total_resolvers_queried"] == 0

    def test_all_failed_resolvers_consistent(self):
        resolver_results = {
            "google": {
                "nameserver": "8.8.8.8",
                "query_time_seconds": 5.0,
                "records": [],
                "record_count": 0,
                "error": "TIMEOUT",
            },
            "cloudflare": {
                "nameserver": "1.1.1.1",
                "query_time_seconds": 5.0,
                "records": [],
                "record_count": 0,
                "error": "TIMEOUT",
            },
        }
        result = _curate_propagation_result("example.com", "A", resolver_results, 5.0)
        # No successful results → 0 groups → consistent
        assert result["is_consistent"] is True
        assert result["unique_response_count"] == 0
        assert result["successful_queries"] == 0
        assert result["failed_queries"] == 2


# ---------------------------------------------------------------------------
# _curate_wildcard_result (from dns_wildcard_check.py)
# ---------------------------------------------------------------------------


class TestCurateWildcardResult:
    def test_wildcard_detected(self):
        wildcard_by_type = {
            "A": {"detected": True, "unique_records": ["1.2.3.4"]},
            "CNAME": {"detected": False, "unique_records": []},
        }
        result = _curate_wildcard_result(
            "example.com", 3, wildcard_by_type, False, 0.5, "system"
        )
        assert result["has_wildcard"] is True
        assert result["wildcard_by_type"]["A"]["detected"] is True

    def test_no_wildcard(self):
        wildcard_by_type = {
            "A": {"detected": False, "unique_records": []},
            "CNAME": {"detected": False, "unique_records": []},
        }
        result = _curate_wildcard_result(
            "example.com", 3, wildcard_by_type, False, 0.3, "system"
        )
        assert result["has_wildcard"] is False

    def test_cdn_pattern_detected(self):
        wildcard_by_type = {
            "A": {"detected": False, "unique_records": []},
            "CNAME": {
                "detected": True,
                "unique_records": ["cdn.cloudflare.net"],
            },
        }
        result = _curate_wildcard_result(
            "example.com", 3, wildcard_by_type, True, 0.4, "system"
        )
        assert result["cdn_pattern_detected"] is True
        assert result["has_wildcard"] is True

    def test_no_cdn_pattern(self):
        wildcard_by_type = {
            "A": {"detected": True, "unique_records": ["10.0.0.1"]},
            "CNAME": {"detected": False, "unique_records": []},
        }
        result = _curate_wildcard_result(
            "example.com", 3, wildcard_by_type, False, 0.2, "system"
        )
        assert result["cdn_pattern_detected"] is False

    def test_both_type_keys_always_present(self):
        wildcard_by_type = {
            "A": {"detected": False, "unique_records": []},
            "CNAME": {"detected": False, "unique_records": []},
        }
        result = _curate_wildcard_result(
            "example.com", 3, wildcard_by_type, False, 0.1, "system"
        )
        assert "A" in result["wildcard_by_type"]
        assert "CNAME" in result["wildcard_by_type"]

    def test_all_fields_present(self):
        wildcard_by_type = {
            "A": {"detected": False, "unique_records": []},
            "CNAME": {"detected": False, "unique_records": []},
        }
        result = _curate_wildcard_result(
            "example.com", 3, wildcard_by_type, False, 0.1, "system"
        )
        expected_keys = {
            "domain",
            "test_count",
            "has_wildcard",
            "wildcard_by_type",
            "cdn_pattern_detected",
            "total_query_time_seconds",
            "resolver",
        }
        assert set(result.keys()) == expected_keys

    def test_rounding(self):
        wildcard_by_type = {
            "A": {"detected": False, "unique_records": []},
            "CNAME": {"detected": False, "unique_records": []},
        }
        result = _curate_wildcard_result(
            "example.com", 3, wildcard_by_type, False, 0.12345, "system"
        )
        assert result["total_query_time_seconds"] == 0.123


# ---------------------------------------------------------------------------
# _WILDCARD_QUERY_TYPES and _SILENT_ERROR_TYPES constants (from dns_wildcard_check.py)
# ---------------------------------------------------------------------------


class TestWildcardConstants:
    def test_query_types_a_and_cname(self):
        assert _WILDCARD_QUERY_TYPES == ["A", "CNAME"]

    def test_nxdomain_is_silent(self):
        assert "NXDOMAIN" in _WILDCARD_SILENT_ERROR_TYPES

    def test_nodata_is_silent(self):
        assert "NODATA" in _WILDCARD_SILENT_ERROR_TYPES

    def test_timeout_not_silent(self):
        assert "TIMEOUT" not in _WILDCARD_SILENT_ERROR_TYPES

    def test_servfail_not_silent(self):
        assert "SERVFAIL" not in _WILDCARD_SILENT_ERROR_TYPES

    def test_refused_not_silent(self):
        assert "REFUSED" not in _WILDCARD_SILENT_ERROR_TYPES

    def test_silent_error_types_is_set(self):
        assert isinstance(_WILDCARD_SILENT_ERROR_TYPES, set)
