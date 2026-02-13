"""Tests for shodan_mcp.formatters module."""

import json

from mcp.types import TextContent

from shodan_mcp.formatters import (
    format_host_info,
    format_search_results,
    format_count_results,
    format_account_info,
    format_error,
)


class TestFormatHostInfo:
    """Tests for format_host_info."""

    def test_returns_text_content(self):
        result = format_host_info({}, "8.8.8.8")
        assert isinstance(result, TextContent)
        assert result.type == "text"

    def test_header_contains_ip(self):
        result = format_host_info({}, "1.2.3.4")
        assert "**Shodan Host Information for 1.2.3.4**" in result.text

    def test_basic_fields_extracted(self):
        host_data = {
            "ip_str": "8.8.8.8",
            "country_name": "United States",
            "city": "Mountain View",
            "org": "Google LLC",
            "isp": "Google LLC",
            "asn": "AS15169",
            "ports": [53, 443],
            "hostnames": ["dns.google"],
            "last_update": "2025-01-01T00:00:00",
        }
        result = format_host_info(host_data, "8.8.8.8")
        body = json.loads(result.text.split("\n\n", 1)[1])

        assert body["ip"] == "8.8.8.8"
        assert body["country"] == "United States"
        assert body["city"] == "Mountain View"
        assert body["organization"] == "Google LLC"
        assert body["isp"] == "Google LLC"
        assert body["asn"] == "AS15169"
        assert body["ports"] == [53, 443]
        assert body["hostnames"] == ["dns.google"]
        assert body["last_update"] == "2025-01-01T00:00:00"

    def test_missing_fields_default_to_none(self):
        result = format_host_info({}, "8.8.8.8")
        body = json.loads(result.text.split("\n\n", 1)[1])

        assert body["ip"] is None
        assert body["country"] is None
        assert body["ports"] == []
        assert body["hostnames"] == []
        assert body["services"] == []

    def test_services_extracted(self):
        host_data = {
            "data": [
                {
                    "port": 80,
                    "transport": "tcp",
                    "product": "Apache",
                    "version": "2.4.41",
                    "data": "HTTP/1.1 200 OK",
                }
            ]
        }
        result = format_host_info(host_data, "1.2.3.4")
        body = json.loads(result.text.split("\n\n", 1)[1])

        assert len(body["services"]) == 1
        svc = body["services"][0]
        assert svc["port"] == 80
        assert svc["protocol"] == "tcp"
        assert svc["service"] == "Apache"
        assert svc["version"] == "2.4.41"
        assert svc["banner"] == "HTTP/1.1 200 OK"

    def test_long_banner_truncated(self):
        long_banner = "A" * 300
        host_data = {"data": [{"data": long_banner}]}
        result = format_host_info(host_data, "1.2.3.4")
        body = json.loads(result.text.split("\n\n", 1)[1])

        banner = body["services"][0]["banner"]
        assert banner.endswith("...")
        assert len(banner) == 203  # 200 chars + "..."

    def test_short_banner_not_truncated(self):
        host_data = {"data": [{"data": "short"}]}
        result = format_host_info(host_data, "1.2.3.4")
        body = json.loads(result.text.split("\n\n", 1)[1])

        assert body["services"][0]["banner"] == "short"

    def test_exactly_200_char_banner_not_truncated(self):
        banner = "B" * 200
        host_data = {"data": [{"data": banner}]}
        result = format_host_info(host_data, "1.2.3.4")
        body = json.loads(result.text.split("\n\n", 1)[1])

        assert body["services"][0]["banner"] == banner

    def test_multiple_services(self):
        host_data = {
            "data": [
                {"port": 80, "transport": "tcp"},
                {"port": 443, "transport": "tcp"},
                {"port": 22, "transport": "tcp"},
            ]
        }
        result = format_host_info(host_data, "1.2.3.4")
        body = json.loads(result.text.split("\n\n", 1)[1])

        assert len(body["services"]) == 3
        ports = [s["port"] for s in body["services"]]
        assert ports == [80, 443, 22]


class TestFormatSearchResults:
    """Tests for format_search_results."""

    def test_returns_text_content(self):
        result = format_search_results({"matches": []}, "test")
        assert isinstance(result, TextContent)
        assert result.type == "text"

    def test_header_contains_query(self):
        result = format_search_results({"matches": []}, "apache")
        assert "**Shodan Search Results for 'apache'**" in result.text

    def test_total_and_returned_counts(self):
        results = {
            "total": 5000,
            "matches": [{"ip_str": "1.1.1.1"}, {"ip_str": "2.2.2.2"}],
        }
        result = format_search_results(results, "test")
        body = json.loads(result.text.split("\n\n", 1)[1])

        assert body["query"] == "test"
        assert body["total_results"] == 5000
        assert body["results_returned"] == 2

    def test_empty_results(self):
        result = format_search_results({"total": 0, "matches": []}, "nothing")
        body = json.loads(result.text.split("\n\n", 1)[1])

        assert body["total_results"] == 0
        assert body["results_returned"] == 0
        assert body["matches"] == []

    def test_match_fields_extracted(self):
        results = {
            "total": 1,
            "matches": [
                {
                    "ip_str": "1.2.3.4",
                    "port": 80,
                    "transport": "tcp",
                    "location": {"country_name": "US", "city": "New York"},
                    "org": "Example Corp",
                    "product": "nginx",
                    "version": "1.18.0",
                    "timestamp": "2025-01-01T00:00:00",
                }
            ],
        }
        result = format_search_results(results, "nginx")
        body = json.loads(result.text.split("\n\n", 1)[1])
        match = body["matches"][0]

        assert match["ip"] == "1.2.3.4"
        assert match["port"] == 80
        assert match["protocol"] == "tcp"
        assert match["country"] == "US"
        assert match["city"] == "New York"
        assert match["organization"] == "Example Corp"
        assert match["service"] == "nginx"
        assert match["version"] == "1.18.0"
        assert match["timestamp"] == "2025-01-01T00:00:00"

    def test_missing_location_defaults_to_none(self):
        results = {"total": 1, "matches": [{}]}
        result = format_search_results(results, "test")
        body = json.loads(result.text.split("\n\n", 1)[1])
        match = body["matches"][0]

        assert match["country"] is None
        assert match["city"] is None

    def test_missing_total_defaults_to_zero(self):
        result = format_search_results({"matches": []}, "test")
        body = json.loads(result.text.split("\n\n", 1)[1])
        assert body["total_results"] == 0


class TestFormatCountResults:
    """Tests for format_count_results."""

    def test_returns_text_content(self):
        result = format_count_results({}, "test")
        assert isinstance(result, TextContent)
        assert result.type == "text"

    def test_header_contains_query(self):
        result = format_count_results({}, "nginx")
        assert "**Shodan Count Results for 'nginx'**" in result.text

    def test_fields_extracted(self):
        count_data = {
            "total": 5000,
            "facets": {"country": [{"value": "US", "count": 3000}]},
        }
        result = format_count_results(count_data, "nginx")
        body = json.loads(result.text.split("\n\n", 1)[1])

        assert body["query"] == "nginx"
        assert body["total_results"] == 5000
        assert body["facets"]["country"][0]["value"] == "US"

    def test_empty_data_defaults(self):
        result = format_count_results({}, "test")
        body = json.loads(result.text.split("\n\n", 1)[1])

        assert body["total_results"] == 0
        assert body["facets"] == {}


class TestFormatAccountInfo:
    """Tests for format_account_info."""

    def test_returns_text_content(self):
        result = format_account_info({})
        assert isinstance(result, TextContent)
        assert result.type == "text"

    def test_header(self):
        result = format_account_info({})
        assert "**Shodan API Account Information**" in result.text

    def test_fields_extracted(self):
        info = {
            "query_credits": 100,
            "scan_credits": 50,
            "monitored_ips": 16,
            "plan": "oss",
            "https": True,
            "unlocked": True,
            "unlocked_left": 100,
        }
        result = format_account_info(info)
        body = json.loads(result.text.split("\n\n", 1)[1])

        assert body["query_credits"] == 100
        assert body["scan_credits"] == 50
        assert body["monitored_ips"] == 16
        assert body["plan"] == "oss"
        assert body["https"] is True
        assert body["unlocked"] is True
        assert body["unlocked_left"] == 100

    def test_missing_fields_default_to_none(self):
        result = format_account_info({})
        body = json.loads(result.text.split("\n\n", 1)[1])

        assert body["query_credits"] is None
        assert body["plan"] is None


class TestFormatError:
    """Tests for format_error."""

    def test_returns_text_content(self):
        result = format_error("something went wrong")
        assert isinstance(result, TextContent)
        assert result.type == "text"

    def test_error_prefix(self):
        result = format_error("IP address is required")
        assert result.text == "Error: IP address is required"

    def test_empty_message(self):
        result = format_error("")
        assert result.text == "Error: "
