"""Tests for _curate_*() functions in tool modules."""

from shodan_mcp.tools.host_lookup import _curate_host_info
from shodan_mcp.tools.search import _curate_search_results
from shodan_mcp.tools.count import _curate_count_results
from shodan_mcp.tools.info import _curate_account_info


class TestCurateHostInfo:
    """Tests for _curate_host_info."""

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
        result = _curate_host_info(host_data)

        assert result["ip"] == "8.8.8.8"
        assert result["country"] == "United States"
        assert result["city"] == "Mountain View"
        assert result["organization"] == "Google LLC"
        assert result["isp"] == "Google LLC"
        assert result["asn"] == "AS15169"
        assert result["ports"] == [53, 443]
        assert result["hostnames"] == ["dns.google"]
        assert result["last_update"] == "2025-01-01T00:00:00"

    def test_missing_fields_default_to_none(self):
        result = _curate_host_info({})

        assert result["ip"] is None
        assert result["country"] is None
        assert result["ports"] == []
        assert result["hostnames"] == []
        assert result["services"] == []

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
        result = _curate_host_info(host_data)

        assert len(result["services"]) == 1
        svc = result["services"][0]
        assert svc["port"] == 80
        assert svc["protocol"] == "tcp"
        assert svc["service"] == "Apache"
        assert svc["version"] == "2.4.41"
        assert svc["banner"] == "HTTP/1.1 200 OK"

    def test_long_banner_truncated(self):
        long_banner = "A" * 300
        host_data = {"data": [{"data": long_banner}]}
        result = _curate_host_info(host_data)

        banner = result["services"][0]["banner"]
        assert banner.endswith("...")
        assert len(banner) == 203  # 200 chars + "..."

    def test_short_banner_not_truncated(self):
        host_data = {"data": [{"data": "short"}]}
        result = _curate_host_info(host_data)

        assert result["services"][0]["banner"] == "short"

    def test_exactly_200_char_banner_not_truncated(self):
        banner = "B" * 200
        host_data = {"data": [{"data": banner}]}
        result = _curate_host_info(host_data)

        assert result["services"][0]["banner"] == banner

    def test_multiple_services(self):
        host_data = {
            "data": [
                {"port": 80, "transport": "tcp"},
                {"port": 443, "transport": "tcp"},
                {"port": 22, "transport": "tcp"},
            ]
        }
        result = _curate_host_info(host_data)

        assert len(result["services"]) == 3
        ports = [s["port"] for s in result["services"]]
        assert ports == [80, 443, 22]


class TestCurateSearchResults:
    """Tests for _curate_search_results."""

    def test_total_and_returned_counts(self):
        results = {
            "total": 5000,
            "matches": [{"ip_str": "1.1.1.1"}, {"ip_str": "2.2.2.2"}],
        }
        result = _curate_search_results(results, "test")

        assert result["query"] == "test"
        assert result["total_results"] == 5000
        assert result["results_returned"] == 2

    def test_empty_results(self):
        result = _curate_search_results({"total": 0, "matches": []}, "nothing")

        assert result["total_results"] == 0
        assert result["results_returned"] == 0
        assert result["matches"] == []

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
        result = _curate_search_results(results, "nginx")
        match = result["matches"][0]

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
        result = _curate_search_results(results, "test")
        match = result["matches"][0]

        assert match["country"] is None
        assert match["city"] is None

    def test_missing_total_defaults_to_zero(self):
        result = _curate_search_results({"matches": []}, "test")
        assert result["total_results"] == 0


class TestCurateCountResults:
    """Tests for _curate_count_results."""

    def test_fields_extracted(self):
        count_data = {
            "total": 5000,
            "facets": {"country": [{"value": "US", "count": 3000}]},
        }
        result = _curate_count_results(count_data, "nginx")

        assert result["query"] == "nginx"
        assert result["total_results"] == 5000
        assert result["facets"]["country"][0]["value"] == "US"

    def test_empty_data_defaults(self):
        result = _curate_count_results({}, "test")

        assert result["total_results"] == 0
        assert result["facets"] == {}


class TestCurateAccountInfo:
    """Tests for _curate_account_info."""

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
        result = _curate_account_info(info)

        assert result["query_credits"] == 100
        assert result["scan_credits"] == 50
        assert result["monitored_ips"] == 16
        assert result["plan"] == "oss"
        assert result["https"] is True
        assert result["unlocked"] is True
        assert result["unlocked_left"] == 100

    def test_missing_fields_default_to_none(self):
        result = _curate_account_info({})

        assert result["query_credits"] is None
        assert result["plan"] is None
