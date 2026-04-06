"""Pure function tests for OTX MCP curator functions.

Tests use representative SDK-shaped dicts — no async, no mocks.
"""

from otx_mcp.tools.indicator_full import _curate_indicator_full
from otx_mcp.tools.indicator_section import (
    _curate_general,
    _curate_reputation,
    _curate_geo,
    _curate_malware,
    _curate_url_list,
    _curate_passive_dns,
    _curate_analysis,
    _curate_indicator_section,
)


# ---------------------------------------------------------------------------
# indicator_full curator
# ---------------------------------------------------------------------------


class TestCurateIndicatorFull:
    """Tests for _curate_indicator_full list capping."""

    def test_caps_url_list(self) -> None:
        raw = {
            "url_list": {
                "url_list": [{"url": f"http://example.com/{i}"} for i in range(100)],
                "full_size": 100,
            }
        }
        result = _curate_indicator_full(raw)
        assert len(result["url_list"]["url_list"]) == 50
        assert result["url_list"]["full_size"] == 100

    def test_caps_passive_dns(self) -> None:
        raw = {
            "passive_dns": {
                "passive_dns": [{"hostname": f"h{i}.example.com"} for i in range(80)],
                "count": 80,
            }
        }
        result = _curate_indicator_full(raw)
        assert len(result["passive_dns"]["passive_dns"]) == 50

    def test_caps_malware(self) -> None:
        raw = {
            "malware": {
                "data": [{"hash": f"hash{i}"} for i in range(30)],
                "count": 30,
            }
        }
        result = _curate_indicator_full(raw)
        assert len(result["malware"]["data"]) == 20
        assert result["malware"]["count"] == 30

    def test_passthrough_when_under_cap(self) -> None:
        raw = {
            "url_list": {
                "url_list": [{"url": "http://example.com"}],
                "full_size": 1,
            },
            "passive_dns": {
                "passive_dns": [{"hostname": "example.com"}],
                "count": 1,
            },
            "malware": {
                "data": [{"hash": "abc"}],
                "count": 1,
            },
        }
        result = _curate_indicator_full(raw)
        assert len(result["url_list"]["url_list"]) == 1
        assert len(result["passive_dns"]["passive_dns"]) == 1
        assert len(result["malware"]["data"]) == 1

    def test_empty_sections(self) -> None:
        result = _curate_indicator_full({})
        assert result == {}

    def test_sections_without_list_fields(self) -> None:
        raw = {
            "general": {"pulse_info": {"count": 5}},
            "geo": {"country_code": "US"},
        }
        result = _curate_indicator_full(raw)
        assert result["general"]["pulse_info"]["count"] == 5
        assert result["geo"]["country_code"] == "US"

    def test_non_dict_section_passthrough(self) -> None:
        raw = {"unknown": "string_value"}
        result = _curate_indicator_full(raw)
        assert result["unknown"] == "string_value"


# ---------------------------------------------------------------------------
# indicator_section curators
# ---------------------------------------------------------------------------


class TestCurateGeneral:
    """Tests for _curate_general."""

    def test_extracts_pulse_info(self) -> None:
        raw = {
            "pulse_info": {
                "count": 3,
                "pulses": [
                    {
                        "id": "abc",
                        "name": "Pulse 1",
                        "tags": ["apt"],
                        "created": "2025-01-01",
                    },
                    {
                        "id": "def",
                        "name": "Pulse 2",
                        "tags": [],
                        "created": "2025-01-02",
                    },
                    {
                        "id": "ghi",
                        "name": "Pulse 3",
                        "tags": ["malware"],
                        "created": "2025-01-03",
                    },
                ],
            },
            "sections": ["general", "geo", "malware"],
            "type": "IPv4",
            "type_title": "IPv4 Address",
            "base_indicator": {"id": 123},
            "whois": "https://whois.example.com",
            "validation": [{"source": "abuseipdb", "result": "valid"}],
        }
        result = _curate_general(raw)
        assert result["pulse_count"] == 3
        assert len(result["pulses"]) == 3
        assert result["pulses"][0]["id"] == "abc"
        assert result["sections"] == ["general", "geo", "malware"]
        assert result["type"] == "IPv4"
        assert result["whois"] == "https://whois.example.com"

    def test_caps_pulses_at_20(self) -> None:
        raw = {
            "pulse_info": {
                "count": 25,
                "pulses": [
                    {"id": f"p{i}", "name": f"Pulse {i}", "tags": [], "created": ""}
                    for i in range(25)
                ],
            },
        }
        result = _curate_general(raw)
        assert len(result["pulses"]) == 20
        assert result["pulse_count"] == 25

    def test_empty_raw(self) -> None:
        result = _curate_general({})
        assert result["pulse_count"] == 0
        assert result["pulses"] == []
        assert result["sections"] == []


class TestCurateReputation:
    """Tests for _curate_reputation."""

    def test_extracts_fields(self) -> None:
        raw = {
            "reputation": 42,
            "activities": [{"name": "spam"}],
            "domains": ["evil.com"],
        }
        result = _curate_reputation(raw)
        assert result["reputation"] == 42
        assert len(result["activities"]) == 1
        assert result["domains"] == ["evil.com"]

    def test_null_reputation(self) -> None:
        raw = {"reputation": None}
        result = _curate_reputation(raw)
        assert result["reputation"] is None

    def test_empty_raw(self) -> None:
        result = _curate_reputation({})
        assert result["reputation"] is None
        assert result["activities"] == []


class TestCurateGeo:
    """Tests for _curate_geo."""

    def test_extracts_fields_drops_flag(self) -> None:
        raw = {
            "country_code": "US",
            "country_name": "United States",
            "city": "Mountain View",
            "latitude": 37.386,
            "longitude": -122.084,
            "asn": "AS15169",
            "area_code": 0,
            "flag_url": "/static/img/flags/us.png",
        }
        result = _curate_geo(raw)
        assert result["country_code"] == "US"
        assert result["asn"] == "AS15169"
        assert "flag_url" not in result

    def test_empty_raw(self) -> None:
        result = _curate_geo({})
        assert result["country_code"] == ""
        assert result["latitude"] is None


class TestCurateMalware:
    """Tests for _curate_malware."""

    def test_caps_at_20(self) -> None:
        raw = {
            "data": [
                {"hash": f"h{i}", "detections": {"av": "trojan"}} for i in range(30)
            ],
            "count": 30,
        }
        result = _curate_malware(raw)
        assert len(result["data"]) == 20
        assert result["count"] == 30

    def test_extracts_hash_and_detections(self) -> None:
        raw = {
            "data": [
                {
                    "hash": "abc123",
                    "detections": {"kaspersky": "Trojan.Win32"},
                    "extra": "dropped",
                }
            ],
            "count": 1,
        }
        result = _curate_malware(raw)
        assert result["data"][0]["hash"] == "abc123"
        assert "extra" not in result["data"][0]

    def test_empty_raw(self) -> None:
        result = _curate_malware({})
        assert result["count"] == 0
        assert result["data"] == []


class TestCurateUrlList:
    """Tests for _curate_url_list."""

    def test_caps_at_50(self) -> None:
        raw = {
            "url_list": [
                {
                    "url": f"http://example.com/{i}",
                    "hostname": "example.com",
                    "httpcode": 200,
                    "date": "",
                }
                for i in range(60)
            ],
            "full_size": 60,
        }
        result = _curate_url_list(raw)
        assert len(result["url_list"]) == 50
        assert result["full_size"] == 60

    def test_extracts_fields(self) -> None:
        raw = {
            "url_list": [
                {
                    "url": "http://evil.com",
                    "hostname": "evil.com",
                    "httpcode": 302,
                    "date": "2025-01-01",
                    "extra": "dropped",
                }
            ],
            "full_size": 1,
        }
        result = _curate_url_list(raw)
        assert result["url_list"][0]["httpcode"] == 302
        assert "extra" not in result["url_list"][0]

    def test_empty_raw(self) -> None:
        result = _curate_url_list({})
        assert result["full_size"] == 0
        assert result["url_list"] == []


class TestCuratePassiveDns:
    """Tests for _curate_passive_dns."""

    def test_caps_at_50_drops_links(self) -> None:
        raw = {
            "passive_dns": [
                {
                    "hostname": f"h{i}.example.com",
                    "address": "1.2.3.4",
                    "record_type": "A",
                    "first": "2025-01-01",
                    "last": "2025-06-01",
                    "indicator_link": "/link",
                    "flag_url": "/flag.png",
                }
                for i in range(60)
            ],
            "count": 60,
        }
        result = _curate_passive_dns(raw)
        assert len(result["passive_dns"]) == 50
        assert result["count"] == 60
        assert "indicator_link" not in result["passive_dns"][0]
        assert "flag_url" not in result["passive_dns"][0]

    def test_extracts_fields(self) -> None:
        raw = {
            "passive_dns": [
                {
                    "hostname": "example.com",
                    "address": "1.2.3.4",
                    "record_type": "A",
                    "first": "2025-01",
                    "last": "2025-06",
                }
            ],
            "count": 1,
        }
        result = _curate_passive_dns(raw)
        assert result["passive_dns"][0]["record_type"] == "A"

    def test_empty_raw(self) -> None:
        result = _curate_passive_dns({})
        assert result["count"] == 0
        assert result["passive_dns"] == []


class TestCurateAnalysis:
    """Tests for _curate_analysis."""

    def test_extracts_fields(self) -> None:
        raw = {
            "analysis": {"plugins": {"cuckoo": {"result": "malicious"}}},
            "malware": {"name": "Trojan"},
            "page_type": "DNSDB",
        }
        result = _curate_analysis(raw)
        assert result["analysis"]["plugins"]["cuckoo"]["result"] == "malicious"
        assert result["malware"]["name"] == "Trojan"
        assert result["page_type"] == "DNSDB"

    def test_null_analysis(self) -> None:
        raw = {"analysis": None, "malware": None}
        result = _curate_analysis(raw)
        assert result["analysis"] is None
        assert result["malware"] is None

    def test_empty_raw(self) -> None:
        result = _curate_analysis({})
        assert result["analysis"] is None
        assert result["page_type"] == ""


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------


class TestCurateIndicatorSection:
    """Tests for _curate_indicator_section dispatcher."""

    def test_wraps_with_metadata(self) -> None:
        raw = {"country_code": "US", "country_name": "United States"}
        result = _curate_indicator_section(raw, "IPv4", "8.8.8.8", "geo")
        assert result["indicator"] == "8.8.8.8"
        assert result["indicator_type"] == "IPv4"
        assert result["section"] == "geo"
        assert result["data"]["country_code"] == "US"

    def test_unknown_section_passthrough(self) -> None:
        raw = {"custom_field": "value"}
        result = _curate_indicator_section(raw, "IPv4", "8.8.8.8", "unknown_section")
        assert result["data"] == raw

    def test_routes_to_general(self) -> None:
        raw = {"pulse_info": {"count": 0, "pulses": []}, "sections": ["general"]}
        result = _curate_indicator_section(raw, "IPv4", "8.8.8.8", "general")
        assert result["data"]["pulse_count"] == 0
