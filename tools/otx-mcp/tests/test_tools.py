"""Integration tests for OTX MCP tools.

Uses the ``tool_client`` fixture from ``conftest.py`` which patches
``get_client`` in all auto-discovered tool modules and runs the FastMCP
lifespan with a mocked SDK.
"""

from otx_mcp.client import OTXAPIError
from tests.conftest import call_tool, call_tool_expect_error


# ---------------------------------------------------------------------------
# Sample data
# ---------------------------------------------------------------------------

SAMPLE_INDICATOR_FULL = {
    "general": {
        "pulse_info": {"count": 2, "pulses": []},
        "sections": ["general", "geo"],
        "type": "IPv4",
    },
    "geo": {
        "country_code": "US",
        "country_name": "United States",
        "city": "Mountain View",
    },
}

SAMPLE_GENERAL_SECTION = {
    "pulse_info": {
        "count": 1,
        "pulses": [
            {
                "id": "abc123def456ghi789jkl012",
                "name": "Test",
                "tags": ["apt"],
                "created": "2025-01-01",
            },
        ],
    },
    "sections": ["general", "geo", "malware"],
    "type": "IPv4",
    "type_title": "IPv4 Address",
    "base_indicator": {"id": 1},
    "whois": "https://whois.example.com",
    "validation": [],
}

SAMPLE_GEO_SECTION = {
    "country_code": "US",
    "country_name": "United States",
    "city": "Mountain View",
    "latitude": 37.386,
    "longitude": -122.084,
    "asn": "AS15169",
    "area_code": 0,
    "flag_url": "/static/img/flags/us.png",
}


# ---------------------------------------------------------------------------
# indicator_full
# ---------------------------------------------------------------------------


class TestIndicatorFull:
    """Integration tests for the indicator_full tool."""

    async def test_success(self, tool_client) -> None:
        client, mock = tool_client
        mock.get_indicator_details_full.return_value = SAMPLE_INDICATOR_FULL

        result = await call_tool(
            (client, mock),
            "indicator_full",
            {"indicator_type": "IPv4", "indicator": "8.8.8.8"},
        )

        assert "general" in result
        assert "geo" in result
        assert result["geo"]["country_code"] == "US"
        mock.get_indicator_details_full.assert_called_once_with("IPv4", "8.8.8.8")

    async def test_api_error(self, tool_client) -> None:
        client, mock = tool_client
        mock.get_indicator_details_full.side_effect = OTXAPIError(
            "OTX API key is invalid or expired"
        )

        error_text = await call_tool_expect_error(
            (client, mock),
            "indicator_full",
            {"indicator_type": "IPv4", "indicator": "8.8.8.8"},
        )
        assert "invalid or expired" in error_text


# ---------------------------------------------------------------------------
# indicator_section
# ---------------------------------------------------------------------------


class TestIndicatorSection:
    """Integration tests for the indicator_section tool."""

    async def test_general_section(self, tool_client) -> None:
        client, mock = tool_client
        mock.get_indicator_details_by_section.return_value = SAMPLE_GENERAL_SECTION

        result = await call_tool(
            (client, mock),
            "indicator_section",
            {"indicator_type": "IPv4", "indicator": "8.8.8.8", "section": "general"},
        )

        assert result["indicator"] == "8.8.8.8"
        assert result["indicator_type"] == "IPv4"
        assert result["section"] == "general"
        assert result["data"]["pulse_count"] == 1
        assert len(result["data"]["pulses"]) == 1
        mock.get_indicator_details_by_section.assert_called_once_with(
            "IPv4", "8.8.8.8", "general"
        )

    async def test_geo_section(self, tool_client) -> None:
        client, mock = tool_client
        mock.get_indicator_details_by_section.return_value = SAMPLE_GEO_SECTION

        result = await call_tool(
            (client, mock),
            "indicator_section",
            {"indicator_type": "IPv4", "indicator": "8.8.8.8", "section": "geo"},
        )

        assert result["section"] == "geo"
        assert result["data"]["country_code"] == "US"
        assert result["data"]["asn"] == "AS15169"
        assert "flag_url" not in result["data"]

    async def test_api_error(self, tool_client) -> None:
        client, mock = tool_client
        mock.get_indicator_details_by_section.side_effect = OTXAPIError(
            "OTX resource not found: indicator_section(IPv4, 0.0.0.0, general)"
        )

        error_text = await call_tool_expect_error(
            (client, mock),
            "indicator_section",
            {"indicator_type": "IPv4", "indicator": "0.0.0.0", "section": "general"},
        )
        assert "not found" in error_text


# ---------------------------------------------------------------------------
# Sample data — pulse tools
# ---------------------------------------------------------------------------

SAMPLE_PULSE = {
    "id": "abc123def456ghi789jkl012",
    "name": "APT29 Campaign",
    "description": "Detailed description of the campaign",
    "author_name": "researcher",
    "created": "2025-01-01T00:00:00",
    "modified": "2025-06-01T00:00:00",
    "tags": ["apt29"],
    "targeted_countries": ["US"],
    "industries": ["government"],
    "adversary": "APT29",
    "TLP": "green",
    "references": ["https://example.com"],
    "indicator_count": 10,
    "subscriber_count": 50,
    "malware_families": ["WellMess"],
    "attack_ids": ["T1566"],
    "indicators": [{"indicator": "8.8.8.8", "type": "IPv4"}],
}

SAMPLE_INDICATORS = [
    {
        "indicator": "8.8.8.8",
        "type": "IPv4",
        "title": "",
        "description": "",
        "created": "2025-01-01",
        "is_active": 1,
        "role": "c2",
    },
    {
        "indicator": "evil.com",
        "type": "domain",
        "title": "C2 domain",
        "description": "Known C2",
        "created": "2025-01-02",
        "is_active": 0,
        "role": None,
    },
]

SAMPLE_SEARCH = {
    "results": [
        {
            "id": "abc123def456ghi789jkl012",
            "name": "Ransomware Report",
            "description": "Short desc",
            "author_name": "analyst",
            "created": "2025-01-01",
            "modified": "2025-06-01",
            "tags": ["ransomware"],
            "adversary": "",
            "TLP": "white",
            "indicator_count": 5,
            "subscriber_count": 20,
            "malware_families": [],
            "attack_ids": [],
            "targeted_countries": [],
        }
    ],
    "count": 42,
    "exact_match": None,
}


# ---------------------------------------------------------------------------
# pulse_details
# ---------------------------------------------------------------------------


class TestPulseDetails:
    """Integration tests for the pulse_details tool."""

    async def test_success(self, tool_client) -> None:
        client, mock = tool_client
        mock.get_pulse_details.return_value = SAMPLE_PULSE

        result = await call_tool(
            (client, mock),
            "pulse_details",
            {"pulse_id": "abc123def456ghi789jkl012"},
        )

        assert result["id"] == "abc123def456ghi789jkl012"
        assert result["name"] == "APT29 Campaign"
        assert result["tlp"] == "green"
        assert "indicators" not in result
        mock.get_pulse_details.assert_called_once_with("abc123def456ghi789jkl012")

    async def test_api_error(self, tool_client) -> None:
        client, mock = tool_client
        pulse_id = "abc123def456ghi789jkl012"
        mock.get_pulse_details.side_effect = OTXAPIError(
            f"OTX resource not found: pulse_details({pulse_id})"
        )

        error_text = await call_tool_expect_error(
            (client, mock),
            "pulse_details",
            {"pulse_id": pulse_id},
        )
        assert "not found" in error_text


# ---------------------------------------------------------------------------
# pulse_indicators
# ---------------------------------------------------------------------------


class TestPulseIndicators:
    """Integration tests for the pulse_indicators tool."""

    async def test_success(self, tool_client) -> None:
        client, mock = tool_client
        mock.get_pulse_indicators.return_value = SAMPLE_INDICATORS

        result = await call_tool(
            (client, mock),
            "pulse_indicators",
            {"pulse_id": "abc123def456ghi789jkl012", "limit": 100},
        )

        assert result["pulse_id"] == "abc123def456ghi789jkl012"
        assert result["returned_count"] == 2
        assert result["indicators"][0]["indicator"] == "8.8.8.8"
        assert result["indicators"][0]["is_active"] is True
        assert result["indicators"][1]["is_active"] is False
        mock.get_pulse_indicators.assert_called_once_with(
            "abc123def456ghi789jkl012", limit=100
        )

    async def test_api_error(self, tool_client) -> None:
        client, mock = tool_client
        mock.get_pulse_indicators.side_effect = OTXAPIError(
            "OTX API key is invalid or expired"
        )

        error_text = await call_tool_expect_error(
            (client, mock),
            "pulse_indicators",
            {"pulse_id": "abc123def456ghi789jkl012"},
        )
        assert "invalid or expired" in error_text


# ---------------------------------------------------------------------------
# search_pulses
# ---------------------------------------------------------------------------


class TestSearchPulses:
    """Integration tests for the search_pulses tool."""

    async def test_success(self, tool_client) -> None:
        client, mock = tool_client
        mock.search_pulses.return_value = SAMPLE_SEARCH

        result = await call_tool(
            (client, mock),
            "search_pulses",
            {"query": "ransomware", "limit": 10},
        )

        assert result["query"] == "ransomware"
        assert result["count"] == 42
        assert result["returned_count"] == 1
        assert result["pulses"][0]["name"] == "Ransomware Report"
        assert result["pulses"][0]["tlp"] == "white"
        mock.search_pulses.assert_called_once_with("ransomware", max_results=10)

    async def test_api_error(self, tool_client) -> None:
        client, mock = tool_client
        mock.search_pulses.side_effect = OTXAPIError(
            "OTX API unavailable after retries"
        )

        error_text = await call_tool_expect_error(
            (client, mock),
            "search_pulses",
            {"query": "test"},
        )
        assert "unavailable" in error_text


# ---------------------------------------------------------------------------
# my_pulses
# ---------------------------------------------------------------------------

SAMPLE_MY_PULSES = [
    {
        "id": "abc123def456ghi789jkl012",
        "name": "My Investigation",
        "description": "Notes",
        "created": "2025-01-01",
        "modified": "2025-06-01",
        "indicator_count": 3,
        "subscriber_count": 5,
        "public": True,
        "TLP": "green",
        "tags": ["investigation"],
    }
]


class TestMyPulses:
    """Integration tests for the my_pulses tool."""

    async def test_success(self, tool_client) -> None:
        client, mock = tool_client
        mock.get_my_pulses.return_value = SAMPLE_MY_PULSES

        result = await call_tool((client, mock), "my_pulses", {"limit": 10})

        assert result["returned_count"] == 1
        assert result["pulses"][0]["name"] == "My Investigation"
        assert result["pulses"][0]["public"] is True
        mock.get_my_pulses.assert_called_once_with(max_items=10)

    async def test_api_error(self, tool_client) -> None:
        client, mock = tool_client
        mock.get_my_pulses.side_effect = OTXAPIError(
            "OTX API key is invalid or expired"
        )

        error_text = await call_tool_expect_error((client, mock), "my_pulses", {})
        assert "invalid or expired" in error_text


# ---------------------------------------------------------------------------
# subscribed_pulses
# ---------------------------------------------------------------------------

SAMPLE_SUBSCRIBED = [
    {
        "id": "def456ghi789jkl012abc345",
        "name": "Feed Pulse",
        "description": "From subscription",
        "author_name": "analyst",
        "created": "2025-01-01",
        "modified": "2025-06-01",
        "tags": ["feed"],
        "indicator_count": 15,
        "TLP": "green",
    }
]


class TestSubscribedPulses:
    """Integration tests for the subscribed_pulses tool."""

    async def test_success(self, tool_client) -> None:
        client, mock = tool_client
        mock.get_subscribed_pulses.return_value = SAMPLE_SUBSCRIBED

        result = await call_tool((client, mock), "subscribed_pulses", {"limit": 20})

        assert result["returned_count"] == 1
        assert result["pulses"][0]["author_name"] == "analyst"
        mock.get_subscribed_pulses.assert_called_once_with(
            modified_since=None, limit=20
        )

    async def test_with_modified_since(self, tool_client) -> None:
        client, mock = tool_client
        mock.get_subscribed_pulses.return_value = []

        result = await call_tool(
            (client, mock),
            "subscribed_pulses",
            {"modified_since": "2025-06-01T00:00:00", "limit": 10},
        )

        assert result["returned_count"] == 0
        mock.get_subscribed_pulses.assert_called_once_with(
            modified_since="2025-06-01T00:00:00", limit=10
        )

    async def test_api_error(self, tool_client) -> None:
        client, mock = tool_client
        mock.get_subscribed_pulses.side_effect = OTXAPIError(
            "OTX API unavailable after retries"
        )

        error_text = await call_tool_expect_error(
            (client, mock), "subscribed_pulses", {}
        )
        assert "unavailable" in error_text


# ---------------------------------------------------------------------------
# create_pulse
# ---------------------------------------------------------------------------

SAMPLE_CREATED = {
    "id": "new123abc456def789ghi012",
    "name": "Suspicious IPs",
    "indicator_count": 2,
    "created": "2025-06-01T00:00:00",
    "public": True,
    "TLP": "green",
}


class TestCreatePulse:
    """Integration tests for the create_pulse tool."""

    async def test_success(self, tool_client) -> None:
        client, mock = tool_client
        mock.create_pulse.return_value = SAMPLE_CREATED

        result = await call_tool(
            (client, mock),
            "create_pulse",
            {
                "name": "Suspicious IPs",
                "indicators": [{"indicator": "1.2.3.4", "type": "IPv4"}],
                "tlp": "green",
            },
        )

        assert result["id"] == "new123abc456def789ghi012"
        assert result["name"] == "Suspicious IPs"
        assert result["tlp"] == "green"
        mock.create_pulse.assert_called_once_with(
            name="Suspicious IPs",
            description="",
            indicators=[{"indicator": "1.2.3.4", "type": "IPv4"}],
            tags=[],
            references=[],
            tlp="green",
            public=True,
        )

    async def test_api_error(self, tool_client) -> None:
        client, mock = tool_client
        mock.create_pulse.side_effect = OTXAPIError(
            "OTX bad request: invalid indicator"
        )

        error_text = await call_tool_expect_error(
            (client, mock),
            "create_pulse",
            {"name": "Valid Name Here"},
        )
        assert "bad request" in error_text

    async def test_tlp_red_public_rejected(self, tool_client) -> None:
        _, mock = tool_client
        error_text = await call_tool_expect_error(
            tool_client,
            "create_pulse",
            {"name": "Test Pulse Name", "tlp": "red", "public": True},
        )
        assert "public=False" in error_text
        mock.create_pulse.assert_not_called()

    async def test_tlp_amber_public_rejected(self, tool_client) -> None:
        _, mock = tool_client
        error_text = await call_tool_expect_error(
            tool_client,
            "create_pulse",
            {"name": "Test Pulse Name", "tlp": "amber", "public": True},
        )
        assert "public=False" in error_text
        mock.create_pulse.assert_not_called()
