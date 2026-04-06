"""Integration tests for OTX MCP tools.

Uses the ``tool_client`` fixture from ``conftest.py`` which patches
``get_client`` in all auto-discovered tool modules and runs the FastMCP
lifespan with a mocked SDK.
"""

import pytest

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
