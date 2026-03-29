"""Integration tests for tools via FastMCP client."""

import httpx
import pytest

from ripestat_mcp.client import RIPEStatAPIError

from .conftest import call_tool, call_tool_expect_error


# ---------------------------------------------------------------------------
# routing_status
# ---------------------------------------------------------------------------


class TestRoutingStatus:
    """Integration tests for the routing_status tool."""

    @pytest.mark.asyncio
    async def test_success(self, tool_client) -> None:
        client, mock = tool_client
        mock.query.return_value = {
            "resource": "3333",
            "query_time": "2026-03-24T16:00:00",
            "first_seen": {
                "prefix": "193.0.0.0/22",
                "origin": "3333",
                "time": "2000-08-18",
            },
            "last_seen": {
                "prefix": "193.0.20.0/23",
                "origin": "3333",
                "time": "2026-03-24",
            },
            "visibility": {
                "v4": {"ris_peers_seeing": 328, "total_ris_peers": 328},
            },
            "announced_space": {"v4": {"prefixes": 6, "ips": 4608}},
            "observed_neighbours": 881,
        }
        result = await call_tool(tool_client, "routing_status", {"resource": "3333"})
        assert result["resource"] == "3333"
        assert result["observed_neighbours"] == 881
        mock.query.assert_called_once_with("routing-status", {"resource": "3333"})

    @pytest.mark.asyncio
    async def test_api_error(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = RIPEStatAPIError("test error")
        error = await call_tool_expect_error(
            tool_client, "routing_status", {"resource": "3333"}
        )
        assert "routing-status" in error

    @pytest.mark.asyncio
    async def test_timeout(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = httpx.TimeoutException("timeout")
        error = await call_tool_expect_error(
            tool_client, "routing_status", {"resource": "3333"}
        )
        assert "timed out" in error

    @pytest.mark.asyncio
    async def test_http_status_error(self, tool_client) -> None:
        _, mock = tool_client
        request = httpx.Request("GET", "https://stat.ripe.net")
        response = httpx.Response(500, request=request)
        mock.query.side_effect = httpx.HTTPStatusError(
            "server error", request=request, response=response
        )
        error = await call_tool_expect_error(
            tool_client, "routing_status", {"resource": "3333"}
        )
        assert "500" in error

    @pytest.mark.asyncio
    async def test_with_prefix(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "193.0.0.0/21",
            "query_time": "",
            "origins": [{"origin": 3333, "route_objects": []}],
        }
        result = await call_tool(
            tool_client, "routing_status", {"resource": "193.0.0.0/21"}
        )
        assert result["resource"] == "193.0.0.0/21"
        mock.query.assert_called_once_with(
            "routing-status", {"resource": "193.0.0.0/21"}
        )


# ---------------------------------------------------------------------------
# asn_neighbours
# ---------------------------------------------------------------------------


class TestAsnNeighbours:
    """Integration tests for the asn_neighbours tool."""

    @pytest.mark.asyncio
    async def test_success(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "3333",
            "query_endtime": "2026-03-24T16:00:00",
            "neighbour_counts": {"left": 2, "right": 1, "unique": 3, "uncertain": 0},
            "neighbours": [
                {
                    "asn": 1103,
                    "type": "left",
                    "power": 100,
                    "v4_peers": 50,
                    "v6_peers": 10,
                },
                {
                    "asn": 2914,
                    "type": "left",
                    "power": 200,
                    "v4_peers": 60,
                    "v6_peers": 20,
                },
                {
                    "asn": 5511,
                    "type": "right",
                    "power": 50,
                    "v4_peers": 30,
                    "v6_peers": 5,
                },
            ],
        }
        result = await call_tool(tool_client, "asn_neighbours", {"resource": "3333"})
        assert len(result["top_left_neighbours"]) == 2
        assert result["top_left_neighbours"][0]["asn"] == 2914  # highest power first

    @pytest.mark.asyncio
    async def test_api_error(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = RIPEStatAPIError("test error")
        error = await call_tool_expect_error(
            tool_client, "asn_neighbours", {"resource": "3333"}
        )
        assert "asn-neighbours" in error

    @pytest.mark.asyncio
    async def test_timeout(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = httpx.TimeoutException("timeout")
        error = await call_tool_expect_error(
            tool_client, "asn_neighbours", {"resource": "3333"}
        )
        assert "timed out" in error

    @pytest.mark.asyncio
    async def test_http_status_error(self, tool_client) -> None:
        _, mock = tool_client
        request = httpx.Request("GET", "https://stat.ripe.net")
        response = httpx.Response(502, request=request)
        mock.query.side_effect = httpx.HTTPStatusError(
            "bad gateway", request=request, response=response
        )
        error = await call_tool_expect_error(
            tool_client, "asn_neighbours", {"resource": "3333"}
        )
        assert "502" in error

    @pytest.mark.asyncio
    async def test_with_as_prefix(self, tool_client) -> None:
        """AS prefix should be stripped by validation."""
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "3333",
            "query_endtime": "",
            "neighbour_counts": {},
            "neighbours": [],
        }
        result = await call_tool(tool_client, "asn_neighbours", {"resource": "AS3333"})
        assert result["resource"] == "3333"
        mock.query.assert_called_once_with("asn-neighbours", {"resource": "3333"})


# ---------------------------------------------------------------------------
# as_routing_consistency
# ---------------------------------------------------------------------------


class TestAsRoutingConsistency:
    """Integration tests for the as_routing_consistency tool."""

    @pytest.mark.asyncio
    async def test_success(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "3333",
            "authority": "ripe",
            "prefixes": [
                {
                    "prefix": "193.0.0.0/21",
                    "in_bgp": True,
                    "in_whois": True,
                    "irr_sources": ["RIPE"],
                },
            ],
            "imports": [{"peer": 1103, "in_bgp": True, "in_whois": True}],
            "exports": [{"peer": 1103, "in_bgp": True, "in_whois": False}],
        }
        result = await call_tool(
            tool_client, "as_routing_consistency", {"resource": "3333"}
        )
        assert result["authority"] == "ripe"
        assert len(result["prefixes"]) == 1
        assert result["exports_summary"]["bgp_only"] == 1

    @pytest.mark.asyncio
    async def test_api_error(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = RIPEStatAPIError("test error")
        error = await call_tool_expect_error(
            tool_client, "as_routing_consistency", {"resource": "3333"}
        )
        assert "as-routing-consistency" in error

    @pytest.mark.asyncio
    async def test_timeout(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = httpx.TimeoutException("timeout")
        error = await call_tool_expect_error(
            tool_client, "as_routing_consistency", {"resource": "3333"}
        )
        assert "timed out" in error

    @pytest.mark.asyncio
    async def test_http_status_error(self, tool_client) -> None:
        _, mock = tool_client
        request = httpx.Request("GET", "https://stat.ripe.net")
        response = httpx.Response(503, request=request)
        mock.query.side_effect = httpx.HTTPStatusError(
            "service unavailable", request=request, response=response
        )
        error = await call_tool_expect_error(
            tool_client, "as_routing_consistency", {"resource": "3333"}
        )
        assert "503" in error


# ---------------------------------------------------------------------------
# looking_glass
# ---------------------------------------------------------------------------


class TestLookingGlass:
    """Integration tests for the looking_glass tool."""

    @pytest.mark.asyncio
    async def test_success(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "rrcs": [
                {
                    "rrc": "RRC00",
                    "location": "Amsterdam",
                    "peers": [
                        {
                            "asn_origin": "3333",
                            "as_path": "34854 1299 3333",
                            "community": "1299:30000",
                            "largeCommunity": "",
                            "extendedCommunity": "",
                            "last_updated": "2026-03-24T12:00:00",
                            "prefix": "193.0.0.0/21",
                            "peer": "2.56.11.1",
                            "origin": "IGP",
                            "next_hop": "2.56.11.1",
                        }
                    ],
                }
            ]
        }
        result = await call_tool(
            tool_client, "looking_glass", {"resource": "193.0.0.0/21"}
        )
        assert result["resource"] == "193.0.0.0/21"
        assert result["total_rrcs"] == 1
        assert result["rrcs"][0]["rrc"] == "RRC00"

    @pytest.mark.asyncio
    async def test_api_error(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = RIPEStatAPIError("test error")
        error = await call_tool_expect_error(
            tool_client, "looking_glass", {"resource": "193.0.0.0/21"}
        )
        assert "looking-glass" in error

    @pytest.mark.asyncio
    async def test_timeout(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = httpx.TimeoutException("timeout")
        error = await call_tool_expect_error(
            tool_client, "looking_glass", {"resource": "193.0.0.0/21"}
        )
        assert "timed out" in error

    @pytest.mark.asyncio
    async def test_http_status_error(self, tool_client) -> None:
        _, mock = tool_client
        request = httpx.Request("GET", "https://stat.ripe.net")
        response = httpx.Response(500, request=request)
        mock.query.side_effect = httpx.HTTPStatusError(
            "server error", request=request, response=response
        )
        error = await call_tool_expect_error(
            tool_client, "looking_glass", {"resource": "193.0.0.0/21"}
        )
        assert "500" in error


# ---------------------------------------------------------------------------
# bgp_updates
# ---------------------------------------------------------------------------


class TestBgpUpdates:
    """Integration tests for the bgp_updates tool."""

    @pytest.mark.asyncio
    async def test_success(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "3333",
            "query_starttime": "2026-03-24T12:00:00",
            "query_endtime": "2026-03-24T13:00:00",
            "nr_updates": 2,
            "updates": [
                {
                    "seq": 1,
                    "timestamp": "2026-03-24T12:01:00",
                    "type": "A",
                    "attrs": {
                        "source_id": "01-peer1",
                        "target_prefix": "193.0.0.0/21",
                        "path": [34854, 1299, 3333],
                        "community": [],
                    },
                },
                {
                    "seq": 2,
                    "timestamp": "2026-03-24T12:02:00",
                    "type": "W",
                    "attrs": {
                        "source_id": "01-peer2",
                        "target_prefix": "193.0.0.0/21",
                        "path": [],
                        "community": [],
                    },
                },
            ],
        }
        result = await call_tool(tool_client, "bgp_updates", {"resource": "3333"})
        assert result["total_updates"] == 2
        assert len(result["updates"]) == 2

    @pytest.mark.asyncio
    async def test_default_time_window(self, tool_client) -> None:
        """When no starttime/endtime provided, tool should set defaults."""
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "3333",
            "query_starttime": "",
            "query_endtime": "",
            "nr_updates": 0,
            "updates": [],
        }
        await call_tool(tool_client, "bgp_updates", {"resource": "3333"})
        call_args = mock.query.call_args
        params = call_args[0][1]
        assert "starttime" in params
        assert "endtime" in params
        assert params["starttime"] is not None
        assert params["endtime"] is not None

    @pytest.mark.asyncio
    async def test_custom_time_window(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "3333",
            "query_starttime": "2024-01-15T00:00:00",
            "query_endtime": "2024-01-15T01:00:00",
            "nr_updates": 0,
            "updates": [],
        }
        await call_tool(
            tool_client,
            "bgp_updates",
            {
                "resource": "3333",
                "starttime": "2024-01-15T00:00:00",
                "endtime": "2024-01-15T01:00:00",
            },
        )
        call_args = mock.query.call_args
        params = call_args[0][1]
        assert params["starttime"] == "2024-01-15T00:00:00"
        assert params["endtime"] == "2024-01-15T01:00:00"

    @pytest.mark.asyncio
    async def test_api_error(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = RIPEStatAPIError("test error")
        error = await call_tool_expect_error(
            tool_client, "bgp_updates", {"resource": "3333"}
        )
        assert "bgp-updates" in error

    @pytest.mark.asyncio
    async def test_timeout(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = httpx.TimeoutException("timeout")
        error = await call_tool_expect_error(
            tool_client, "bgp_updates", {"resource": "3333"}
        )
        assert "timed out" in error

    @pytest.mark.asyncio
    async def test_http_status_error(self, tool_client) -> None:
        _, mock = tool_client
        request = httpx.Request("GET", "https://stat.ripe.net")
        response = httpx.Response(429, request=request)
        mock.query.side_effect = httpx.HTTPStatusError(
            "too many requests", request=request, response=response
        )
        error = await call_tool_expect_error(
            tool_client, "bgp_updates", {"resource": "3333"}
        )
        assert "429" in error


# ---------------------------------------------------------------------------
# Phase 3: Prefix / Network tools
# ---------------------------------------------------------------------------


class TestNetworkInfo:
    """Integration tests for the network_info tool."""

    @pytest.mark.asyncio
    async def test_success(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {"prefix": "8.8.8.0/24", "asns": ["15169"]}
        result = await call_tool(tool_client, "network_info", {"resource": "8.8.8.8"})
        assert result["resource"] == "8.8.8.8"
        assert result["prefix"] == "8.8.8.0/24"
        mock.query.assert_called_once_with("network-info", {"resource": "8.8.8.8"})

    @pytest.mark.asyncio
    async def test_api_error(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = RIPEStatAPIError("test error")
        error = await call_tool_expect_error(
            tool_client, "network_info", {"resource": "8.8.8.8"}
        )
        assert "network-info" in error

    @pytest.mark.asyncio
    async def test_timeout(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = httpx.TimeoutException("timeout")
        error = await call_tool_expect_error(
            tool_client, "network_info", {"resource": "8.8.8.8"}
        )
        assert "timed out" in error

    @pytest.mark.asyncio
    async def test_http_status_error(self, tool_client) -> None:
        _, mock = tool_client
        request = httpx.Request("GET", "https://stat.ripe.net")
        response = httpx.Response(500, request=request)
        mock.query.side_effect = httpx.HTTPStatusError(
            "server error", request=request, response=response
        )
        error = await call_tool_expect_error(
            tool_client, "network_info", {"resource": "8.8.8.8"}
        )
        assert "500" in error


class TestAnnouncedPrefixes:
    """Integration tests for the announced_prefixes tool."""

    @pytest.mark.asyncio
    async def test_success(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "3333",
            "query_endtime": "2026-03-24T16:00:00",
            "prefixes": [
                {"prefix": "193.0.0.0/21", "timelines": []},
                {"prefix": "193.0.10.0/23", "timelines": []},
            ],
        }
        result = await call_tool(
            tool_client, "announced_prefixes", {"resource": "3333"}
        )
        assert result["total_prefixes"] == 2
        assert "193.0.0.0/21" in result["prefixes"]

    @pytest.mark.asyncio
    async def test_as_prefix_stripped(self, tool_client) -> None:
        """AS prefix should be stripped by ASNStr validation."""
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "3333",
            "query_endtime": "",
            "prefixes": [],
        }
        await call_tool(tool_client, "announced_prefixes", {"resource": "AS3333"})
        mock.query.assert_called_once_with("announced-prefixes", {"resource": "3333"})

    @pytest.mark.asyncio
    async def test_api_error(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = RIPEStatAPIError("test error")
        error = await call_tool_expect_error(
            tool_client, "announced_prefixes", {"resource": "3333"}
        )
        assert "announced-prefixes" in error

    @pytest.mark.asyncio
    async def test_timeout(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = httpx.TimeoutException("timeout")
        error = await call_tool_expect_error(
            tool_client, "announced_prefixes", {"resource": "3333"}
        )
        assert "timed out" in error

    @pytest.mark.asyncio
    async def test_http_status_error(self, tool_client) -> None:
        _, mock = tool_client
        request = httpx.Request("GET", "https://stat.ripe.net")
        response = httpx.Response(503, request=request)
        mock.query.side_effect = httpx.HTTPStatusError(
            "service unavailable", request=request, response=response
        )
        error = await call_tool_expect_error(
            tool_client, "announced_prefixes", {"resource": "3333"}
        )
        assert "503" in error


class TestRelatedPrefixes:
    """Integration tests for the related_prefixes tool."""

    @pytest.mark.asyncio
    async def test_success(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "193.0.0.0/21",
            "query_time": "2026-03-24T16:00:00",
            "prefixes": [
                {
                    "prefix": "193.0.8.0/23",
                    "origin_asn": "197000",
                    "asn_name": "RIPE-NCC",
                    "relationship": "Adjacency - Right",
                },
            ],
        }
        result = await call_tool(
            tool_client, "related_prefixes", {"resource": "193.0.0.0/21"}
        )
        assert result["total_prefixes"] == 1
        assert result["prefixes"][0]["relationship"] == "Adjacency - Right"

    @pytest.mark.asyncio
    async def test_api_error(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = RIPEStatAPIError("test error")
        error = await call_tool_expect_error(
            tool_client, "related_prefixes", {"resource": "193.0.0.0/21"}
        )
        assert "related-prefixes" in error

    @pytest.mark.asyncio
    async def test_timeout(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = httpx.TimeoutException("timeout")
        error = await call_tool_expect_error(
            tool_client, "related_prefixes", {"resource": "193.0.0.0/21"}
        )
        assert "timed out" in error

    @pytest.mark.asyncio
    async def test_http_status_error(self, tool_client) -> None:
        _, mock = tool_client
        request = httpx.Request("GET", "https://stat.ripe.net")
        response = httpx.Response(502, request=request)
        mock.query.side_effect = httpx.HTTPStatusError(
            "bad gateway", request=request, response=response
        )
        error = await call_tool_expect_error(
            tool_client, "related_prefixes", {"resource": "193.0.0.0/21"}
        )
        assert "502" in error


class TestVisibility:
    """Integration tests for the visibility tool."""

    @pytest.mark.asyncio
    async def test_success(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "193.0.0.0/21",
            "query_time": "2026-03-24T16:00:00",
            "visibilities": [
                {
                    "probe": {
                        "name": "RRC00",
                        "city": "Amsterdam",
                        "country": "Netherlands",
                        "ixp": "AMS-IX",
                        "latitude": 0.0,
                        "longitude": 0.0,
                        "ipv4_peer_count": 40,
                        "ipv6_peer_count": 0,
                    },
                    "ipv4_full_table_peer_count": 40,
                    "ipv4_full_table_peers_not_seeing": [],
                    "ipv6_full_table_peer_count": 0,
                    "ipv6_full_table_peers_not_seeing": [],
                },
            ],
        }
        result = await call_tool(
            tool_client, "visibility", {"resource": "193.0.0.0/21"}
        )
        assert result["total_rrcs"] == 1
        assert result["summary"]["ipv4_full_visibility"] == 1
        assert result["rrcs"][0]["ipv4_peers_seeing"] == 40

    @pytest.mark.asyncio
    async def test_api_error(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = RIPEStatAPIError("test error")
        error = await call_tool_expect_error(
            tool_client, "visibility", {"resource": "193.0.0.0/21"}
        )
        assert "visibility" in error

    @pytest.mark.asyncio
    async def test_timeout(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = httpx.TimeoutException("timeout")
        error = await call_tool_expect_error(
            tool_client, "visibility", {"resource": "193.0.0.0/21"}
        )
        assert "timed out" in error

    @pytest.mark.asyncio
    async def test_http_status_error(self, tool_client) -> None:
        _, mock = tool_client
        request = httpx.Request("GET", "https://stat.ripe.net")
        response = httpx.Response(500, request=request)
        mock.query.side_effect = httpx.HTTPStatusError(
            "server error", request=request, response=response
        )
        error = await call_tool_expect_error(
            tool_client, "visibility", {"resource": "193.0.0.0/21"}
        )
        assert "500" in error


# ---------------------------------------------------------------------------
# Phase 4: Registration / Allocation tools
# ---------------------------------------------------------------------------


class TestRir:
    """Integration tests for the rir tool."""

    @pytest.mark.asyncio
    async def test_success(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "8.8.8.8/32",
            "query_endtime": "2026-03-26T00:00:00",
            "rirs": [
                {"rir": "ARIN", "first_time": "2026-03-26", "last_time": "2026-03-26"},
            ],
        }
        result = await call_tool(tool_client, "rir", {"resource": "8.8.8.8"})
        assert result["rirs"][0]["rir"] == "ARIN"
        mock.query.assert_called_once_with("rir", {"resource": "8.8.8.8"})

    @pytest.mark.asyncio
    async def test_api_error(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = RIPEStatAPIError("test error")
        error = await call_tool_expect_error(
            tool_client, "rir", {"resource": "8.8.8.8"}
        )
        assert "rir" in error

    @pytest.mark.asyncio
    async def test_timeout(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = httpx.TimeoutException("timeout")
        error = await call_tool_expect_error(
            tool_client, "rir", {"resource": "8.8.8.8"}
        )
        assert "timed out" in error

    @pytest.mark.asyncio
    async def test_http_status_error(self, tool_client) -> None:
        _, mock = tool_client
        request = httpx.Request("GET", "https://stat.ripe.net")
        response = httpx.Response(500, request=request)
        mock.query.side_effect = httpx.HTTPStatusError(
            "server error", request=request, response=response
        )
        error = await call_tool_expect_error(
            tool_client, "rir", {"resource": "8.8.8.8"}
        )
        assert "500" in error


class TestRirGeo:
    """Integration tests for the rir_geo tool."""

    @pytest.mark.asyncio
    async def test_success(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "located_resources": [{"resource": "8.8.8.0/24", "location": "US"}],
            "result_time": "2026-03-26T00:00:00",
            "parameters": {"resource": "8.8.8.8"},
        }
        result = await call_tool(tool_client, "rir_geo", {"resource": "8.8.8.8"})
        assert result["locations"][0]["country"] == "US"
        mock.query.assert_called_once_with("rir-geo", {"resource": "8.8.8.8"})

    @pytest.mark.asyncio
    async def test_api_error(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = RIPEStatAPIError("test error")
        error = await call_tool_expect_error(
            tool_client, "rir_geo", {"resource": "8.8.8.8"}
        )
        assert "rir-geo" in error

    @pytest.mark.asyncio
    async def test_timeout(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = httpx.TimeoutException("timeout")
        error = await call_tool_expect_error(
            tool_client, "rir_geo", {"resource": "8.8.8.8"}
        )
        assert "timed out" in error

    @pytest.mark.asyncio
    async def test_http_status_error(self, tool_client) -> None:
        _, mock = tool_client
        request = httpx.Request("GET", "https://stat.ripe.net")
        response = httpx.Response(502, request=request)
        mock.query.side_effect = httpx.HTTPStatusError(
            "bad gateway", request=request, response=response
        )
        error = await call_tool_expect_error(
            tool_client, "rir_geo", {"resource": "8.8.8.8"}
        )
        assert "502" in error


class TestIanaRegistryInfo:
    """Integration tests for the iana_registry_info tool."""

    @pytest.mark.asyncio
    async def test_success(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "8.8.8.8",
            "returned": 1,
            "resources": [
                {
                    "resource": "8.0.0.0/8",
                    "type_properties": ["ip", "v4"],
                    "description": "Administered by ARIN",
                    "details": {"WHOIS": "whois.arin.net"},
                    "source": "IANA IPv4 Registry",
                },
            ],
        }
        result = await call_tool(
            tool_client, "iana_registry_info", {"resource": "8.8.8.8"}
        )
        assert result["total_entries"] == 1
        assert result["entries"][0]["whois_server"] == "whois.arin.net"
        mock.query.assert_called_once_with(
            "iana-registry-info", {"resource": "8.8.8.8"}
        )

    @pytest.mark.asyncio
    async def test_api_error(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = RIPEStatAPIError("test error")
        error = await call_tool_expect_error(
            tool_client, "iana_registry_info", {"resource": "8.8.8.8"}
        )
        assert "iana-registry-info" in error

    @pytest.mark.asyncio
    async def test_timeout(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = httpx.TimeoutException("timeout")
        error = await call_tool_expect_error(
            tool_client, "iana_registry_info", {"resource": "8.8.8.8"}
        )
        assert "timed out" in error

    @pytest.mark.asyncio
    async def test_http_status_error(self, tool_client) -> None:
        _, mock = tool_client
        request = httpx.Request("GET", "https://stat.ripe.net")
        response = httpx.Response(503, request=request)
        mock.query.side_effect = httpx.HTTPStatusError(
            "service unavailable", request=request, response=response
        )
        error = await call_tool_expect_error(
            tool_client, "iana_registry_info", {"resource": "8.8.8.8"}
        )
        assert "503" in error


class TestAddressSpaceHierarchy:
    """Integration tests for the address_space_hierarchy tool."""

    @pytest.mark.asyncio
    async def test_success(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "193.0.0.0/21",
            "rir": "ripe",
            "query_time": "2026-03-28T00:00:00",
            "exact": [
                {
                    "inetnum": "193.0.0.0 - 193.0.7.255",
                    "netname": "RIPE-NCC",
                    "descr": "RIPE NCC",
                    "country": "NL",
                    "status": "ASSIGNED PA",
                    "created": "2003-01-01",
                    "last-modified": "2026-01-01",
                },
            ],
            "less_specific": [],
            "more_specific": [],
        }
        result = await call_tool(
            tool_client, "address_space_hierarchy", {"resource": "193.0.0.0/21"}
        )
        assert result["rir"] == "ripe"
        assert len(result["exact"]) == 1
        assert result["exact"][0]["netname"] == "RIPE-NCC"
        mock.query.assert_called_once_with(
            "address-space-hierarchy", {"resource": "193.0.0.0/21"}
        )

    @pytest.mark.asyncio
    async def test_success_empty_exact(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "8.8.8.0/24",
            "rir": "arin",
            "query_time": "",
            "exact": [],
            "less_specific": [],
            "more_specific": [],
        }
        result = await call_tool(
            tool_client, "address_space_hierarchy", {"resource": "8.8.8.0/24"}
        )
        assert result["exact"] == []
        assert result["total_exact"] == 0

    @pytest.mark.asyncio
    async def test_api_error(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = RIPEStatAPIError("test error")
        error = await call_tool_expect_error(
            tool_client, "address_space_hierarchy", {"resource": "193.0.0.0/21"}
        )
        assert "address-space-hierarchy" in error

    @pytest.mark.asyncio
    async def test_timeout(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = httpx.TimeoutException("timeout")
        error = await call_tool_expect_error(
            tool_client, "address_space_hierarchy", {"resource": "193.0.0.0/21"}
        )
        assert "timed out" in error

    @pytest.mark.asyncio
    async def test_http_status_error(self, tool_client) -> None:
        _, mock = tool_client
        request = httpx.Request("GET", "https://stat.ripe.net")
        response = httpx.Response(500, request=request)
        mock.query.side_effect = httpx.HTTPStatusError(
            "server error", request=request, response=response
        )
        error = await call_tool_expect_error(
            tool_client, "address_space_hierarchy", {"resource": "193.0.0.0/21"}
        )
        assert "500" in error


class TestHistoricalWhois:
    """Integration tests for the historical_whois tool."""

    @pytest.mark.asyncio
    async def test_success(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "193.0.0.0/21",
            "database": "RIPE",
            "type": "inetnum",
            "num_versions": 17,
            "versions": [
                {"version": 19, "from_time": "2026-03-19", "to_time": "2026-03-28"},
            ],
        }
        result = await call_tool(
            tool_client, "historical_whois", {"resource": "193.0.0.0/21"}
        )
        assert result["database"] == "RIPE"
        assert result["object_type"] == "inetnum"
        assert result["num_versions"] == 17
        mock.query.assert_called_once_with(
            "historical-whois", {"resource": "193.0.0.0/21"}
        )

    @pytest.mark.asyncio
    async def test_success_empty_versions(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "8.8.8.8",
            "database": "",
            "type": "",
            "num_versions": 0,
            "versions": [],
        }
        result = await call_tool(
            tool_client, "historical_whois", {"resource": "8.8.8.8"}
        )
        assert result["versions"] == []
        assert result["num_versions"] == 0

    @pytest.mark.asyncio
    async def test_api_error(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = RIPEStatAPIError("test error")
        error = await call_tool_expect_error(
            tool_client, "historical_whois", {"resource": "193.0.0.0/21"}
        )
        assert "historical-whois" in error

    @pytest.mark.asyncio
    async def test_timeout(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = httpx.TimeoutException("timeout")
        error = await call_tool_expect_error(
            tool_client, "historical_whois", {"resource": "193.0.0.0/21"}
        )
        assert "timed out" in error

    @pytest.mark.asyncio
    async def test_http_status_error(self, tool_client) -> None:
        _, mock = tool_client
        request = httpx.Request("GET", "https://stat.ripe.net")
        response = httpx.Response(429, request=request)
        mock.query.side_effect = httpx.HTTPStatusError(
            "too many requests", request=request, response=response
        )
        error = await call_tool_expect_error(
            tool_client, "historical_whois", {"resource": "193.0.0.0/21"}
        )
        assert "429" in error


# ---------------------------------------------------------------------------
# Phase 5: DNS tools
# ---------------------------------------------------------------------------


class TestReverseDnsIp:
    """Integration tests for the reverse_dns_ip tool."""

    @pytest.mark.asyncio
    async def test_success(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "8.8.8.8",
            "query_time": "2026-03-29T16:00:00",
            "result": ["dns.google"],
        }
        result = await call_tool(tool_client, "reverse_dns_ip", {"resource": "8.8.8.8"})
        assert result["hostnames"] == ["dns.google"]
        mock.query.assert_called_once_with("reverse-dns-ip", {"resource": "8.8.8.8"})

    @pytest.mark.asyncio
    async def test_api_error(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = RIPEStatAPIError("test error")
        error = await call_tool_expect_error(
            tool_client, "reverse_dns_ip", {"resource": "8.8.8.8"}
        )
        assert "reverse-dns-ip" in error

    @pytest.mark.asyncio
    async def test_timeout(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = httpx.TimeoutException("timeout")
        error = await call_tool_expect_error(
            tool_client, "reverse_dns_ip", {"resource": "8.8.8.8"}
        )
        assert "timed out" in error

    @pytest.mark.asyncio
    async def test_http_status_error(self, tool_client) -> None:
        _, mock = tool_client
        request = httpx.Request("GET", "https://stat.ripe.net")
        response = httpx.Response(500, request=request)
        mock.query.side_effect = httpx.HTTPStatusError(
            "server error", request=request, response=response
        )
        error = await call_tool_expect_error(
            tool_client, "reverse_dns_ip", {"resource": "8.8.8.8"}
        )
        assert "500" in error


class TestDnsChain:
    """Integration tests for the dns_chain tool."""

    @pytest.mark.asyncio
    async def test_success(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "ripe.net",
            "query_time": "2026-03-29T16:00:00",
            "forward_nodes": {"ripe.net": ["193.0.11.51"]},
            "reverse_nodes": {"193.0.11.51": []},
            "authoritative_nameservers": ["ns1.ripe.net"],
            "nameservers": ["193.0.19.101"],
        }
        result = await call_tool(tool_client, "dns_chain", {"resource": "ripe.net"})
        assert "ripe.net" in result["forward_nodes"]
        mock.query.assert_called_once_with("dns-chain", {"resource": "ripe.net"})

    @pytest.mark.asyncio
    async def test_api_error(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = RIPEStatAPIError("test error")
        error = await call_tool_expect_error(
            tool_client, "dns_chain", {"resource": "ripe.net"}
        )
        assert "dns-chain" in error

    @pytest.mark.asyncio
    async def test_timeout(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = httpx.TimeoutException("timeout")
        error = await call_tool_expect_error(
            tool_client, "dns_chain", {"resource": "ripe.net"}
        )
        assert "timed out" in error

    @pytest.mark.asyncio
    async def test_http_status_error(self, tool_client) -> None:
        _, mock = tool_client
        request = httpx.Request("GET", "https://stat.ripe.net")
        response = httpx.Response(502, request=request)
        mock.query.side_effect = httpx.HTTPStatusError(
            "bad gateway", request=request, response=response
        )
        error = await call_tool_expect_error(
            tool_client, "dns_chain", {"resource": "ripe.net"}
        )
        assert "502" in error


class TestReverseDnsConsistency:
    """Integration tests for the reverse_dns_consistency tool."""

    @pytest.mark.asyncio
    async def test_success(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "193.0.0.0/21",
            "query_time": "2026-03-29T16:00:00",
            "source": "input",
            "prefixes": {
                "ipv4": {
                    "193.0.0.0/21": {
                        "complete": True,
                        "domains": [
                            {
                                "domain": "0.0.193.in-addr.arpa",
                                "prefix": "193.0.0.0/24",
                                "found": True,
                            },
                        ],
                    }
                },
                "ipv6": {},
            },
        }
        result = await call_tool(
            tool_client, "reverse_dns_consistency", {"resource": "193.0.0.0/21"}
        )
        assert len(result["prefixes"]) == 1
        mock.query.assert_called_once_with(
            "reverse-dns-consistency", {"resource": "193.0.0.0/21"}
        )

    @pytest.mark.asyncio
    async def test_api_error(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = RIPEStatAPIError("test error")
        error = await call_tool_expect_error(
            tool_client, "reverse_dns_consistency", {"resource": "193.0.0.0/21"}
        )
        assert "reverse-dns-consistency" in error

    @pytest.mark.asyncio
    async def test_timeout(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = httpx.TimeoutException("timeout")
        error = await call_tool_expect_error(
            tool_client, "reverse_dns_consistency", {"resource": "193.0.0.0/21"}
        )
        assert "timed out" in error

    @pytest.mark.asyncio
    async def test_http_status_error(self, tool_client) -> None:
        _, mock = tool_client
        request = httpx.Request("GET", "https://stat.ripe.net")
        response = httpx.Response(503, request=request)
        mock.query.side_effect = httpx.HTTPStatusError(
            "service unavailable", request=request, response=response
        )
        error = await call_tool_expect_error(
            tool_client, "reverse_dns_consistency", {"resource": "193.0.0.0/21"}
        )
        assert "503" in error


class TestReverseDns:
    """Integration tests for the reverse_dns tool."""

    @pytest.mark.asyncio
    async def test_success(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "193.0.0.0/21",
            "query_time": "2026-03-29T16:00:00",
            "delegations": [
                [
                    {"key": "domain", "value": "0.0.193.in-addr.arpa"},
                    {"key": "descr", "value": "Test"},
                    {"key": "nserver", "value": "ns1.ripe.net"},
                    {"key": "nserver", "value": "ns2.ripe.net"},
                    {"key": "created", "value": "2020-01-01T00:00:00Z"},
                    {"key": "last-modified", "value": "2026-01-01T00:00:00Z"},
                    {"key": "source", "value": "RIPE"},
                ],
            ],
        }
        result = await call_tool(
            tool_client, "reverse_dns", {"resource": "193.0.0.0/21"}
        )
        assert result["total_delegations"] == 1
        assert result["delegations"][0]["domain"] == "0.0.193.in-addr.arpa"
        assert len(result["delegations"][0]["nameservers"]) == 2
        mock.query.assert_called_once_with("reverse-dns", {"resource": "193.0.0.0/21"})

    @pytest.mark.asyncio
    async def test_api_error(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = RIPEStatAPIError("test error")
        error = await call_tool_expect_error(
            tool_client, "reverse_dns", {"resource": "193.0.0.0/21"}
        )
        assert "reverse-dns" in error

    @pytest.mark.asyncio
    async def test_timeout(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = httpx.TimeoutException("timeout")
        error = await call_tool_expect_error(
            tool_client, "reverse_dns", {"resource": "193.0.0.0/21"}
        )
        assert "timed out" in error

    @pytest.mark.asyncio
    async def test_http_status_error(self, tool_client) -> None:
        _, mock = tool_client
        request = httpx.Request("GET", "https://stat.ripe.net")
        response = httpx.Response(500, request=request)
        mock.query.side_effect = httpx.HTTPStatusError(
            "server error", request=request, response=response
        )
        error = await call_tool_expect_error(
            tool_client, "reverse_dns", {"resource": "193.0.0.0/21"}
        )
        assert "500" in error


class TestDnsBlocklists:
    """Integration tests for the dns_blocklists tool."""

    @pytest.mark.asyncio
    async def test_success_complete(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "blocklists": {
                "spamhaus_zen": {"name": "Spamhaus ZEN", "operator": "Spamhaus"},
            },
            "data": {
                "spamhaus_zen": {"status": "notlisted", "query_time": "2026-03-29"},
            },
            "pending_results": False,
            "parameters": {"resource": "8.8.8.8"},
        }
        result = await call_tool(tool_client, "dns_blocklists", {"resource": "8.8.8.8"})
        assert result["pending_results"] is False
        assert result["listed_count"] == 0
        mock.query.assert_called_once_with("dns-blocklists", {"resource": "8.8.8.8"})

    @pytest.mark.asyncio
    async def test_success_pending(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "blocklists": {
                "spamhaus_zen": {"name": "Spamhaus", "operator": "Spamhaus"}
            },
            "data": {},
            "pending_results": True,
            "parameters": {"resource": "8.8.8.8"},
        }
        result = await call_tool(tool_client, "dns_blocklists", {"resource": "8.8.8.8"})
        assert result["pending_results"] is True
        assert result["checked_blocklists"] == []

    @pytest.mark.asyncio
    async def test_api_error(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = RIPEStatAPIError("test error")
        error = await call_tool_expect_error(
            tool_client, "dns_blocklists", {"resource": "8.8.8.8"}
        )
        assert "dns-blocklists" in error

    @pytest.mark.asyncio
    async def test_timeout(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = httpx.TimeoutException("timeout")
        error = await call_tool_expect_error(
            tool_client, "dns_blocklists", {"resource": "8.8.8.8"}
        )
        assert "timed out" in error

    @pytest.mark.asyncio
    async def test_http_status_error(self, tool_client) -> None:
        _, mock = tool_client
        request = httpx.Request("GET", "https://stat.ripe.net")
        response = httpx.Response(500, request=request)
        mock.query.side_effect = httpx.HTTPStatusError(
            "server error", request=request, response=response
        )
        error = await call_tool_expect_error(
            tool_client, "dns_blocklists", {"resource": "8.8.8.8"}
        )
        assert "500" in error


# ---------------------------------------------------------------------------
# Phase 6: Geolocation / Security tools
# ---------------------------------------------------------------------------


class TestMaxmindGeoLite:
    """Integration tests for the maxmind_geo_lite tool."""

    @pytest.mark.asyncio
    async def test_success(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "located_resources": [
                {
                    "resource": "8.8.8.8/32",
                    "locations": [
                        {
                            "country": "US",
                            "city": "",
                            "latitude": 37.751,
                            "longitude": -97.822,
                            "covered_percentage": 100.0,
                            "resources": ["8.8.8.0/23"],
                        }
                    ],
                }
            ],
            "result_time": "2026-03-29T16:00:00",
            "parameters": {"resource": "8.8.8.8"},
        }
        result = await call_tool(
            tool_client, "maxmind_geo_lite", {"resource": "8.8.8.8"}
        )
        assert result["total_locations"] == 1
        assert result["locations"][0]["country"] == "US"
        mock.query.assert_called_once_with("maxmind-geo-lite", {"resource": "8.8.8.8"})

    @pytest.mark.asyncio
    async def test_api_error(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = RIPEStatAPIError("test error")
        error = await call_tool_expect_error(
            tool_client, "maxmind_geo_lite", {"resource": "8.8.8.8"}
        )
        assert "maxmind-geo-lite" in error

    @pytest.mark.asyncio
    async def test_timeout(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = httpx.TimeoutException("timeout")
        error = await call_tool_expect_error(
            tool_client, "maxmind_geo_lite", {"resource": "8.8.8.8"}
        )
        assert "timed out" in error

    @pytest.mark.asyncio
    async def test_http_status_error(self, tool_client) -> None:
        _, mock = tool_client
        request = httpx.Request("GET", "https://stat.ripe.net")
        response = httpx.Response(500, request=request)
        mock.query.side_effect = httpx.HTTPStatusError(
            "server error", request=request, response=response
        )
        error = await call_tool_expect_error(
            tool_client, "maxmind_geo_lite", {"resource": "8.8.8.8"}
        )
        assert "500" in error


class TestRpkiValidation:
    """Integration tests for the rpki_validation tool."""

    @pytest.mark.asyncio
    async def test_success(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "3333",
            "prefix": "193.0.0.0/21",
            "status": "valid",
            "validator": "routinator",
            "validating_roas": [
                {
                    "origin": "3333",
                    "prefix": "193.0.0.0/21",
                    "validity": "valid",
                    "max_length": 21,
                },
            ],
        }
        result = await call_tool(
            tool_client,
            "rpki_validation",
            {"resource": "3333", "prefix": "193.0.0.0/21"},
        )
        assert result["status"] == "valid"
        mock.query.assert_called_once_with(
            "rpki-validation", {"resource": "3333", "prefix": "193.0.0.0/21"}
        )

    @pytest.mark.asyncio
    async def test_missing_prefix_for_asn(self, tool_client) -> None:
        """ASN without prefix should raise ToolError before querying."""
        _, mock = tool_client
        error = await call_tool_expect_error(
            tool_client, "rpki_validation", {"resource": "3333"}
        )
        assert "prefix parameter is required" in error
        mock.query.assert_not_called()

    @pytest.mark.asyncio
    async def test_prefix_ignored_for_prefix_resource(self, tool_client) -> None:
        """When resource is a prefix, the prefix param should be ignored."""
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "193.0.0.0/21",
            "prefix": "193.0.0.0/21",
            "status": "valid",
            "validator": "routinator",
            "validating_roas": [],
        }
        await call_tool(
            tool_client,
            "rpki_validation",
            {"resource": "193.0.0.0/21", "prefix": "10.0.0.0/8"},
        )
        call_args = mock.query.call_args
        assert "prefix" not in call_args[0][1]

    @pytest.mark.asyncio
    async def test_prefix_passed_through(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "3333",
            "prefix": "8.8.8.0/24",
            "status": "unknown",
            "validator": "",
            "validating_roas": [],
        }
        await call_tool(
            tool_client,
            "rpki_validation",
            {"resource": "3333", "prefix": "8.8.8.0/24"},
        )
        call_args = mock.query.call_args
        assert call_args[0][1]["prefix"] == "8.8.8.0/24"

    @pytest.mark.asyncio
    async def test_api_error(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = RIPEStatAPIError("test error")
        error = await call_tool_expect_error(
            tool_client,
            "rpki_validation",
            {"resource": "3333", "prefix": "193.0.0.0/21"},
        )
        assert "rpki-validation" in error

    @pytest.mark.asyncio
    async def test_timeout(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = httpx.TimeoutException("timeout")
        error = await call_tool_expect_error(
            tool_client,
            "rpki_validation",
            {"resource": "3333", "prefix": "193.0.0.0/21"},
        )
        assert "timed out" in error

    @pytest.mark.asyncio
    async def test_http_status_error(self, tool_client) -> None:
        _, mock = tool_client
        request = httpx.Request("GET", "https://stat.ripe.net")
        response = httpx.Response(500, request=request)
        mock.query.side_effect = httpx.HTTPStatusError(
            "server error", request=request, response=response
        )
        error = await call_tool_expect_error(
            tool_client,
            "rpki_validation",
            {"resource": "3333", "prefix": "193.0.0.0/21"},
        )
        assert "500" in error


class TestRpkiHistory:
    """Integration tests for the rpki_history tool."""

    @pytest.mark.asyncio
    async def test_success(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "193.0.0.0/21",
            "timeseries": [
                {
                    "prefix": "193.0.0.0/21",
                    "time": "2026-01-01T00:00:00Z",
                    "vrp_count": 1,
                    "family": 4,
                    "max_length": 21,
                },
            ],
        }
        result = await call_tool(
            tool_client, "rpki_history", {"resource": "193.0.0.0/21"}
        )
        assert result["total_entries"] == 1
        assert result["entries"][0]["prefix"] == "193.0.0.0/21"
        mock.query.assert_called_once_with("rpki-history", {"resource": "193.0.0.0/21"})

    @pytest.mark.asyncio
    async def test_empty_timeseries(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.return_value = {
            "resource": "10.0.0.0/8",
            "timeseries": [],
        }
        result = await call_tool(
            tool_client, "rpki_history", {"resource": "10.0.0.0/8"}
        )
        assert result["entries"] == []
        assert result["total_entries"] == 0

    @pytest.mark.asyncio
    async def test_api_error(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = RIPEStatAPIError("test error")
        error = await call_tool_expect_error(
            tool_client, "rpki_history", {"resource": "193.0.0.0/21"}
        )
        assert "rpki-history" in error

    @pytest.mark.asyncio
    async def test_timeout(self, tool_client) -> None:
        _, mock = tool_client
        mock.query.side_effect = httpx.TimeoutException("timeout")
        error = await call_tool_expect_error(
            tool_client, "rpki_history", {"resource": "193.0.0.0/21"}
        )
        assert "timed out" in error

    @pytest.mark.asyncio
    async def test_http_status_error(self, tool_client) -> None:
        _, mock = tool_client
        request = httpx.Request("GET", "https://stat.ripe.net")
        response = httpx.Response(429, request=request)
        mock.query.side_effect = httpx.HTTPStatusError(
            "too many requests", request=request, response=response
        )
        error = await call_tool_expect_error(
            tool_client, "rpki_history", {"resource": "193.0.0.0/21"}
        )
        assert "429" in error
