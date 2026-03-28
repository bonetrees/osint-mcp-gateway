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
