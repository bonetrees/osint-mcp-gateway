"""Pure function tests for tool curators."""

from ripestat_mcp.tools.routing_status import _curate_routing_status
from ripestat_mcp.tools.asn_neighbours import _curate_asn_neighbours
from ripestat_mcp.tools.as_routing_consistency import _curate_as_routing_consistency
from ripestat_mcp.tools.looking_glass import _curate_looking_glass
from ripestat_mcp.tools.bgp_updates import _curate_bgp_updates


# ---------------------------------------------------------------------------
# routing_status
# ---------------------------------------------------------------------------


class TestCurateRoutingStatus:
    """Tests for _curate_routing_status."""

    def test_normal_asn_response(self) -> None:
        raw = {
            "resource": "3333",
            "query_time": "2026-03-24T16:00:00",
            "first_seen": {
                "prefix": "193.0.0.0/22",
                "origin": "3333",
                "time": "2000-08-18T08:00:00",
            },
            "last_seen": {
                "prefix": "193.0.20.0/23",
                "origin": "3333",
                "time": "2026-03-24T16:00:00",
            },
            "visibility": {
                "v4": {"ris_peers_seeing": 328, "total_ris_peers": 328},
                "v6": {"ris_peers_seeing": 321, "total_ris_peers": 321},
            },
            "announced_space": {
                "v4": {"prefixes": 6, "ips": 4608},
                "v6": {"prefixes": 1, "48s": 1},
            },
            "observed_neighbours": 881,
        }
        result = _curate_routing_status(raw)
        assert result["resource"] == "3333"
        assert result["first_seen"]["origin_asn"] == "3333"
        assert result["last_seen"]["origin_asn"] == "3333"
        assert result["visibility"]["v4"]["peers_seeing"] == 328
        assert result["visibility"]["v6"]["total_peers"] == 321
        assert result["announced_space"]["v4_prefixes"] == 6
        assert result["announced_space"]["v4_ips"] == 4608
        assert result["announced_space"]["v6_48s"] == 1
        assert result["observed_neighbours"] == 881
        assert "origins" not in result

    def test_prefix_response_with_origins(self) -> None:
        raw = {
            "resource": "193.0.0.0/21",
            "query_time": "2026-03-24T16:00:00",
            "first_seen": {
                "prefix": "193.0.0.0/21",
                "origin": "3333",
                "time": "2000-01-01",
            },
            "last_seen": {
                "prefix": "193.0.0.0/21",
                "origin": "3333",
                "time": "2026-03-24",
            },
            "visibility": {
                "v4": {"ris_peers_seeing": 300, "total_ris_peers": 328},
            },
            "announced_space": {},
            "observed_neighbours": 0,
            "origins": [
                {"origin": 3333, "route_objects": ["193.0.0.0/21AS3333"]},
            ],
        }
        result = _curate_routing_status(raw)
        assert len(result["origins"]) == 1
        assert result["origins"][0]["origin_asn"] == "3333"

    def test_empty_visibility(self) -> None:
        raw = {"resource": "99999", "query_time": "", "visibility": {}}
        result = _curate_routing_status(raw)
        assert result["visibility"]["v4"]["peers_seeing"] == 0
        assert result["visibility"]["v6"]["total_peers"] == 0

    def test_missing_optional_fields(self) -> None:
        raw = {"resource": "12345"}
        result = _curate_routing_status(raw)
        assert result["resource"] == "12345"
        assert result["first_seen"]["prefix"] == ""
        assert result["announced_space"]["v4_prefixes"] == 0
        assert "origins" not in result


# ---------------------------------------------------------------------------
# asn_neighbours
# ---------------------------------------------------------------------------


class TestCurateAsnNeighbours:
    """Tests for _curate_asn_neighbours."""

    def _make_neighbour(self, asn: int, ntype: str, power: int) -> dict:
        return {
            "asn": asn,
            "type": ntype,
            "power": power,
            "v4_peers": 100,
            "v6_peers": 50,
        }

    def test_normal_response(self) -> None:
        neighbours = [self._make_neighbour(i, "left", i * 10) for i in range(1, 31)] + [
            self._make_neighbour(i, "right", i * 5) for i in range(1, 6)
        ]
        raw = {
            "resource": "3333",
            "query_endtime": "2026-03-24T16:00:00",
            "neighbour_counts": {"left": 30, "right": 5, "unique": 35, "uncertain": 0},
            "neighbours": neighbours,
        }
        result = _curate_asn_neighbours(raw)
        assert len(result["top_left_neighbours"]) == 20
        assert len(result["top_right_neighbours"]) == 5
        assert result["neighbour_counts"]["left"] == 30

    def test_sorting_by_power(self) -> None:
        neighbours = [
            self._make_neighbour(1, "left", 10),
            self._make_neighbour(2, "left", 100),
            self._make_neighbour(3, "left", 50),
        ]
        raw = {
            "resource": "3333",
            "query_endtime": "",
            "neighbour_counts": {},
            "neighbours": neighbours,
        }
        result = _curate_asn_neighbours(raw)
        powers = [n["power"] for n in result["top_left_neighbours"]]
        assert powers == [100, 50, 10]

    def test_empty_neighbours(self) -> None:
        raw = {
            "resource": "99999",
            "query_endtime": "",
            "neighbour_counts": {},
            "neighbours": [],
        }
        result = _curate_asn_neighbours(raw)
        assert result["top_left_neighbours"] == []
        assert result["top_right_neighbours"] == []

    def test_fewer_than_cap(self) -> None:
        neighbours = [self._make_neighbour(i, "left", i) for i in range(1, 6)]
        raw = {
            "resource": "3333",
            "query_endtime": "",
            "neighbour_counts": {},
            "neighbours": neighbours,
        }
        result = _curate_asn_neighbours(raw)
        assert len(result["top_left_neighbours"]) == 5

    def test_type_field_stripped(self) -> None:
        raw = {
            "resource": "3333",
            "query_endtime": "",
            "neighbour_counts": {},
            "neighbours": [self._make_neighbour(1, "left", 10)],
        }
        result = _curate_asn_neighbours(raw)
        assert "type" not in result["top_left_neighbours"][0]


# ---------------------------------------------------------------------------
# as_routing_consistency
# ---------------------------------------------------------------------------


class TestCurateAsRoutingConsistency:
    """Tests for _curate_as_routing_consistency."""

    def test_normal_response(self) -> None:
        raw = {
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
            "imports": [
                {"peer": 1103, "in_bgp": True, "in_whois": True},
                {"peer": 2914, "in_bgp": True, "in_whois": False},
            ],
            "exports": [
                {"peer": 1103, "in_bgp": True, "in_whois": True},
                {"peer": 5511, "in_bgp": False, "in_whois": True},
            ],
        }
        result = _curate_as_routing_consistency(raw)
        assert result["resource"] == "3333"
        assert result["authority"] == "ripe"
        assert len(result["prefixes"]) == 1
        assert result["imports_summary"]["total"] == 2
        assert result["imports_summary"]["in_both"] == 1
        assert result["imports_summary"]["bgp_only"] == 1
        assert len(result["inconsistent_imports"]) == 1
        assert result["inconsistent_imports"][0]["peer_asn"] == 2914
        assert len(result["inconsistent_exports"]) == 1
        assert result["inconsistent_exports"][0]["peer_asn"] == 5511

    def test_all_consistent(self) -> None:
        raw = {
            "resource": "3333",
            "authority": "ripe",
            "prefixes": [],
            "imports": [
                {"peer": 1103, "in_bgp": True, "in_whois": True},
            ],
            "exports": [
                {"peer": 1103, "in_bgp": True, "in_whois": True},
            ],
        }
        result = _curate_as_routing_consistency(raw)
        assert result["inconsistent_imports"] == []
        assert result["inconsistent_exports"] == []
        assert result["imports_summary"]["in_both"] == 1

    def test_empty_arrays(self) -> None:
        raw = {
            "resource": "99999",
            "authority": "",
            "prefixes": [],
            "imports": [],
            "exports": [],
        }
        result = _curate_as_routing_consistency(raw)
        assert result["prefixes"] == []
        assert result["imports_summary"]["total"] == 0
        assert result["exports_summary"]["total"] == 0

    def test_inconsistent_capping(self) -> None:
        imports = [{"peer": i, "in_bgp": True, "in_whois": False} for i in range(30)]
        raw = {
            "resource": "3333",
            "authority": "ripe",
            "prefixes": [],
            "imports": imports,
            "exports": [],
        }
        result = _curate_as_routing_consistency(raw)
        assert len(result["inconsistent_imports"]) == 20
        assert result["imports_summary"]["bgp_only"] == 30

    def test_summary_counts_add_up(self) -> None:
        imports = [
            {"peer": 1, "in_bgp": True, "in_whois": True},
            {"peer": 2, "in_bgp": True, "in_whois": False},
            {"peer": 3, "in_bgp": False, "in_whois": True},
            {"peer": 4, "in_bgp": False, "in_whois": False},
        ]
        raw = {
            "resource": "3333",
            "authority": "ripe",
            "prefixes": [],
            "imports": imports,
            "exports": [],
        }
        result = _curate_as_routing_consistency(raw)
        s = result["imports_summary"]
        assert (
            s["in_both"] + s["bgp_only"] + s["whois_only"] + s["neither"] == s["total"]
        )
        assert s["neither"] == 1

    def test_prefix_capping(self) -> None:
        prefixes = [
            {
                "prefix": f"10.0.{i}.0/24",
                "in_bgp": True,
                "in_whois": True,
                "irr_sources": [],
            }
            for i in range(60)
        ]
        raw = {
            "resource": "3333",
            "authority": "ripe",
            "prefixes": prefixes,
            "imports": [],
            "exports": [],
        }
        result = _curate_as_routing_consistency(raw)
        assert len(result["prefixes"]) == 50
        assert result["total_prefixes"] == 60


# ---------------------------------------------------------------------------
# looking_glass
# ---------------------------------------------------------------------------


class TestCurateLookingGlass:
    """Tests for _curate_looking_glass."""

    def _make_rrc(self, name: str, num_peers: int = 1) -> dict:
        return {
            "rrc": name,
            "location": "Test Location",
            "peers": [
                {
                    "asn_origin": "3333",
                    "as_path": "34854 1299 3333",
                    "community": "1299:30000",
                    "largeCommunity": "",
                    "extendedCommunity": "",
                    "last_updated": "2026-03-24T12:00:00",
                    "prefix": "193.0.0.0/21",
                    "peer": f"10.0.0.{i}",
                    "origin": "IGP",
                    "next_hop": f"10.0.0.{i}",
                    "latest_time": "2026-03-24T13:00:00",
                }
                for i in range(num_peers)
            ],
        }

    def test_normal_response(self) -> None:
        raw = {"rrcs": [self._make_rrc("RRC00"), self._make_rrc("RRC01")]}
        result = _curate_looking_glass(raw, "193.0.0.0/21")
        assert result["resource"] == "193.0.0.0/21"
        assert result["total_rrcs"] == 2
        assert result["total_peers"] == 2
        assert len(result["rrcs"]) == 2
        assert result["rrcs"][0]["rrc"] == "RRC00"

    def test_rrc_capping(self) -> None:
        rrcs = [self._make_rrc(f"RRC{i:02d}") for i in range(15)]
        raw = {"rrcs": rrcs}
        result = _curate_looking_glass(raw, "8.8.8.0/24")
        assert result["total_rrcs"] == 15
        assert len(result["rrcs"]) == 10

    def test_peer_capping(self) -> None:
        raw = {"rrcs": [self._make_rrc("RRC00", num_peers=5)]}
        result = _curate_looking_glass(raw, "8.8.8.8")
        assert result["rrcs"][0]["peer_count"] == 5
        assert len(result["rrcs"][0]["sample_routes"]) == 3

    def test_empty_rrcs(self) -> None:
        raw = {"rrcs": []}
        result = _curate_looking_glass(raw, "10.0.0.0/8")
        assert result["total_rrcs"] == 0
        assert result["total_peers"] == 0
        assert result["rrcs"] == []

    def test_field_renaming(self) -> None:
        raw = {"rrcs": [self._make_rrc("RRC00")]}
        result = _curate_looking_glass(raw, "193.0.0.0/21")
        route = result["rrcs"][0]["sample_routes"][0]
        assert "origin_asn" in route
        assert "asn_origin" not in route

    def test_empty_community_excluded(self) -> None:
        rrc = self._make_rrc("RRC00")
        rrc["peers"][0]["community"] = ""
        raw = {"rrcs": [rrc]}
        result = _curate_looking_glass(raw, "193.0.0.0/21")
        route = result["rrcs"][0]["sample_routes"][0]
        assert "community" not in route

    def test_nonempty_community_included(self) -> None:
        raw = {"rrcs": [self._make_rrc("RRC00")]}
        result = _curate_looking_glass(raw, "193.0.0.0/21")
        route = result["rrcs"][0]["sample_routes"][0]
        assert route["community"] == "1299:30000"


# ---------------------------------------------------------------------------
# bgp_updates
# ---------------------------------------------------------------------------


class TestCurateBgpUpdates:
    """Tests for _curate_bgp_updates."""

    def _make_update(self, seq: int, utype: str = "A") -> dict:
        return {
            "seq": seq,
            "timestamp": f"2026-03-24T12:{seq:02d}:00",
            "type": utype,
            "attrs": {
                "source_id": f"01-peer{seq}",
                "target_prefix": "193.0.0.0/21",
                "path": [34854, 1299, 3333],
                "community": [],
            },
        }

    def test_normal_response(self) -> None:
        raw = {
            "resource": "3333",
            "query_starttime": "2026-03-24T12:00:00",
            "query_endtime": "2026-03-24T13:00:00",
            "nr_updates": 3,
            "updates": [
                self._make_update(1, "A"),
                self._make_update(2, "W"),
                self._make_update(3, "A"),
            ],
        }
        result = _curate_bgp_updates(raw)
        assert result["resource"] == "3333"
        assert result["total_updates"] == 3
        assert len(result["updates"]) == 3
        assert result["updates"][0]["type"] == "A"
        assert result["updates"][1]["type"] == "W"

    def test_update_capping(self) -> None:
        updates = [self._make_update(i) for i in range(80)]
        raw = {
            "resource": "3333",
            "query_starttime": "",
            "query_endtime": "",
            "nr_updates": 80,
            "updates": updates,
        }
        result = _curate_bgp_updates(raw)
        assert result["total_updates"] == 80
        assert len(result["updates"]) == 50
        # Should be the last 50 (most recent)
        assert result["updates"][0]["source_id"] == "01-peer30"

    def test_empty_updates(self) -> None:
        raw = {
            "resource": "99999",
            "query_starttime": "2026-03-24T12:00:00",
            "query_endtime": "2026-03-24T13:00:00",
            "nr_updates": 0,
            "updates": [],
        }
        result = _curate_bgp_updates(raw)
        assert result["total_updates"] == 0
        assert result["updates"] == []

    def test_attrs_flattened(self) -> None:
        raw = {
            "resource": "3333",
            "query_starttime": "",
            "query_endtime": "",
            "nr_updates": 1,
            "updates": [self._make_update(1)],
        }
        result = _curate_bgp_updates(raw)
        u = result["updates"][0]
        assert "target_prefix" in u
        assert "as_path" in u
        assert "source_id" in u
        assert "attrs" not in u
        assert "seq" not in u

    def test_community_dropped(self) -> None:
        raw = {
            "resource": "3333",
            "query_starttime": "",
            "query_endtime": "",
            "nr_updates": 1,
            "updates": [self._make_update(1)],
        }
        result = _curate_bgp_updates(raw)
        assert "community" not in result["updates"][0]


# ---------------------------------------------------------------------------
# Phase 3: Prefix / Network curators
# ---------------------------------------------------------------------------

from ripestat_mcp.tools.network_info import _curate_network_info
from ripestat_mcp.tools.announced_prefixes import _curate_announced_prefixes
from ripestat_mcp.tools.related_prefixes import _curate_related_prefixes
from ripestat_mcp.tools.visibility import _curate_visibility


class TestCurateNetworkInfo:
    """Tests for _curate_network_info."""

    def test_normal_response(self) -> None:
        raw = {"prefix": "8.8.8.0/24", "asns": ["15169"]}
        result = _curate_network_info(raw, "8.8.8.8")
        assert result["resource"] == "8.8.8.8"
        assert result["prefix"] == "8.8.8.0/24"
        assert result["asns"] == ["15169"]

    def test_multiple_asns(self) -> None:
        raw = {"prefix": "1.0.0.0/24", "asns": ["13335", "15169"]}
        result = _curate_network_info(raw, "1.0.0.1")
        assert len(result["asns"]) == 2

    def test_empty_response(self) -> None:
        raw = {"prefix": "", "asns": []}
        result = _curate_network_info(raw, "10.0.0.1")
        assert result["prefix"] == ""
        assert result["asns"] == []


class TestCurateAnnouncedPrefixes:
    """Tests for _curate_announced_prefixes."""

    def test_normal_response(self) -> None:
        raw = {
            "resource": "3333",
            "query_endtime": "2026-03-24T16:00:00",
            "prefixes": [
                {
                    "prefix": "193.0.0.0/21",
                    "timelines": [{"starttime": "a", "endtime": "b"}],
                },
                {
                    "prefix": "193.0.10.0/23",
                    "timelines": [{"starttime": "a", "endtime": "b"}],
                },
            ],
        }
        result = _curate_announced_prefixes(raw)
        assert result["resource"] == "3333"
        assert result["total_prefixes"] == 2
        assert result["prefixes"] == ["193.0.0.0/21", "193.0.10.0/23"]
        assert "timelines" not in str(result["prefixes"])

    def test_prefix_capping(self) -> None:
        raw = {
            "resource": "15169",
            "query_endtime": "",
            "prefixes": [
                {"prefix": f"10.{i}.0.0/16", "timelines": []} for i in range(60)
            ],
        }
        result = _curate_announced_prefixes(raw)
        assert len(result["prefixes"]) == 50
        assert result["total_prefixes"] == 60

    def test_empty_prefixes(self) -> None:
        raw = {"resource": "99999", "query_endtime": "", "prefixes": []}
        result = _curate_announced_prefixes(raw)
        assert result["prefixes"] == []
        assert result["total_prefixes"] == 0

    def test_query_endtime_preserved(self) -> None:
        raw = {
            "resource": "3333",
            "query_endtime": "2026-03-24T16:00:00",
            "prefixes": [],
        }
        result = _curate_announced_prefixes(raw)
        assert result["query_endtime"] == "2026-03-24T16:00:00"


class TestCurateRelatedPrefixes:
    """Tests for _curate_related_prefixes."""

    def test_normal_response(self) -> None:
        raw = {
            "resource": "193.0.0.0/21",
            "query_time": "2026-03-24T16:00:00",
            "prefixes": [
                {
                    "prefix": "192.255.128.0/17",
                    "origin_asn": "54290",
                    "asn_name": "HOSTWINDS",
                    "relationship": "Adjacency - Left",
                },
                {
                    "prefix": "193.0.8.0/23",
                    "origin_asn": "197000",
                    "asn_name": "RIPE-NCC",
                    "relationship": "Adjacency - Right",
                },
            ],
        }
        result = _curate_related_prefixes(raw)
        assert result["resource"] == "193.0.0.0/21"
        assert result["total_prefixes"] == 2
        assert len(result["prefixes"]) == 2
        assert result["prefixes"][0]["relationship"] == "Adjacency - Left"

    def test_prefix_capping(self) -> None:
        raw = {
            "resource": "8.8.8.0/24",
            "query_time": "",
            "prefixes": [
                {
                    "prefix": f"10.{i}.0.0/16",
                    "origin_asn": str(i),
                    "asn_name": "",
                    "relationship": "",
                }
                for i in range(60)
            ],
        }
        result = _curate_related_prefixes(raw)
        assert len(result["prefixes"]) == 50
        assert result["total_prefixes"] == 60

    def test_empty_prefixes(self) -> None:
        raw = {"resource": "10.0.0.0/8", "query_time": "", "prefixes": []}
        result = _curate_related_prefixes(raw)
        assert result["prefixes"] == []
        assert result["total_prefixes"] == 0

    def test_origin_asn_normalized_to_str(self) -> None:
        raw = {
            "resource": "8.8.8.0/24",
            "query_time": "",
            "prefixes": [
                {
                    "prefix": "8.8.0.0/16",
                    "origin_asn": 15169,
                    "asn_name": "GOOGLE",
                    "relationship": "Less Specific",
                },
            ],
        }
        result = _curate_related_prefixes(raw)
        assert result["prefixes"][0]["origin_asn"] == "15169"
        assert isinstance(result["prefixes"][0]["origin_asn"], str)


class TestCurateVisibility:
    """Tests for _curate_visibility."""

    def _make_rrc(self, name: str, peer_count: int = 10, not_seeing: int = 0) -> dict:
        return {
            "probe": {
                "name": name,
                "city": "TestCity",
                "country": "TestCountry",
                "ixp": "TestIXP",
                "latitude": 0.0,
                "longitude": 0.0,
                "ipv4_peer_count": peer_count,
                "ipv6_peer_count": 0,
            },
            "ipv4_full_table_peer_count": peer_count,
            "ipv4_full_table_peers_not_seeing": [
                f"10.0.0.{i}" for i in range(not_seeing)
            ],
            "ipv6_full_table_peer_count": 0,
            "ipv6_full_table_peers_not_seeing": [],
        }

    def test_normal_response(self) -> None:
        raw = {
            "resource": "193.0.0.0/21",
            "query_time": "2026-03-24T16:00:00",
            "visibilities": [self._make_rrc("RRC00"), self._make_rrc("RRC01")],
        }
        result = _curate_visibility(raw)
        assert result["resource"] == "193.0.0.0/21"
        assert result["total_rrcs"] == 2
        assert result["summary"]["ipv4_full_visibility"] == 2
        assert result["summary"]["ipv4_partial_visibility"] == 0
        assert result["rrcs"][0]["ipv4_peers_seeing"] == 10

    def test_partial_visibility(self) -> None:
        raw = {
            "resource": "10.0.0.0/8",
            "query_time": "",
            "visibilities": [
                self._make_rrc("RRC00", peer_count=10, not_seeing=3),
                self._make_rrc("RRC01", peer_count=10, not_seeing=10),
                self._make_rrc("RRC02", peer_count=0, not_seeing=0),
            ],
        }
        result = _curate_visibility(raw)
        # RRC00: 7/10 seeing = partial, RRC01: 0/10 seeing = partial, RRC02: 0 peers = not_visible
        assert result["summary"]["ipv4_partial_visibility"] == 2
        assert result["summary"]["ipv4_not_visible"] == 1
        assert result["rrcs"][0]["ipv4_peers_seeing"] == 7
        assert result["rrcs"][0]["ipv4_peers_not_seeing"] == 3

    def test_rrc_capping(self) -> None:
        raw = {
            "resource": "8.8.8.0/24",
            "query_time": "",
            "visibilities": [self._make_rrc(f"RRC{i:02d}") for i in range(30)],
        }
        result = _curate_visibility(raw)
        assert result["total_rrcs"] == 30
        assert len(result["rrcs"]) == 25
        # Summary should reflect all 30, not just capped 25
        assert result["summary"]["ipv4_full_visibility"] == 30

    def test_empty_visibilities(self) -> None:
        raw = {"resource": "10.0.0.0/8", "query_time": "", "visibilities": []}
        result = _curate_visibility(raw)
        assert result["total_rrcs"] == 0
        assert result["rrcs"] == []
        assert result["summary"]["ipv4_full_visibility"] == 0

    def test_ipv6_included_when_nonzero(self) -> None:
        rrc = self._make_rrc("RRC00")
        rrc["ipv6_full_table_peer_count"] = 5
        rrc["ipv6_full_table_peers_not_seeing"] = ["::1"]
        raw = {"resource": "2001:db8::/32", "query_time": "", "visibilities": [rrc]}
        result = _curate_visibility(raw)
        assert result["rrcs"][0]["ipv6_peers_seeing"] == 4
        assert result["rrcs"][0]["ipv6_full_table_peer_count"] == 5
        assert result["rrcs"][0]["ipv6_peers_not_seeing"] == 1

    def test_ipv6_excluded_when_zero(self) -> None:
        raw = {
            "resource": "193.0.0.0/21",
            "query_time": "",
            "visibilities": [self._make_rrc("RRC00")],
        }
        result = _curate_visibility(raw)
        assert "ipv6_peers_seeing" not in result["rrcs"][0]
