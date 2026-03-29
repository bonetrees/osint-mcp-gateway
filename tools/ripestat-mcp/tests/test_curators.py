"""Pure function tests for tool curators."""

from ripestat_mcp.tools.routing_status import _curate_routing_status
from ripestat_mcp.tools.asn_neighbours import _curate_asn_neighbours
from ripestat_mcp.tools.as_routing_consistency import _curate_as_routing_consistency
from ripestat_mcp.tools.looking_glass import _curate_looking_glass
from ripestat_mcp.tools.bgp_updates import _curate_bgp_updates
from ripestat_mcp.tools.network_info import _curate_network_info
from ripestat_mcp.tools.announced_prefixes import _curate_announced_prefixes
from ripestat_mcp.tools.related_prefixes import _curate_related_prefixes
from ripestat_mcp.tools.visibility import _curate_visibility
from ripestat_mcp.tools.rir import _curate_rir
from ripestat_mcp.tools.rir_geo import _curate_rir_geo
from ripestat_mcp.tools.iana_registry_info import _curate_iana_registry_info
from ripestat_mcp.tools.address_space_hierarchy import _curate_address_space_hierarchy
from ripestat_mcp.tools.historical_whois import _curate_historical_whois
from ripestat_mcp.tools.reverse_dns_ip import _curate_reverse_dns_ip
from ripestat_mcp.tools.dns_chain import _curate_dns_chain
from ripestat_mcp.tools.reverse_dns_consistency import _curate_reverse_dns_consistency
from ripestat_mcp.tools.reverse_dns import _curate_reverse_dns
from ripestat_mcp.tools.dns_blocklists import _curate_dns_blocklists
from ripestat_mcp.tools.maxmind_geo_lite import _curate_maxmind_geo_lite
from ripestat_mcp.tools.rpki_validation import _curate_rpki_validation
from ripestat_mcp.tools.rpki_history import _curate_rpki_history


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


# ---------------------------------------------------------------------------
# Phase 4: Registration / Allocation curators
# ---------------------------------------------------------------------------


class TestCurateRir:
    """Tests for _curate_rir."""

    def test_normal_response(self) -> None:
        raw = {
            "resource": "8.8.8.8/32",
            "query_endtime": "2026-03-26T00:00:00",
            "rirs": [
                {"rir": "ARIN", "first_time": "2026-03-26", "last_time": "2026-03-26"},
            ],
        }
        result = _curate_rir(raw)
        assert result["resource"] == "8.8.8.8/32"
        assert len(result["rirs"]) == 1
        assert result["rirs"][0]["rir"] == "ARIN"
        assert result["query_time"] == "2026-03-26T00:00:00"

    def test_multiple_rirs(self) -> None:
        raw = {
            "resource": "1.0.0.0/8",
            "query_endtime": "",
            "rirs": [
                {"rir": "APNIC", "first_time": "2010-01-01", "last_time": "2026-01-01"},
                {"rir": "ARIN", "first_time": "1990-01-01", "last_time": "2009-12-31"},
            ],
        }
        result = _curate_rir(raw)
        assert len(result["rirs"]) == 2

    def test_empty_rirs(self) -> None:
        raw = {"resource": "unknown", "rirs": []}
        result = _curate_rir(raw)
        assert result["rirs"] == []

    def test_missing_fields(self) -> None:
        raw = {}
        result = _curate_rir(raw)
        assert result["resource"] == ""
        assert result["rirs"] == []
        assert result["query_time"] == ""


class TestCurateRirGeo:
    """Tests for _curate_rir_geo."""

    def test_normal_response(self) -> None:
        raw = {
            "located_resources": [
                {"resource": "8.8.8.0/24", "location": "US"},
            ],
            "result_time": "2026-03-26T00:00:00",
            "parameters": {"resource": "8.8.8.8"},
        }
        result = _curate_rir_geo(raw)
        assert result["resource"] == "8.8.8.8"
        assert result["total_locations"] == 1
        assert result["locations"][0]["country"] == "US"
        assert "location" not in result["locations"][0]

    def test_multiple_locations(self) -> None:
        raw = {
            "located_resources": [
                {"resource": "1.0.0.0/24", "location": "AU"},
                {"resource": "1.0.1.0/24", "location": "CN"},
            ],
            "result_time": "",
            "parameters": {"resource": "1.0.0.0/16"},
        }
        result = _curate_rir_geo(raw)
        assert result["total_locations"] == 2
        assert result["locations"][1]["country"] == "CN"

    def test_empty_locations(self) -> None:
        raw = {
            "located_resources": [],
            "result_time": "",
            "parameters": {"resource": "10.0.0.0/8"},
        }
        result = _curate_rir_geo(raw)
        assert result["locations"] == []
        assert result["total_locations"] == 0

    def test_resource_from_parameters(self) -> None:
        raw = {
            "located_resources": [{"resource": "8.8.8.0/24", "location": "US"}],
            "result_time": "",
            "parameters": {"resource": "8.8.8.8"},
        }
        result = _curate_rir_geo(raw)
        assert result["resource"] == "8.8.8.8"


class TestCurateIanaRegistryInfo:
    """Tests for _curate_iana_registry_info."""

    def test_normal_ip(self) -> None:
        raw = {
            "resource": "8.8.8.8",
            "returned": 1,
            "resources": [
                {
                    "resource": "8.0.0.0/8",
                    "type_properties": ["ip", "v4", "prefix"],
                    "description": "Administered by ARIN",
                    "details": {"WHOIS": "whois.arin.net"},
                    "source": "IANA IPv4 Address Space Registry",
                },
            ],
        }
        result = _curate_iana_registry_info(raw)
        assert result["resource"] == "8.8.8.8"
        assert result["total_entries"] == 1
        assert result["entries"][0]["whois_server"] == "whois.arin.net"
        assert result["entries"][0]["description"] == "Administered by ARIN"

    def test_normal_asn(self) -> None:
        raw = {
            "resource": "3333",
            "returned": 2,
            "resources": [
                {
                    "resource": "3154-3353",
                    "type_properties": ["asn", "range"],
                    "description": "Assigned by RIPE NCC",
                    "details": {"WHOIS": "whois.ripe.net"},
                    "source": "IANA 16-bit ASN Registry",
                },
                {
                    "resource": "3154-3353",
                    "type_properties": ["asn", "range"],
                    "description": "Assigned by RIPE NCC",
                    "details": {},
                    "source": "IANA 32-bit ASN Registry",
                },
            ],
        }
        result = _curate_iana_registry_info(raw)
        assert result["total_entries"] == 2
        assert len(result["entries"]) == 2

    def test_capping(self) -> None:
        raw = {
            "resource": "test",
            "returned": 15,
            "resources": [
                {
                    "resource": f"entry-{i}",
                    "type_properties": [],
                    "description": "",
                    "details": {},
                    "source": "",
                }
                for i in range(15)
            ],
        }
        result = _curate_iana_registry_info(raw)
        assert len(result["entries"]) == 10
        assert result["total_entries"] == 15

    def test_empty_resources(self) -> None:
        raw = {"resource": "unknown", "returned": 0, "resources": []}
        result = _curate_iana_registry_info(raw)
        assert result["entries"] == []
        assert result["total_entries"] == 0

    def test_missing_details(self) -> None:
        raw = {
            "resource": "test",
            "returned": 1,
            "resources": [
                {
                    "resource": "test",
                    "type_properties": [],
                    "description": "test",
                    "source": "test",
                },
            ],
        }
        result = _curate_iana_registry_info(raw)
        assert result["entries"][0]["whois_server"] == ""


class TestCurateAddressSpaceHierarchy:
    """Tests for _curate_address_space_hierarchy."""

    def _make_inetnum(self, inetnum: str, netname: str = "TEST") -> dict:
        return {
            "inetnum": inetnum,
            "netname": netname,
            "descr": "Test description",
            "country": "NL",
            "status": "ASSIGNED PA",
            "created": "2003-01-01T00:00:00Z",
            "last-modified": "2026-01-01T00:00:00Z",
            "remarks": "Long remarks that should be dropped",
            "admin-c": "ADMIN-RIPE",
            "tech-c": "TECH-RIPE",
            "mnt-by": "MNT-RIPE",
            "org": "ORG-TEST",
        }

    def test_normal_response(self) -> None:
        raw = {
            "resource": "193.0.0.0/21",
            "rir": "ripe",
            "query_time": "2026-03-28T00:00:00",
            "exact": [self._make_inetnum("193.0.0.0 - 193.0.7.255", "RIPE-NCC")],
            "less_specific": [self._make_inetnum("193.0.0.0 - 193.0.255.255")],
            "more_specific": [self._make_inetnum("193.0.0.0 - 193.0.0.255")],
        }
        result = _curate_address_space_hierarchy(raw)
        assert result["resource"] == "193.0.0.0/21"
        assert result["rir"] == "ripe"
        assert len(result["exact"]) == 1
        assert result["exact"][0]["netname"] == "RIPE-NCC"
        assert result["exact"][0]["description"] == "Test description"
        assert "remarks" not in result["exact"][0]
        assert "admin-c" not in result["exact"][0]

    def test_empty_exact(self) -> None:
        raw = {
            "resource": "8.8.8.0/24",
            "rir": "arin",
            "query_time": "",
            "exact": [],
            "less_specific": [self._make_inetnum("NON-RIPE-BLOCK")],
            "more_specific": [],
        }
        result = _curate_address_space_hierarchy(raw)
        assert result["exact"] == []
        assert result["total_exact"] == 0
        assert len(result["less_specific"]) == 1

    def test_more_specific_capping(self) -> None:
        raw = {
            "resource": "10.0.0.0/8",
            "rir": "ripe",
            "query_time": "",
            "exact": [],
            "less_specific": [],
            "more_specific": [self._make_inetnum(f"10.0.{i}.0/24") for i in range(30)],
        }
        result = _curate_address_space_hierarchy(raw)
        assert len(result["more_specific"]) == 20
        assert result["total_more_specific"] == 30

    def test_empty_all_lists(self) -> None:
        raw = {
            "resource": "10.0.0.0/8",
            "rir": "",
            "query_time": "",
            "exact": [],
            "less_specific": [],
            "more_specific": [],
        }
        result = _curate_address_space_hierarchy(raw)
        assert result["exact"] == []
        assert result["less_specific"] == []
        assert result["more_specific"] == []

    def test_field_extraction(self) -> None:
        obj = self._make_inetnum("193.0.0.0 - 193.0.7.255", "RIPE-NCC")
        raw = {
            "resource": "193.0.0.0/21",
            "rir": "ripe",
            "query_time": "",
            "exact": [obj],
            "less_specific": [],
            "more_specific": [],
        }
        result = _curate_address_space_hierarchy(raw)
        e = result["exact"][0]
        assert e["inetnum"] == "193.0.0.0 - 193.0.7.255"
        assert e["country"] == "NL"
        assert e["status"] == "ASSIGNED PA"
        assert e["last_modified"] == "2026-01-01T00:00:00Z"

    def test_total_counts(self) -> None:
        raw = {
            "resource": "test",
            "rir": "ripe",
            "query_time": "",
            "exact": [self._make_inetnum("a"), self._make_inetnum("b")],
            "less_specific": [self._make_inetnum("c")],
            "more_specific": [self._make_inetnum(f"d{i}") for i in range(5)],
        }
        result = _curate_address_space_hierarchy(raw)
        assert result["total_exact"] == 2
        assert result["total_less_specific"] == 1
        assert result["total_more_specific"] == 5


class TestCurateHistoricalWhois:
    """Tests for _curate_historical_whois."""

    def test_normal_response(self) -> None:
        raw = {
            "resource": "193.0.0.0/21",
            "database": "RIPE",
            "type": "inetnum",
            "num_versions": 17,
            "versions": [
                {"version": 19, "from_time": "2026-03-19", "to_time": "2026-03-28"},
                {"version": 18, "from_time": "2026-01-01", "to_time": "2026-03-19"},
            ],
        }
        result = _curate_historical_whois(raw)
        assert result["resource"] == "193.0.0.0/21"
        assert result["database"] == "RIPE"
        assert result["object_type"] == "inetnum"
        assert result["num_versions"] == 17
        assert len(result["versions"]) == 2
        assert result["versions"][0]["version"] == 19

    def test_version_capping(self) -> None:
        raw = {
            "resource": "AS3333",
            "database": "RIPE",
            "type": "aut-num",
            "num_versions": 50,
            "versions": [
                {
                    "version": i,
                    "from_time": "2026-01-01T00:00:00",
                    "to_time": "2026-03-01T00:00:00",
                }
                for i in range(50)
            ],
        }
        result = _curate_historical_whois(raw)
        assert len(result["versions"]) == 30
        assert result["num_versions"] == 50

    def test_empty_versions(self) -> None:
        raw = {
            "resource": "8.8.8.8",
            "database": "",
            "type": "",
            "num_versions": 0,
            "versions": [],
        }
        result = _curate_historical_whois(raw)
        assert result["versions"] == []
        assert result["num_versions"] == 0

    def test_object_type_preserved(self) -> None:
        raw = {
            "resource": "AS3333",
            "database": "RIPE",
            "type": "aut-num",
            "num_versions": 5,
            "versions": [],
        }
        result = _curate_historical_whois(raw)
        assert result["object_type"] == "aut-num"

    def test_missing_fields(self) -> None:
        raw = {}
        result = _curate_historical_whois(raw)
        assert result["resource"] == ""
        assert result["database"] == ""
        assert result["object_type"] == ""
        assert result["num_versions"] == 0
        assert result["versions"] == []


# ---------------------------------------------------------------------------
# Phase 5: DNS curators
# ---------------------------------------------------------------------------


class TestCurateReverseDnsIp:
    """Tests for _curate_reverse_dns_ip."""

    def test_normal_response(self) -> None:
        raw = {
            "resource": "8.8.8.8",
            "query_time": "2026-03-29T16:00:00",
            "result": ["dns.google"],
        }
        result = _curate_reverse_dns_ip(raw)
        assert result["resource"] == "8.8.8.8"
        assert result["hostnames"] == ["dns.google"]
        assert result["hostname_count"] == 1

    def test_empty_result(self) -> None:
        raw = {"resource": "192.0.2.1", "query_time": "", "result": []}
        result = _curate_reverse_dns_ip(raw)
        assert result["hostnames"] == []
        assert result["hostname_count"] == 0

    def test_multiple_hostnames(self) -> None:
        raw = {
            "resource": "1.1.1.1",
            "query_time": "",
            "result": ["one.one.one.one", "1dot1dot1dot1.cloudflare-dns.com"],
        }
        result = _curate_reverse_dns_ip(raw)
        assert result["hostname_count"] == 2


class TestCurateDnsChain:
    """Tests for _curate_dns_chain."""

    def test_normal_response(self) -> None:
        raw = {
            "resource": "ripe.net",
            "query_time": "2026-03-29T16:00:00",
            "forward_nodes": {"ripe.net": ["193.0.11.51"]},
            "reverse_nodes": {"193.0.11.51": []},
            "authoritative_nameservers": ["ns1.ripe.net", "ns2.ripe.net"],
            "nameservers": ["193.0.19.101"],
        }
        result = _curate_dns_chain(raw)
        assert result["resource"] == "ripe.net"
        assert "ripe.net" in result["forward_nodes"]
        assert len(result["authoritative_nameservers"]) == 2

    def test_empty_nodes(self) -> None:
        raw = {
            "resource": "example.com",
            "query_time": "",
            "forward_nodes": {},
            "reverse_nodes": {},
            "authoritative_nameservers": [],
            "nameservers": [],
        }
        result = _curate_dns_chain(raw)
        assert result["forward_nodes"] == {}
        assert result["authoritative_nameservers"] == []

    def test_missing_fields(self) -> None:
        raw = {"resource": "test.com"}
        result = _curate_dns_chain(raw)
        assert result["forward_nodes"] == {}
        assert result["reverse_nodes"] == {}
        assert result["authoritative_nameservers"] == []
        assert result["nameservers"] == []


class TestCurateReverseDnsConsistency:
    """Tests for _curate_reverse_dns_consistency."""

    def test_normal_ipv4(self) -> None:
        raw = {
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
                            {
                                "domain": "1.0.193.in-addr.arpa",
                                "prefix": "193.0.1.0/24",
                                "found": True,
                            },
                        ],
                    }
                },
                "ipv6": {},
            },
        }
        result = _curate_reverse_dns_consistency(raw)
        assert len(result["prefixes"]) == 1
        assert result["prefixes"][0]["ip_version"] == "ipv4"
        assert result["prefixes"][0]["complete"] is True
        assert result["prefixes"][0]["missing_domains"] == 0
        assert result["prefixes"][0]["total_domains"] == 2

    def test_mixed_ipv4_ipv6(self) -> None:
        raw = {
            "resource": "2001:db8::/32",
            "query_time": "",
            "source": "input",
            "prefixes": {
                "ipv4": {},
                "ipv6": {
                    "2001:db8::/32": {
                        "complete": True,
                        "domains": [
                            {
                                "domain": "8.b.d.0.1.0.0.2.ip6.arpa",
                                "prefix": "2001:db8::/48",
                                "found": True,
                            },
                        ],
                    }
                },
            },
        }
        result = _curate_reverse_dns_consistency(raw)
        assert len(result["prefixes"]) == 1
        assert result["prefixes"][0]["ip_version"] == "ipv6"

    def test_empty_prefixes(self) -> None:
        raw = {
            "resource": "10.0.0.0/8",
            "query_time": "",
            "source": "",
            "prefixes": {"ipv4": {}, "ipv6": {}},
        }
        result = _curate_reverse_dns_consistency(raw)
        assert result["prefixes"] == []

    def test_missing_domains(self) -> None:
        raw = {
            "resource": "192.168.0.0/24",
            "query_time": "",
            "source": "",
            "prefixes": {
                "ipv4": {
                    "192.168.0.0/24": {
                        "complete": False,
                        "domains": [
                            {
                                "domain": "a.in-addr.arpa",
                                "prefix": "192.168.0.0/24",
                                "found": False,
                            },
                            {
                                "domain": "b.in-addr.arpa",
                                "prefix": "192.168.0.0/24",
                                "found": True,
                            },
                        ],
                    }
                },
                "ipv6": {},
            },
        }
        result = _curate_reverse_dns_consistency(raw)
        assert result["prefixes"][0]["missing_domains"] == 1
        assert result["prefixes"][0]["total_domains"] == 2


class TestCurateReverseDns:
    """Tests for _curate_reverse_dns."""

    def _make_delegation(self, domain: str, nameservers: list[str]) -> list[dict]:
        entries = [
            {"key": "domain", "value": domain},
            {"key": "descr", "value": "Test delegation"},
            {"key": "created", "value": "2020-01-01T00:00:00Z"},
            {"key": "last-modified", "value": "2026-01-01T00:00:00Z"},
            {"key": "source", "value": "RIPE"},
            {"key": "admin-c", "value": "ADMIN-RIPE"},
            {"key": "tech-c", "value": "TECH-RIPE"},
        ]
        for ns in nameservers:
            entries.append({"key": "nserver", "value": ns})
        return entries

    def test_normal_response(self) -> None:
        raw = {
            "resource": "193.0.0.0/21",
            "query_time": "2026-03-29T16:00:00",
            "delegations": [
                self._make_delegation(
                    "0.0.193.in-addr.arpa", ["ns1.ripe.net", "ns2.ripe.net"]
                ),
                self._make_delegation("1.0.193.in-addr.arpa", ["ns1.ripe.net"]),
            ],
        }
        result = _curate_reverse_dns(raw)
        assert result["total_delegations"] == 2
        assert len(result["delegations"]) == 2
        d = result["delegations"][0]
        assert d["domain"] == "0.0.193.in-addr.arpa"
        assert d["description"] == "Test delegation"
        assert len(d["nameservers"]) == 2
        assert d["source"] == "RIPE"
        assert "admin-c" not in d
        assert "tech-c" not in d

    def test_empty_delegations(self) -> None:
        raw = {"resource": "10.0.0.0/8", "query_time": "", "delegations": []}
        result = _curate_reverse_dns(raw)
        assert result["delegations"] == []
        assert result["total_delegations"] == 0

    def test_delegation_capping(self) -> None:
        delegations = [
            self._make_delegation(f"{i}.in-addr.arpa", ["ns.test"]) for i in range(25)
        ]
        raw = {
            "resource": "10.0.0.0/8",
            "query_time": "",
            "delegations": delegations,
        }
        result = _curate_reverse_dns(raw)
        assert len(result["delegations"]) == 20
        assert result["total_delegations"] == 25

    def test_single_delegation(self) -> None:
        raw = {
            "resource": "8.8.8.0/24",
            "query_time": "",
            "delegations": [
                self._make_delegation("8.8.8.in-addr.arpa", ["ns1.google.com"]),
            ],
        }
        result = _curate_reverse_dns(raw)
        assert len(result["delegations"]) == 1
        assert result["delegations"][0]["last_modified"] == "2026-01-01T00:00:00Z"


class TestCurateDnsBlocklists:
    """Tests for _curate_dns_blocklists."""

    def test_complete_not_listed(self) -> None:
        raw = {
            "blocklists": {
                "spamhaus_zen": {"name": "Spamhaus ZEN", "operator": "Spamhaus"},
                "barracuda": {"name": "Barracuda", "operator": "Barracuda"},
            },
            "data": {
                "spamhaus_zen": {
                    "status": "notlisted",
                    "query_time": "2026-03-29T16:00:00",
                },
                "barracuda": {
                    "status": "notlisted",
                    "query_time": "2026-03-29T16:00:00",
                },
            },
            "pending_results": False,
            "parameters": {"resource": "8.8.8.8"},
        }
        result = _curate_dns_blocklists(raw)
        assert result["pending_results"] is False
        assert result["total_blocklists"] == 2
        assert result["listed_count"] == 0
        assert result["listings"] == []
        assert len(result["checked_blocklists"]) == 2

    def test_complete_some_listed(self) -> None:
        raw = {
            "blocklists": {
                "spamhaus_zen": {"name": "Spamhaus ZEN", "operator": "Spamhaus"},
                "barracuda": {"name": "Barracuda", "operator": "Barracuda"},
            },
            "data": {
                "spamhaus_zen": {
                    "status": "listed",
                    "query_time": "2026-03-29T16:00:00",
                },
                "barracuda": {
                    "status": "notlisted",
                    "query_time": "2026-03-29T16:00:00",
                },
            },
            "pending_results": False,
            "parameters": {"resource": "1.2.3.4"},
        }
        result = _curate_dns_blocklists(raw)
        assert result["listed_count"] == 1
        assert result["listings"][0]["id"] == "spamhaus_zen"
        assert result["listings"][0]["name"] == "Spamhaus ZEN"

    def test_pending_results(self) -> None:
        raw = {
            "blocklists": {
                "spamhaus_zen": {"name": "Spamhaus ZEN", "operator": "Spamhaus"},
            },
            "data": {},
            "pending_results": True,
            "parameters": {"resource": "8.8.8.8"},
        }
        result = _curate_dns_blocklists(raw)
        assert result["pending_results"] is True
        assert result["listings"] == []
        assert result["checked_blocklists"] == []
        assert result["total_blocklists"] == 1

    def test_empty_data(self) -> None:
        raw = {
            "blocklists": {},
            "data": {},
            "pending_results": False,
            "parameters": {"resource": "8.8.8.8"},
        }
        result = _curate_dns_blocklists(raw)
        assert result["total_blocklists"] == 0
        assert result["listed_count"] == 0


# ---------------------------------------------------------------------------
# Phase 6: Geolocation / Security curators
# ---------------------------------------------------------------------------


class TestCurateMaxmindGeoLite:
    """Tests for _curate_maxmind_geo_lite."""

    def test_single_location(self) -> None:
        raw = {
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
            "parameters": {"resource": "8.8.8.8/32"},
        }
        result = _curate_maxmind_geo_lite(raw)
        assert result["resource"] == "8.8.8.8/32"
        assert result["total_locations"] == 1
        loc = result["locations"][0]
        assert loc["country"] == "US"
        assert loc["latitude"] == 37.751
        assert loc["covering_prefixes"] == ["8.8.8.0/23"]

    def test_multiple_locations(self) -> None:
        raw = {
            "located_resources": [
                {
                    "resource": "1.0.0.0/16",
                    "locations": [
                        {
                            "country": "AU",
                            "city": "Sydney",
                            "latitude": -33.8,
                            "longitude": 151.2,
                            "covered_percentage": 60.0,
                            "resources": ["1.0.0.0/24"],
                        },
                        {
                            "country": "CN",
                            "city": "Beijing",
                            "latitude": 39.9,
                            "longitude": 116.4,
                            "covered_percentage": 40.0,
                            "resources": ["1.0.1.0/24"],
                        },
                    ],
                }
            ],
            "result_time": "",
            "parameters": {"resource": "1.0.0.0/16"},
        }
        result = _curate_maxmind_geo_lite(raw)
        assert result["total_locations"] == 2
        assert result["locations"][0]["city"] == "Sydney"

    def test_empty_locations(self) -> None:
        raw = {
            "located_resources": [],
            "result_time": "",
            "parameters": {"resource": "10.0.0.0/8"},
        }
        result = _curate_maxmind_geo_lite(raw)
        assert result["locations"] == []
        assert result["total_locations"] == 0

    def test_location_capping(self) -> None:
        locations = [
            {
                "country": f"C{i}",
                "city": "",
                "latitude": 0.0,
                "longitude": 0.0,
                "covered_percentage": 1.0,
                "resources": [],
            }
            for i in range(60)
        ]
        raw = {
            "located_resources": [{"resource": "test", "locations": locations}],
            "result_time": "",
            "parameters": {"resource": "test"},
        }
        result = _curate_maxmind_geo_lite(raw)
        assert result["total_locations"] == 60
        assert len(result["locations"]) == 50


class TestCurateRpkiValidation:
    """Tests for _curate_rpki_validation."""

    def test_valid_result(self) -> None:
        raw = {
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
        result = _curate_rpki_validation(raw)
        assert result["status"] == "valid"
        assert result["prefix"] == "193.0.0.0/21"
        assert result["validating_roas"][0]["origin_asn"] == "3333"
        assert "origin" not in result["validating_roas"][0]

    def test_invalid_result(self) -> None:
        raw = {
            "resource": "99999",
            "prefix": "1.0.0.0/24",
            "status": "invalid",
            "validator": "routinator",
            "validating_roas": [],
        }
        result = _curate_rpki_validation(raw)
        assert result["status"] == "invalid"

    def test_empty_roas(self) -> None:
        raw = {
            "resource": "12345",
            "prefix": "10.0.0.0/8",
            "status": "unknown",
            "validator": "routinator",
            "validating_roas": [],
        }
        result = _curate_rpki_validation(raw)
        assert result["validating_roas"] == []
        assert result["status"] == "unknown"

    def test_origin_asn_normalized(self) -> None:
        raw = {
            "resource": "3333",
            "prefix": "193.0.0.0/21",
            "status": "valid",
            "validator": "",
            "validating_roas": [
                {
                    "origin": 3333,
                    "prefix": "193.0.0.0/21",
                    "validity": "valid",
                    "max_length": 21,
                },
            ],
        }
        result = _curate_rpki_validation(raw)
        assert result["validating_roas"][0]["origin_asn"] == "3333"
        assert isinstance(result["validating_roas"][0]["origin_asn"], str)


class TestCurateRpkiHistory:
    """Tests for _curate_rpki_history."""

    def test_prefix_timeseries(self) -> None:
        raw = {
            "resource": "193.0.0.0/21",
            "timeseries": [
                {
                    "prefix": "193.0.0.0/21",
                    "time": "2026-01-01T00:00:00Z",
                    "vrp_count": 1,
                    "family": 4,
                    "max_length": 21,
                },
                {
                    "prefix": "193.0.0.0/21",
                    "time": "2026-02-01T00:00:00Z",
                    "vrp_count": 1,
                    "family": 4,
                    "max_length": 21,
                },
            ],
        }
        result = _curate_rpki_history(raw)
        assert result["resource"] == "193.0.0.0/21"
        assert result["total_entries"] == 2
        assert len(result["entries"]) == 2
        assert result["entries"][0]["prefix"] == "193.0.0.0/21"
        assert result["entries"][0]["vrp_count"] == 1
        assert "asn" not in result["entries"][0]

    def test_asn_timeseries(self) -> None:
        raw = {
            "resource": "3333",
            "timeseries": [
                {
                    "asn": 3333,
                    "time": "2026-01-01T00:00:00Z",
                    "family": 4,
                    "rpki": {"vrp_count": 1, "address_space": 2048},
                    "warnings": [],
                },
            ],
        }
        result = _curate_rpki_history(raw)
        assert result["entries"][0]["asn"] == "3333"
        assert isinstance(result["entries"][0]["asn"], str)
        assert result["entries"][0]["vrp_count"] == 1
        assert result["entries"][0]["address_space"] == 2048
        assert "prefix" not in result["entries"][0]

    def test_cap_at_50(self) -> None:
        raw = {
            "resource": "193.0.0.0/21",
            "timeseries": [
                {
                    "prefix": "193.0.0.0/21",
                    "time": f"2026-01-{i:02d}T00:00:00Z",
                    "vrp_count": 1,
                    "family": 4,
                    "max_length": 21,
                }
                for i in range(1, 81)
            ],
        }
        result = _curate_rpki_history(raw)
        assert result["total_entries"] == 80
        assert len(result["entries"]) == 50

    def test_empty_timeseries(self) -> None:
        raw = {"resource": "10.0.0.0/8", "timeseries": []}
        result = _curate_rpki_history(raw)
        assert result["entries"] == []
        assert result["total_entries"] == 0
