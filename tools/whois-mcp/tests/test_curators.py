"""Pure function tests for WHOIS MCP curator functions.

No async, no mocks — curators are pure dict→dict transformations.
Tests cover field extraction, date serialization, network object
conversion, privacy detection, and missing/None field handling.
"""

import ipaddress
from datetime import datetime, timezone

from whois_mcp.tools.whois_asn import _curate_asn
from whois_mcp.tools.whois_domain import _curate_domain
from whois_mcp.tools.whois_ip import _curate_ip
from whois_mcp.tools.whois_prefix import _curate_prefix


# ---------------------------------------------------------------------------
# _curate_domain
# ---------------------------------------------------------------------------


class TestCurateDomain:
    """Tests for _curate_domain() pure function."""

    def _full_raw(self) -> dict:
        return {
            "name": "example.com",
            "rir": "VeriSign, Inc.",
            "registration_date": datetime(2020, 1, 15, 12, 0, 0, tzinfo=timezone.utc),
            "expiration_date": datetime(2025, 1, 15, 12, 0, 0, tzinfo=timezone.utc),
            "last_changed_date": datetime(2024, 6, 1, 8, 30, 0, tzinfo=timezone.utc),
            "status": ["client transfer prohibited"],
            "nameservers": ["ns1.example.com", "ns2.example.com"],
            "entities": {
                "registrant": [
                    {
                        "name": "Example Corp",
                        "organization": "Example Corporation",
                        "email": "admin@example.com",
                        "address": {"country": "US"},
                    }
                ],
                "abuse": [{"email": "abuse@example.com"}],
            },
        }

    def test_happy_path(self) -> None:
        result = _curate_domain(self._full_raw())
        assert result["domain"] == "example.com"
        assert result["registry"] == "VeriSign, Inc."
        assert result["registration_date"] == "2020-01-15T12:00:00+00:00"
        assert result["expiration_date"] == "2025-01-15T12:00:00+00:00"
        assert result["last_changed_date"] == "2024-06-01T08:30:00+00:00"
        assert result["status"] == ["client transfer prohibited"]
        assert result["nameservers"] == ["ns1.example.com", "ns2.example.com"]
        assert result["registrant_name"] == "Example Corp"
        assert result["registrant_org"] == "Example Corporation"
        assert result["registrant_email"] == "admin@example.com"
        assert result["registrant_country"] == "US"
        assert result["abuse_email"] == "abuse@example.com"
        assert result["privacy_redacted"] is False

    def test_registry_not_rir(self) -> None:
        """Domains map raw['rir'] to 'registry' in output."""
        result = _curate_domain(self._full_raw())
        assert "rir" not in result
        assert "registry" in result

    def test_datetime_serialization(self) -> None:
        result = _curate_domain(self._full_raw())
        assert isinstance(result["registration_date"], str)
        assert "T" in result["registration_date"]

    def test_missing_dates(self) -> None:
        raw = self._full_raw()
        raw["registration_date"] = None
        raw["expiration_date"] = None
        raw["last_changed_date"] = None
        result = _curate_domain(raw)
        assert result["registration_date"] is None
        assert result["expiration_date"] is None
        assert result["last_changed_date"] is None

    def test_missing_entities(self) -> None:
        raw = self._full_raw()
        raw["entities"] = {}
        result = _curate_domain(raw)
        assert result["registrant_name"] is None
        assert result["registrant_org"] is None
        assert result["registrant_email"] is None
        assert result["registrant_country"] is None
        assert result["abuse_email"] is None

    def test_entities_none(self) -> None:
        """entities=None from RDAP should not crash."""
        raw = self._full_raw()
        raw["entities"] = None
        result = _curate_domain(raw)
        assert result["registrant_name"] is None
        assert result["abuse_email"] is None

    def test_empty_entity_lists(self) -> None:
        """Empty lists for registrant/abuse should not IndexError."""
        raw = self._full_raw()
        raw["entities"] = {"registrant": [], "abuse": []}
        result = _curate_domain(raw)
        assert result["registrant_name"] is None
        assert result["abuse_email"] is None

    def test_privacy_redacted_keyword(self) -> None:
        raw = self._full_raw()
        raw["entities"]["registrant"] = [
            {
                "name": "REDACTED FOR PRIVACY",
                "organization": None,
                "email": None,
            }
        ]
        result = _curate_domain(raw)
        assert result["privacy_redacted"] is True

    def test_privacy_redacted_gdpr(self) -> None:
        raw = self._full_raw()
        raw["entities"]["registrant"] = [
            {
                "name": "Data Protected per GDPR",
                "organization": None,
                "email": None,
            }
        ]
        result = _curate_domain(raw)
        assert result["privacy_redacted"] is True

    def test_privacy_redacted_all_none(self) -> None:
        """All contact fields None with entity present → privacy_redacted."""
        raw = self._full_raw()
        raw["entities"]["registrant"] = [
            {"name": None, "organization": None, "email": None}
        ]
        result = _curate_domain(raw)
        assert result["privacy_redacted"] is True

    def test_not_privacy_redacted(self) -> None:
        result = _curate_domain(self._full_raw())
        assert result["privacy_redacted"] is False

    def test_empty_entity_not_privacy_redacted(self) -> None:
        """Empty dict entity is a parse artifact, not privacy redaction."""
        raw = self._full_raw()
        raw["entities"]["registrant"] = [{}]
        result = _curate_domain(raw)
        assert result["privacy_redacted"] is False

    def test_address_not_dict(self) -> None:
        """Non-dict address field → registrant_country is None."""
        raw = self._full_raw()
        raw["entities"]["registrant"] = [
            {
                "name": "Test",
                "organization": "Test Org",
                "email": "test@test.com",
                "address": "123 Main St",
            }
        ]
        result = _curate_domain(raw)
        assert result["registrant_country"] is None


# ---------------------------------------------------------------------------
# _curate_ip
# ---------------------------------------------------------------------------


class TestCurateIP:
    """Tests for _curate_ip() pure function."""

    def _full_raw(self) -> dict:
        return {
            "handle": "1.1.1.1",
            "name": "APNIC-LABS",
            "rir": "apnic",
            "network": ipaddress.IPv4Network("1.1.1.0/24"),
            "ip_version": 4,
            "registration_date": datetime(2011, 8, 11, 0, 0, 0, tzinfo=timezone.utc),
            "last_changed_date": datetime(2023, 4, 26, 0, 0, 0, tzinfo=timezone.utc),
            "status": ["active"],
            "country": "AU",
            "description": "APNIC and Cloudflare DNS Resolver project",
            "terms_of_service": "https://apnic.net/tos",
            "entities": {
                "registrant": [{"name": "APNIC Research and Development"}],
                "abuse": [{"email": "helpdesk@apnic.net"}],
            },
        }

    def test_happy_path(self) -> None:
        result = _curate_ip(self._full_raw())
        assert result["ip"] == "1.1.1.1"
        assert result["name"] == "APNIC-LABS"
        assert result["rir"] == "apnic"
        assert result["network"] == "1.1.1.0/24"
        assert result["ip_version"] == 4
        assert result["registration_date"] == "2011-08-11T00:00:00+00:00"
        assert result["org"] == "APNIC Research and Development"
        assert result["abuse_email"] == "helpdesk@apnic.net"
        assert result["country"] == "AU"

    def test_ipv4_network_to_string(self) -> None:
        result = _curate_ip(self._full_raw())
        assert isinstance(result["network"], str)

    def test_ipv6_network_to_string(self) -> None:
        raw = self._full_raw()
        raw["network"] = ipaddress.IPv6Network("2606:4700::/32")
        result = _curate_ip(raw)
        assert result["network"] == "2606:4700::/32"

    def test_missing_network(self) -> None:
        raw = self._full_raw()
        raw["network"] = None
        result = _curate_ip(raw)
        assert result["network"] is None

    def test_missing_entities(self) -> None:
        raw = self._full_raw()
        raw["entities"] = {}
        result = _curate_ip(raw)
        assert result["org"] is None
        assert result["abuse_email"] is None

    def test_entities_none(self) -> None:
        """entities=None from RDAP should not crash."""
        raw = self._full_raw()
        raw["entities"] = None
        result = _curate_ip(raw)
        assert result["org"] is None
        assert result["abuse_email"] is None

    def test_empty_entity_lists(self) -> None:
        """Empty lists for entity roles should not IndexError."""
        raw = self._full_raw()
        raw["entities"] = {"registrant": [], "abuse": []}
        result = _curate_ip(raw)
        assert result["org"] is None
        assert result["abuse_email"] is None

    def test_administrative_entity_fallback(self) -> None:
        """Falls back to administrative entity if no registrant."""
        raw = self._full_raw()
        raw["entities"] = {
            "administrative": [{"name": "Admin Corp"}],
        }
        result = _curate_ip(raw)
        assert result["org"] == "Admin Corp"

    def test_datetime_serialization(self) -> None:
        result = _curate_ip(self._full_raw())
        assert isinstance(result["registration_date"], str)
        assert "T" in result["registration_date"]

    def test_missing_dates(self) -> None:
        raw = self._full_raw()
        raw["registration_date"] = None
        raw["last_changed_date"] = None
        result = _curate_ip(raw)
        assert result["registration_date"] is None
        assert result["last_changed_date"] is None


# ---------------------------------------------------------------------------
# _curate_asn
# ---------------------------------------------------------------------------


class TestCurateASN:
    """Tests for _curate_asn() pure function."""

    def _full_raw(self) -> dict:
        return {
            "handle": "AS15169",
            "name": "GOOGLE",
            "rir": "arin",
            "asn_range": [15169, 15169],
            "registration_date": datetime(2000, 3, 10, 0, 0, 0, tzinfo=timezone.utc),
            "last_changed_date": datetime(2012, 2, 24, 0, 0, 0, tzinfo=timezone.utc),
            "status": ["active"],
            "country": "US",
            "entities": {
                "registrant": [{"name": "Google LLC"}],
                "abuse": [{"email": "arin-contact@google.com"}],
            },
        }

    def test_happy_path(self) -> None:
        result = _curate_asn(self._full_raw())
        assert result["asn"] == 15169
        assert result["name"] == "GOOGLE"
        assert result["rir"] == "arin"
        assert result["asn_range"] == [15169, 15169]
        assert result["org"] == "Google LLC"
        assert result["abuse_email"] == "arin-contact@google.com"
        assert result["country"] == "US"

    def test_asn_parsed_from_handle(self) -> None:
        result = _curate_asn(self._full_raw())
        assert isinstance(result["asn"], int)

    def test_handle_without_prefix(self) -> None:
        raw = self._full_raw()
        raw["handle"] = "15169"
        result = _curate_asn(raw)
        assert result["asn"] == 15169

    def test_missing_handle(self) -> None:
        raw = self._full_raw()
        raw["handle"] = ""
        result = _curate_asn(raw)
        assert result["asn"] is None

    def test_missing_entities(self) -> None:
        raw = self._full_raw()
        raw["entities"] = {}
        result = _curate_asn(raw)
        assert result["org"] is None
        assert result["abuse_email"] is None

    def test_datetime_serialization(self) -> None:
        result = _curate_asn(self._full_raw())
        assert isinstance(result["registration_date"], str)

    def test_missing_dates(self) -> None:
        raw = self._full_raw()
        raw["registration_date"] = None
        raw["last_changed_date"] = None
        result = _curate_asn(raw)
        assert result["registration_date"] is None
        assert result["last_changed_date"] is None


# ---------------------------------------------------------------------------
# _curate_prefix
# ---------------------------------------------------------------------------


class TestCuratePrefix:
    """Tests for _curate_prefix() pure function."""

    def _full_rdap(self) -> dict:
        return {
            "handle": "1.1.1.0 - 1.1.1.255",
            "name": "APNIC-LABS",
            "rir": "apnic",
            "network": ipaddress.IPv4Network("1.1.1.0/24"),
            "ip_version": 4,
            "registration_date": datetime(2011, 8, 11, 0, 0, 0, tzinfo=timezone.utc),
            "last_changed_date": datetime(2023, 4, 26, 0, 0, 0, tzinfo=timezone.utc),
            "status": ["active"],
            "country": "AU",
            "description": "APNIC and Cloudflare DNS Resolver project",
            "entities": {
                "registrant": [{"name": "APNIC Research and Development"}],
                "abuse": [{"email": "helpdesk@apnic.net"}],
            },
        }

    def _full_ripestat(self) -> dict:
        return {
            "data": {
                "announced": True,
                "asns": [
                    {"asn": 13335, "holder": "CLOUDFLARENET"},
                ],
                "resource": "1.1.1.0/24",
            }
        }

    def test_happy_path(self) -> None:
        result = _curate_prefix(self._full_rdap(), self._full_ripestat())
        assert result["prefix"] == "1.1.1.0/24"
        assert result["name"] == "APNIC-LABS"
        assert result["rir"] == "apnic"
        assert result["org"] == "APNIC Research and Development"
        assert result["abuse_email"] == "helpdesk@apnic.net"
        assert result["announced"] is True
        assert result["announcing_asns"] == [13335]
        assert result["routing_error"] is None

    def test_ripestat_none(self) -> None:
        """RIPEstat failure → announced=None, announcing_asns=None."""
        result = _curate_prefix(self._full_rdap(), None)
        assert result["announced"] is None
        assert result["announcing_asns"] is None

    def test_ipv4_network_to_string(self) -> None:
        result = _curate_prefix(self._full_rdap(), self._full_ripestat())
        assert isinstance(result["prefix"], str)

    def test_ipv6_network_to_string(self) -> None:
        rdap = self._full_rdap()
        rdap["network"] = ipaddress.IPv6Network("2606:4700::/32")
        result = _curate_prefix(rdap, self._full_ripestat())
        assert result["prefix"] == "2606:4700::/32"

    def test_multiple_announcing_asns(self) -> None:
        ripestat = self._full_ripestat()
        ripestat["data"]["asns"] = [
            {"asn": 13335, "holder": "CLOUDFLARENET"},
            {"asn": 209242, "holder": "CLOUDFLARENET"},
        ]
        result = _curate_prefix(self._full_rdap(), ripestat)
        assert result["announcing_asns"] == [13335, 209242]

    def test_not_announced(self) -> None:
        ripestat = self._full_ripestat()
        ripestat["data"]["announced"] = False
        ripestat["data"]["asns"] = []
        result = _curate_prefix(self._full_rdap(), ripestat)
        assert result["announced"] is False
        assert result["announcing_asns"] == []

    def test_missing_entities(self) -> None:
        rdap = self._full_rdap()
        rdap["entities"] = {}
        result = _curate_prefix(rdap, self._full_ripestat())
        assert result["org"] is None
        assert result["abuse_email"] is None

    def test_datetime_serialization(self) -> None:
        result = _curate_prefix(self._full_rdap(), self._full_ripestat())
        assert isinstance(result["registration_date"], str)

    def test_missing_network(self) -> None:
        rdap = self._full_rdap()
        rdap["network"] = None
        result = _curate_prefix(rdap, self._full_ripestat())
        assert result["prefix"] is None
