"""Shared pytest fixtures for WHOIS MCP tool tests.

Provides a ``MockWhoisClient`` with ``AsyncMock`` methods returning
realistic whoisit-shaped dicts, and a ``tool_client`` fixture that
patches ``get_client`` in every auto-discovered tool module.
"""

import importlib
import ipaddress
import json
import pkgutil
from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

import pytest_asyncio
from fastmcp import Client

from whois_mcp.server import mcp
import whois_mcp.tools as tools_pkg


# ---------------------------------------------------------------------------
# Realistic whoisit response fixtures
# ---------------------------------------------------------------------------

_DOMAIN_RESPONSE = {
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

_IP_RESPONSE = {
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
    "terms_of_service": "https://www.apnic.net/about-APNIC/corporate-documents/documents/resource-guidelines/tos",
    "entities": {
        "registrant": [{"name": "APNIC Research and Development"}],
        "abuse": [{"email": "helpdesk@apnic.net"}],
    },
}

_ASN_RESPONSE = {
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

_PREFIX_RDAP_RESPONSE = {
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

_PREFIX_RIPESTAT_RESPONSE = {
    "data": {
        "announced": True,
        "asns": [
            {"asn": 13335, "holder": "CLOUDFLARENET"},
        ],
        "resource": "1.1.1.0/24",
    }
}


# ---------------------------------------------------------------------------
# MockWhoisClient
# ---------------------------------------------------------------------------


class MockWhoisClient:
    """Mock WhoisClient with AsyncMock methods for all endpoints."""

    def __init__(self) -> None:
        self.domain = AsyncMock(return_value=dict(_DOMAIN_RESPONSE))
        self.ip = AsyncMock(return_value=dict(_IP_RESPONSE))
        self.asn = AsyncMock(return_value=dict(_ASN_RESPONSE))
        self.prefix_registration = AsyncMock(return_value=dict(_PREFIX_RDAP_RESPONSE))
        self.prefix_routing = AsyncMock(return_value=dict(_PREFIX_RIPESTAT_RESPONSE))
        self.timeout = 10


# ---------------------------------------------------------------------------
# Auto-discovery and patching
# ---------------------------------------------------------------------------


def _get_tool_module_paths() -> list[str]:
    """Discover all tool modules (excluding private ones starting with _)."""
    paths = []
    for module_info in pkgutil.iter_modules(tools_pkg.__path__):
        if not module_info.name.startswith("_"):
            paths.append(f"whois_mcp.tools.{module_info.name}")
    return paths


@pytest_asyncio.fixture()
async def tool_client():
    """Yield a ``(fastmcp.Client, MockWhoisClient)`` with ``get_client``
    patched in every auto-discovered tool module."""
    mock_client = MockWhoisClient()
    module_paths = _get_tool_module_paths()

    patches = []
    for mod_path in module_paths:
        importlib.import_module(mod_path)
        p = patch(f"{mod_path}.get_client", return_value=mock_client)
        patches.append(p)

    for p in patches:
        p.start()
    try:
        # WHOIS has no API key — mock whoisit.bootstrap for lifespan
        with patch("whois_mcp.client.whoisit") as mock_whoisit:
            mock_whoisit.bootstrap = lambda **kwargs: None
            async with Client(mcp) as client:
                yield client, mock_client
    finally:
        for p in patches:
            p.stop()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


async def call_tool(tool_client_pair: tuple, name: str, args: dict) -> dict:
    """Call a tool and return the parsed JSON content."""
    client, _ = tool_client_pair
    result = await client.call_tool(name, args)
    assert not result.is_error, f"Tool {name} returned error: {result.content}"
    return json.loads(result.content[0].text)


async def call_tool_expect_error(tool_client_pair: tuple, name: str, args: dict) -> str:
    """Call a tool expecting an error and return the error text."""
    client, _ = tool_client_pair
    try:
        result = await client.call_tool(name, args)
    except Exception as exc:  # noqa: BLE001
        return str(exc)
    assert result.is_error, f"Expected error from {name} but got success"
    return result.content[0].text
