"""Check that every expected backend tool is findable through a running gateway.

A green /health only means the containers are up. If the gateway can't
negotiate with a backend (for example, a FastMCP 4.x gateway in front of a
3.x backend), that backend's tools disappear from search while health stays
green. This check searches for each expected tool by name and fails if any
is missing. It never calls a backend tool, so it costs no API credits.

Which tools a FastMCP 4.x gateway shows can depend on the protocol the client
negotiates, so the check runs once per protocol mode the installed client
supports. FastMCP 3.x clients have a single mode.

Usage:
    # Against the local stack
    poetry run python scripts/check_catalog.py

    # Against another gateway
    poetry run python scripts/check_catalog.py --url http://host:9000/mcp

Exit codes: 0 = all found, 1 = tools missing, 2 = gateway check failed to run.
"""

import argparse
import asyncio
import inspect
import os
import sys

from fastmcp import Client

DEFAULT_URL = "http://localhost:9000/mcp"

# Tool names per backend namespace, without the namespace prefix. Update this
# together with tool_count in backends.py when a backend adds or removes a
# tool; tests/test_check_catalog.py fails if the two disagree.
EXPECTED_TOOLS: dict[str, tuple[str, ...]] = {
    "shodan": ("count", "host_lookup", "info", "search"),
    "dns": (
        "bulk_query",
        "bulk_reverse_lookup",
        "propagation_check",
        "query",
        "query_all",
        "reverse_lookup",
        "wildcard_check",
    ),
    "vt": (
        "domain_report",
        "file_report",
        "ip_report",
        "search",
        "url_report",
        "url_scan",
    ),
    "whois": ("asn", "domain", "ip", "prefix"),
    "ripestat": (
        "address_space_hierarchy",
        "announced_prefixes",
        "as_routing_consistency",
        "asn_neighbours",
        "bgp_updates",
        "dns_blocklists",
        "dns_chain",
        "historical_whois",
        "iana_registry_info",
        "looking_glass",
        "maxmind_geo_lite",
        "network_info",
        "related_prefixes",
        "reverse_dns",
        "reverse_dns_consistency",
        "reverse_dns_ip",
        "rir",
        "rir_geo",
        "routing_status",
        "rpki_history",
        "rpki_validation",
        "visibility",
    ),
    "otx": (
        "create_pulse",
        "indicator_full",
        "indicator_section",
        "my_pulses",
        "pulse_details",
        "pulse_indicators",
        "search_pulses",
        "subscribed_pulses",
    ),
}


async def find_missing(
    client: Client, expected: dict[str, tuple[str, ...]]
) -> dict[str, list[str]]:
    """Return the expected tools that search_tools can't find, by backend.

    Every result list is pooled, so a tool counts as found if any of the
    searches returns it.
    """
    found: set[str] = set()
    for backend, tools in expected.items():
        for tool in tools:
            result = await client.call_tool(
                "search_tools", {"query": f"{backend}_{tool}"}
            )
            # content is empty when nothing matches; structured_content isn't
            found.update(hit["name"] for hit in result.structured_content["result"])

    missing: dict[str, list[str]] = {}
    for backend, tools in expected.items():
        absent = [f"{backend}_{t}" for t in tools if f"{backend}_{t}" not in found]
        if absent:
            missing[backend] = absent
    return missing


def report(missing: dict[str, list[str]], expected: dict[str, tuple[str, ...]]) -> None:
    """Print one line per backend, then any missing tool names."""
    for backend, tools in expected.items():
        absent = missing.get(backend, [])
        status = "MISSING" if absent else "ok"
        print(f"{backend:<10} {len(tools) - len(absent)}/{len(tools)}  {status}")
        for name in absent:
            print(f"           - {name}")


def client_modes() -> list[dict[str, str]]:
    """Return the Client keyword arguments for each protocol mode to check."""
    if "mode" in inspect.signature(Client).parameters:  # FastMCP 4.x
        return [{"mode": "auto"}, {"mode": "legacy"}]
    return [{}]


async def check(url: str) -> int:
    """Run the check against a live gateway and return the exit code."""
    exit_code = 0
    for kwargs in client_modes():
        async with Client(url, **kwargs) as client:
            missing = await find_missing(client, EXPECTED_TOOLS)
        print(f"Client mode: {kwargs.get('mode', 'default')}")
        report(missing, EXPECTED_TOOLS)
        if missing:
            exit_code = 1
    return exit_code


def main() -> int:
    """Parse arguments, run the check, and turn failures into exit code 2."""
    parser = argparse.ArgumentParser(description="Check the gateway's tool catalog")
    parser.add_argument(
        "--url",
        default=os.getenv("OSINT_GATEWAY_URL", DEFAULT_URL),
        help=f"Gateway MCP endpoint (default: $OSINT_GATEWAY_URL or {DEFAULT_URL})",
    )
    args = parser.parse_args()
    try:
        return asyncio.run(check(args.url))
    except Exception as exc:  # pylint: disable=broad-exception-caught
        # Unlike the corpus test, never skip: an unreachable gateway is a failure
        print(f"Could not check {args.url}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
