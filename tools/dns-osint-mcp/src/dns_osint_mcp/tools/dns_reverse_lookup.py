# pylint: disable=duplicate-code
"""DNS reverse lookup tool — IP to hostnames via PTR records."""

import time
from typing import Annotated

from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..client import DNSQueryError
from ..server import get_client, mcp
from ..validation_types import IPv4Str, ResolverTypeStr
from ._curation_helpers import derive_resolver_id


def _curate_reverse_result(
    ip: str,
    reverse_domain: str,
    hostnames: list[str],
    query_time: float,
    resolver_id: str,
) -> dict:
    """Shape dns_reverse_lookup response for LLM consumption."""
    return {
        "ip": ip,
        "reverse_domain": reverse_domain,
        "hostnames": hostnames,
        "hostname_count": len(hostnames),
        "query_time_seconds": round(query_time, 3),
        "resolver": resolver_id,
    }


@mcp.tool(
    name="reverse_lookup",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"dns", "reverse", "ip"},
)
async def dns_reverse_lookup(
    ctx: Context,
    ip: Annotated[
        IPv4Str,
        Field(description="IPv4 address to reverse-lookup (e.g. 8.8.8.8)."),
    ],
    nameserver: Annotated[
        IPv4Str | None,
        Field(description="Custom nameserver IP. Overrides resolver_type if set."),
    ] = None,
    resolver_type: Annotated[
        ResolverTypeStr,
        Field(
            description="Resolver preset (system, google, cloudflare, quad9, opendns, public)."
        ),
    ] = "system",
    timeout: Annotated[
        float,
        Field(description="Query timeout in seconds.", gt=0),
    ] = 10.0,
) -> dict:
    """Reverse DNS lookup for a single IP — query the PTR record to map IP to hostname.

    Use this tool to discover what hostname or domain a given IP address
    resolves back to. Issues a single PTR record (PTR records) query for
    one IP and returns the matching hostnames.

    Common phrasings this answers:
    - "PTR record for an IP" / "PTR record for 8.8.8.8"
    - "reverse DNS lookup for an IP" / "rDNS for an address"
    - "what hostname does this IP resolve to"
    - "IP to hostname" / "find domain for an IP address"

    For many IPs at once, use dns_bulk_reverse_lookup instead.

    Examples:
        - 8.8.8.8 -> dns.google (Google Public DNS)
        - identifying the owner of a suspicious IP via its PTR record
        - confirming an IP belongs to the expected organization
    """
    client = get_client(ctx)
    resolver_id = derive_resolver_id(nameserver, resolver_type)
    start = time.perf_counter()
    try:
        reverse_domain, hostnames = await client.reverse_lookup(
            ip, nameserver, resolver_type, timeout
        )
    except DNSQueryError as exc:
        raise ToolError(
            f"Reverse lookup failed [{exc.error_type}]: {exc.message}"
        ) from exc
    query_time = time.perf_counter() - start
    return _curate_reverse_result(
        ip, reverse_domain, hostnames, query_time, resolver_id
    )
