# pylint: disable=duplicate-code
"""DNS bulk reverse lookup tool — reverse-lookup multiple IPs concurrently."""

import asyncio
import time
from typing import Annotated

from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..client import DNSQueryError
from ..server import get_client, mcp
from ..validation_types import (
    ClampedWorkers,
    IPList,
    IPv4Str,
    ResolverTypeStr,
    validate_ipv4,
)
from ._curation_helpers import derive_resolver_id


def _curate_bulk_reverse_result(
    resolver_id: str,
    results: list[dict],
    total_query_time: float,
) -> dict:
    """Shape dns_bulk_reverse_lookup response for LLM consumption.

    average_query_time_seconds reflects successful queries only —
    failed query times (dominated by timeouts) are excluded.
    """
    successful = sum(1 for r in results if "error" not in r)
    failed = len(results) - successful
    query_times = [r["query_time_seconds"] for r in results if "error" not in r]
    avg_time = round(sum(query_times) / len(query_times), 3) if query_times else 0.0
    return {
        "resolver": resolver_id,
        "ip_count": len(results),
        "successful_queries": successful,
        "failed_queries": failed,
        "total_query_time_seconds": round(total_query_time, 3),
        "average_query_time_seconds": avg_time,
        "results": results,
    }


@mcp.tool(
    name="bulk_reverse_lookup",
    annotations={"read_only_hint": True, "open_world_hint": True},
    tags={"dns", "bulk", "reverse", "ip"},
)
async def dns_bulk_reverse_lookup(  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-locals
    ctx: Context,
    ips: Annotated[
        IPList,
        Field(description="List of IPv4 addresses to reverse-lookup."),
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
        Field(description="Per-IP query timeout in seconds.", gt=0),
    ] = 10.0,
    max_workers: Annotated[
        ClampedWorkers,
        Field(description="Maximum concurrent lookups (1-50)."),
    ] = 10,
) -> dict:
    """Bulk reverse DNS lookup — query PTR records for many IP addresses at once, concurrently.

    Use this to map a list of IP addresses to their hostnames in one call.
    Each IP is looked up independently — one failure doesn't affect the
    rest of the batch.

    Common phrasings this answers:
    - "PTR records for many IPs in bulk" / "bulk PTR lookup"
    - "reverse DNS for a list of IPs"
    - "map a list of IPs to hostnames"
    - "rDNS audit across an IP range"

    For a single IP, use dns_reverse_lookup. For forward DNS on many
    domains, use dns_bulk_query.

    Examples:
        - map a list of IPs to their hostnames
        - identify the owners of multiple suspicious IPs
        - bulk PTR record audit for an IP range
    """
    client = get_client(ctx)
    resolver_id = derive_resolver_id(nameserver, resolver_type)
    semaphore = asyncio.Semaphore(max_workers)

    async def lookup_one(ip_raw: str) -> dict:
        try:
            ip = validate_ipv4(ip_raw)
        except ValueError as exc:
            return {
                "ip": ip_raw,
                "error": str(exc),
                "error_type": "VALIDATION",
            }
        async with semaphore:
            start = time.perf_counter()
            try:
                reverse_domain, hostnames = await client.reverse_lookup(
                    ip, nameserver, resolver_type, timeout
                )
            except DNSQueryError as exc:
                elapsed = time.perf_counter() - start
                return {
                    "ip": ip,
                    "error": exc.message,
                    "error_type": exc.error_type,
                    "query_time_seconds": round(elapsed, 3),
                }
            elapsed = time.perf_counter() - start
            return {
                "ip": ip,
                "reverse_domain": reverse_domain,
                "hostnames": hostnames,
                "hostname_count": len(hostnames),
                "query_time_seconds": round(elapsed, 3),
            }

    overall_start = time.perf_counter()
    tasks = [lookup_one(i) for i in ips]
    raw_results = await asyncio.gather(*tasks, return_exceptions=True)
    total_query_time = time.perf_counter() - overall_start

    results: list[dict] = []
    for result in raw_results:
        if isinstance(result, BaseException):
            if isinstance(result, (asyncio.CancelledError, KeyboardInterrupt)):
                raise result
            raise ToolError(
                f"Unexpected error during bulk reverse lookup: {result}"
            ) from result
        results.append(result)

    return _curate_bulk_reverse_result(resolver_id, results, total_query_time)
