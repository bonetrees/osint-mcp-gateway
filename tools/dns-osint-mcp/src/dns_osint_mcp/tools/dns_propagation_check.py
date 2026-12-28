# pylint: disable=duplicate-code
"""DNS propagation check tool — query multiple public resolvers concurrently."""

import asyncio
import statistics
import time
from typing import Annotated

from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..client import DNSQueryError
from ..server import get_client, mcp
from ..validation_types import DomainStr, RecordTypeStr, validate_ipv4
from ._curation_helpers import curate_resolver_result

DEFAULT_PROPAGATION_RESOLVERS: dict[str, str] = {
    "google": "8.8.8.8",
    "cloudflare": "1.1.1.1",
    "quad9": "9.9.9.9",
    "opendns": "208.67.222.222",
    "level3": "4.2.2.1",
    "verisign": "64.6.64.6",
}


def _curate_propagation_result(
    domain: str,
    record_type: str,
    resolver_results: dict[str, dict],
    total_query_time: float,
) -> dict:
    """Shape dns_propagation_check response for LLM consumption."""
    total = len(resolver_results)
    successful = sum(1 for r in resolver_results.values() if "error" not in r)
    failed = total - successful

    # Consistency: group successful results by sorted record sets
    groups: dict[tuple[str, ...], list[str]] = {}
    for name, entry in resolver_results.items():
        if "error" not in entry:
            key = tuple(sorted(entry["records"]))
            groups.setdefault(key, []).append(name)
    is_consistent = len(groups) <= 1

    # Response time stats from successful queries
    query_times = [
        r["query_time_seconds"] for r in resolver_results.values() if "error" not in r
    ]
    if query_times:
        time_stats: dict = {
            "min_time": round(min(query_times), 3),
            "max_time": round(max(query_times), 3),
            "avg_time": round(statistics.mean(query_times), 3),
            "median_time": round(statistics.median(query_times), 3),
            "std_dev": (
                round(statistics.stdev(query_times), 3)
                if len(query_times) >= 2
                else None
            ),
        }
    else:
        time_stats = {
            "min_time": 0.0,
            "max_time": 0.0,
            "avg_time": 0.0,
            "median_time": 0.0,
            "std_dev": None,
        }

    return {
        "domain": domain,
        "record_type": record_type,
        "total_resolvers_queried": total,
        "successful_queries": successful,
        "failed_queries": failed,
        "is_consistent": is_consistent,
        "consistency_status": "CONSISTENT" if is_consistent else "INCONSISTENT",
        "unique_response_count": len(groups),
        "resolver_results": resolver_results,
        "response_time_stats": time_stats,
        "total_query_time_seconds": round(total_query_time, 3),
    }


@mcp.tool(
    name="propagation_check",
    annotations={"read_only_hint": True, "open_world_hint": True},
    tags={"dns", "propagation", "osint"},
)
async def dns_propagation_check(  # pylint: disable=too-many-locals
    ctx: Context,
    domain: Annotated[
        DomainStr,
        Field(description="Domain name to check propagation for (e.g. example.com)."),
    ],
    record_type: Annotated[
        RecordTypeStr,
        Field(
            description="DNS record type (A, AAAA, MX, TXT, NS, SOA, CNAME, CAA, SRV, PTR)."
        ),
    ] = "A",
    resolvers: Annotated[
        dict[str, str] | None,
        Field(
            description=(
                "Custom resolver map {name: ip}. "
                "Defaults to Google, Cloudflare, Quad9, OpenDNS, Level3, Verisign."
            ),
        ),
    ] = None,
    timeout: Annotated[
        float,
        Field(description="Per-resolver query timeout in seconds.", gt=0),
    ] = 10.0,
) -> dict:
    """Check DNS propagation worldwide across multiple public resolvers.

    Queries the same domain and record type against several well-known
    public DNS resolvers (Google, Cloudflare, Quad9, OpenDNS, Level3,
    Verisign by default) concurrently and reports whether they all return
    consistent results.

    Common phrasings this answers:
    - "is DNS propagation complete worldwide" / "globally"
    - "has my DNS change propagated yet"
    - "do different resolvers see the same record"
    - "detect split-horizon DNS or geo-based DNS responses"
    - "consistency check across public resolvers"

    Examples:
        - verify a DNS change has propagated globally after an update
        - detect split-horizon or geo-aware DNS responses
        - check if all major resolvers see the same MX records
    """
    client = get_client(ctx)
    if resolvers is None:
        resolver_map = DEFAULT_PROPAGATION_RESOLVERS
    else:
        resolver_map = resolvers

    async def query_resolver(name: str, ip_raw: str) -> tuple[str, dict]:
        try:
            ip = validate_ipv4(ip_raw)
        except ValueError as exc:
            return name, curate_resolver_result(
                nameserver=ip_raw,
                records=None,
                query_time=0.0,
                error=f"VALIDATION: {exc}",
            )
        start = time.perf_counter()
        try:
            records = await client.query(
                domain, record_type, nameserver=ip, timeout=timeout
            )
        except DNSQueryError as exc:
            elapsed = time.perf_counter() - start
            return name, curate_resolver_result(
                nameserver=ip,
                records=None,
                query_time=elapsed,
                error=f"{exc.error_type}: {exc.message}",
            )
        elapsed = time.perf_counter() - start
        return name, curate_resolver_result(
            nameserver=ip,
            records=records,
            query_time=elapsed,
        )

    overall_start = time.perf_counter()
    tasks = [query_resolver(name, ip) for name, ip in resolver_map.items()]
    raw_results = await asyncio.gather(*tasks, return_exceptions=True)
    total_query_time = time.perf_counter() - overall_start

    resolver_results: dict[str, dict] = {}
    for result in raw_results:
        if isinstance(result, BaseException):
            if isinstance(result, (asyncio.CancelledError, KeyboardInterrupt)):
                raise result
            raise ToolError(
                f"Unexpected error during propagation check: {result}"
            ) from result
        name, entry = result
        resolver_results[name] = entry

    return _curate_propagation_result(
        domain, record_type, resolver_results, total_query_time
    )
