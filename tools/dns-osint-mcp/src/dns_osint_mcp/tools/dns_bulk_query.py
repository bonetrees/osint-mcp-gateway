# pylint: disable=duplicate-code
"""DNS bulk query tool — query multiple domains for a single record type."""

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
    DomainList,
    IPv4Str,
    RecordTypeStr,
    ResolverTypeStr,
    validate_domain,
)
from ._curation_helpers import derive_resolver_id


def _curate_bulk_query_result(
    record_type: str,
    resolver_id: str,
    results: list[dict],
    total_query_time: float,
) -> dict:
    """Shape dns_bulk_query response for LLM consumption.

    average_query_time_seconds reflects successful queries only —
    failed query times (dominated by timeouts) are excluded.
    """
    successful = sum(1 for r in results if "error" not in r)
    failed = len(results) - successful
    query_times = [r["query_time_seconds"] for r in results if "error" not in r]
    avg_time = round(sum(query_times) / len(query_times), 3) if query_times else 0.0
    return {
        "record_type": record_type,
        "resolver": resolver_id,
        "domain_count": len(results),
        "successful_queries": successful,
        "failed_queries": failed,
        "total_query_time_seconds": round(total_query_time, 3),
        "average_query_time_seconds": avg_time,
        "results": results,
    }


@mcp.tool(
    name="bulk_query",
    annotations={"read_only_hint": True, "open_world_hint": True},
    tags={"dns", "bulk", "query"},
)
async def dns_bulk_query(  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-locals
    ctx: Context,
    domains: Annotated[
        DomainList,
        Field(description="List of domain names to query."),
    ],
    record_type: Annotated[
        RecordTypeStr,
        Field(
            description="DNS record type (A, AAAA, MX, TXT, NS, SOA, CNAME, CAA, SRV, PTR)."
        ),
    ] = "A",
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
        Field(description="Per-domain query timeout in seconds.", gt=0),
    ] = 10.0,
    max_workers: Annotated[
        ClampedWorkers,
        Field(description="Maximum concurrent queries (1-50)."),
    ] = 10,
) -> dict:
    """Bulk DNS query — look up the same record type across many domains at once, concurrently.

    Use this when you have a list of domains and want the same record type
    (A, AAAA, MX, TXT, NS, SOA, CNAME, CAA, SRV, PTR) for all of them.
    Each domain is queried independently — one failure doesn't affect the
    rest of the batch.

    Common phrasings this answers:
    - "look up DNS for many domains in bulk"
    - "bulk DNS lookup / batch DNS query for a list of domains"
    - "resolve A records for many subdomains"
    - "check MX / TXT records across many domains"

    For a single domain, use dns_query. For all record types on one domain,
    use dns_query_all.

    Examples:
        - resolve A records for a list of subdomains during recon
        - verify MX records across multiple related domains
        - bulk TXT record audit for SPF / DKIM / DMARC compliance
    """
    client = get_client(ctx)
    resolver_id = derive_resolver_id(nameserver, resolver_type)
    semaphore = asyncio.Semaphore(max_workers)

    async def query_one(domain_raw: str) -> dict:
        try:
            domain = validate_domain(domain_raw)
        except ValueError as exc:
            return {
                "domain": domain_raw,
                "record_type": record_type,
                "error": str(exc),
                "error_type": "VALIDATION",
            }
        async with semaphore:
            start = time.perf_counter()
            try:
                records = await client.query(
                    domain, record_type, nameserver, resolver_type, timeout
                )
            except DNSQueryError as exc:
                elapsed = time.perf_counter() - start
                return {
                    "domain": domain,
                    "record_type": record_type,
                    "error": exc.message,
                    "error_type": exc.error_type,
                    "query_time_seconds": round(elapsed, 3),
                }
            elapsed = time.perf_counter() - start
            return {
                "domain": domain,
                "record_type": record_type,
                "records": records,
                "record_count": len(records),
                "query_time_seconds": round(elapsed, 3),
            }

    overall_start = time.perf_counter()
    tasks = [query_one(d) for d in domains]
    raw_results = await asyncio.gather(*tasks, return_exceptions=True)
    total_query_time = time.perf_counter() - overall_start

    results: list[dict] = []
    for result in raw_results:
        if isinstance(result, BaseException):
            if isinstance(result, (asyncio.CancelledError, KeyboardInterrupt)):
                raise result
            raise ToolError(f"Unexpected error during bulk query: {result}") from result
        results.append(result)

    return _curate_bulk_query_result(
        record_type, resolver_id, results, total_query_time
    )
