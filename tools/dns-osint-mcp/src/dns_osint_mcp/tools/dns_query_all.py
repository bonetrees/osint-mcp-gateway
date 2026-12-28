# pylint: disable=duplicate-code
"""DNS query-all tool — query all record types for a domain concurrently."""

import asyncio
import time
from typing import Annotated

from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..client import DNSQueryError
from ..server import get_client, mcp
from ..validation_types import DomainStr, IPv4Str, ResolverTypeStr
from ._curation_helpers import derive_resolver_id

_ALL_RECORD_TYPES: list[str] = [
    "A",
    "AAAA",
    "MX",
    "TXT",
    "NS",
    "SOA",
    "CNAME",
    "CAA",
    "SRV",
]
"""All record types queried by dns_query_all (PTR excluded)."""

_SILENT_ERROR_TYPES: set[str] = {"NXDOMAIN", "NODATA"}
"""Error types silently dropped — these are expected for missing record types."""


def _curate_query_all_result(
    domain: str,
    resolver_id: str,
    total_query_time: float,
    records: dict[str, list[str]],
    failed_types: list[str],
) -> dict:
    """Shape dns_query_all response for LLM consumption."""
    total_records = sum(len(recs) for recs in records.values())
    return {
        "domain": domain,
        "resolver": resolver_id,
        "total_query_time_seconds": round(total_query_time, 3),
        "records": records,
        "record_types_found": sorted(records.keys()),
        "total_records": total_records,
        "failed_types": failed_types,
    }


@mcp.tool(
    name="query_all",
    annotations={"read_only_hint": True, "open_world_hint": True},
    tags={"dns", "query", "recon"},
)
async def dns_query_all(  # pylint: disable=too-many-locals
    ctx: Context,
    domain: Annotated[
        DomainStr,
        Field(description="Domain name to query (e.g. example.com)."),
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
        Field(description="Per-type query timeout in seconds.", gt=0),
    ] = 10.0,
) -> dict:
    """Look up every DNS record type for a domain in one call.

    Queries A, AAAA, MX, TXT, NS, SOA, CNAME, CAA, and SRV records
    concurrently (3 at a time) and consolidates the results. PTR is
    excluded — use dns_reverse_lookup for IP-to-hostname queries.
    Missing record types are silently skipped so the response stays clean.

    Common phrasings this answers:
    - "all DNS records for a domain"
    - "full DNS reconnaissance / enumeration on a domain"
    - "every record type for a domain"
    - "complete DNS picture / DNS audit for a domain"

    For one record type at a time, use dns_query. PTR records are not
    included here — use dns_reverse_lookup for an IP-to-hostname query.

    Examples:
        - full DNS reconnaissance on a target domain
        - enumerate all DNS records for a security assessment
        - discover mail, nameserver, and CAA configuration in one call
    """
    client = get_client(ctx)
    resolver_id = derive_resolver_id(nameserver, resolver_type)
    semaphore = asyncio.Semaphore(3)

    async def query_one_type(
        record_type: str,
    ) -> tuple[str, list[str] | None, str | None]:
        async with semaphore:
            try:
                records = await client.query(
                    domain, record_type, nameserver, resolver_type, timeout
                )
                return record_type, records, None
            except DNSQueryError as exc:
                return record_type, None, exc.error_type

    start = time.perf_counter()
    tasks = [query_one_type(rt) for rt in _ALL_RECORD_TYPES]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    total_query_time = time.perf_counter() - start

    records: dict[str, list[str]] = {}
    failed_types: list[str] = []

    for result in results:
        if isinstance(result, BaseException):
            if isinstance(result, (asyncio.CancelledError, KeyboardInterrupt)):
                raise result
            raise ToolError(f"Unexpected error during query: {result}") from result
        record_type, recs, error_type = result
        if error_type is not None:
            if error_type not in _SILENT_ERROR_TYPES:
                failed_types.append(record_type)
        elif recs:
            records[record_type] = recs

    return _curate_query_all_result(
        domain, resolver_id, total_query_time, records, failed_types
    )
