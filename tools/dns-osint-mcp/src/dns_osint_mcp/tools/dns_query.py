# pylint: disable=duplicate-code
"""DNS query tool — single domain, single record type."""

import time
from typing import Annotated

from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..client import DNSQueryError
from ..server import get_client, mcp
from ..validation_types import DomainStr, IPv4Str, RecordTypeStr, ResolverTypeStr
from ._curation_helpers import derive_resolver_id


def _curate_query_result(
    domain: str,
    record_type: str,
    records: list[str],
    query_time: float,
    resolver_id: str,
) -> dict:
    """Shape dns_query response for LLM consumption."""
    return {
        "domain": domain,
        "record_type": record_type,
        "records": records,
        "record_count": len(records),
        "query_time_seconds": round(query_time, 3),
        "resolver": resolver_id,
    }


@mcp.tool(
    name="query",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"dns", "query"},
)
async def dns_query(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    ctx: Context,
    domain: Annotated[
        DomainStr,
        Field(description="Domain name to query (e.g. example.com)."),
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
        Field(description="Query timeout in seconds.", gt=0),
    ] = 10.0,
) -> dict:
    """Query DNS records for a domain.

    Use this tool to look up specific DNS record types for a domain.
    Returns the matching records, count, and timing information.

    Examples:
        - Look up A records for example.com
        - Check MX records to find mail servers
        - Query TXT records for SPF/DKIM configuration
    """
    client = get_client(ctx)
    resolver_id = derive_resolver_id(nameserver, resolver_type)
    start = time.perf_counter()
    try:
        records = await client.query(
            domain, record_type, nameserver, resolver_type, timeout
        )
    except DNSQueryError as exc:
        raise ToolError(f"DNS query failed [{exc.error_type}]: {exc.message}") from exc
    query_time = time.perf_counter() - start
    return _curate_query_result(domain, record_type, records, query_time, resolver_id)
