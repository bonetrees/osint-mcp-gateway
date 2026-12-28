# pylint: disable=duplicate-code
"""DNS wildcard check tool — detect wildcard DNS records for a domain."""

import asyncio
import secrets
import string
import time
from typing import Annotated

from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..client import DNSQueryError
from ..server import get_client, mcp
from ..validation_types import (
    ClampedTestCount,
    DomainStr,
    IPv4Str,
    ResolverTypeStr,
)
from ._curation_helpers import derive_resolver_id, detect_cdn_pattern

_WILDCARD_QUERY_TYPES: list[str] = ["A", "CNAME"]
_SILENT_ERROR_TYPES: set[str] = {"NXDOMAIN", "NODATA", "SERVFAIL"}
"""Error types silently treated as 'no wildcard' — expected for non-existent subdomains."""
_RANDOM_LABEL_LENGTH = 32
_RANDOM_ALPHABET = string.ascii_lowercase + string.digits


def _generate_random_subdomain(domain: str) -> str:
    """Generate a random subdomain unlikely to exist."""
    label = "".join(
        secrets.choice(_RANDOM_ALPHABET) for _ in range(_RANDOM_LABEL_LENGTH)
    )
    return f"{label}.{domain}"


def _curate_wildcard_result(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    domain: str,
    test_count: int,
    wildcard_by_type: dict[str, dict],
    cdn_pattern_detected: bool,
    total_query_time: float,
    resolver_id: str,
) -> dict:
    """Shape dns_wildcard_check response for LLM consumption."""
    has_wildcard = any(info["detected"] for info in wildcard_by_type.values())
    return {
        "domain": domain,
        "test_count": test_count,
        "has_wildcard": has_wildcard,
        "wildcard_by_type": wildcard_by_type,
        "cdn_pattern_detected": cdn_pattern_detected,
        "total_query_time_seconds": round(total_query_time, 3),
        "resolver": resolver_id,
    }


@mcp.tool(
    name="wildcard_check",
    annotations={"read_only_hint": True, "open_world_hint": True},
    tags={"dns", "wildcard", "osint"},
)
async def dns_wildcard_check(  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-locals
    ctx: Context,
    domain: Annotated[
        DomainStr,
        Field(description="Domain name to check for wildcard DNS (e.g. example.com)."),
    ],
    test_count: Annotated[
        ClampedTestCount,
        Field(description="Number of random subdomains to test (1-10)."),
    ] = 3,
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
        Field(description="Per-query timeout in seconds.", gt=0),
    ] = 10.0,
) -> dict:
    """Detect DNS wildcards — does a domain have wildcard DNS records (*.domain) configured?

    Generates random subdomains that should not exist and queries them.
    If they resolve, the domain is using wildcard DNS records — meaning
    every subdomain answers, which makes brute-force subdomain
    enumeration unreliable. Also detects CDN patterns in the wildcard
    responses.

    Common phrasings this answers:
    - "detect DNS wildcards" / "wildcard DNS check"
    - "does *.example.com resolve"
    - "is this domain using a wildcard A record"
    - "is subdomain enumeration viable for this domain"

    Examples:
        - check if *.example.com has a wildcard A or CNAME record
        - detect CDN-based wildcard configurations (Cloudflare, Akamai, etc.)
        - decide whether subdomain enumeration will produce real subdomains
    """
    client = get_client(ctx)
    resolver_id = derive_resolver_id(nameserver, resolver_type)

    test_subdomains = [_generate_random_subdomain(domain) for _ in range(test_count)]

    # Collect records per type across all test subdomains
    records_by_type: dict[str, list[str]] = {rt: [] for rt in _WILDCARD_QUERY_TYPES}

    async def test_one(subdomain: str, record_type: str) -> tuple[str, list[str]]:
        """Query a single subdomain/type. Returns (record_type, records)."""
        try:
            records = await client.query(
                subdomain, record_type, nameserver, resolver_type, timeout
            )
            return record_type, records
        except DNSQueryError as exc:
            if exc.error_type in _SILENT_ERROR_TYPES:
                return record_type, []
            raise

    overall_start = time.perf_counter()
    tasks = [
        test_one(sub, rt) for sub in test_subdomains for rt in _WILDCARD_QUERY_TYPES
    ]
    raw_results = await asyncio.gather(*tasks, return_exceptions=True)
    total_query_time = time.perf_counter() - overall_start

    for result in raw_results:
        if isinstance(result, BaseException):
            if isinstance(result, (asyncio.CancelledError, KeyboardInterrupt)):
                raise result
            if isinstance(result, DNSQueryError):
                raise ToolError(
                    f"DNS query failed [{result.error_type}]: {result.message}"
                ) from result
            raise ToolError(
                f"Unexpected error during wildcard check: {result}"
            ) from result
        record_type, records = result
        records_by_type[record_type].extend(records)

    # Build wildcard_by_type with deduplication
    wildcard_by_type: dict[str, dict] = {}
    all_records: list[str] = []
    for rt in _WILDCARD_QUERY_TYPES:
        collected = records_by_type[rt]
        unique = sorted(set(collected))
        wildcard_by_type[rt] = {
            "detected": len(collected) > 0,
            "unique_records": unique,
        }
        all_records.extend(collected)

    cdn_pattern_detected = detect_cdn_pattern(all_records)

    return _curate_wildcard_result(
        domain,
        test_count,
        wildcard_by_type,
        cdn_pattern_detected,
        total_query_time,
        resolver_id,
    )
