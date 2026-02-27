"""Shared curation helpers for DNS tool responses.

Private module — not exported from tools/__init__.py.
Contains CDN detection, resolver ID derivation, and per-resolver
result shaping used across multiple tools.
"""

from ..client import RESOLVER_CONFIGS

CDN_INDICATORS: list[str] = [
    "cloudflare",
    "cloudfront",
    "akamai",
    "fastly",
    "amazonaws",
    "azureedge",
    "googleusercontent",
    "edgecastcdn",
    "stackpath",
]


def detect_cdn_pattern(records: list[str]) -> bool:
    """Check if any DNS records indicate CDN/hosting infrastructure."""
    return any(
        indicator in record.lower()
        for record in records
        for indicator in CDN_INDICATORS
    )


def derive_resolver_id(nameserver: str | None, resolver_type: str = "system") -> str:
    """Derive resolver ID matching DNSClient._make_resolver() logic.

    Centralises the derivation so tools can include resolver ID in
    responses without the client needing to expose it.
    """
    if nameserver:
        return f"custom-{nameserver}"
    if resolver_type in RESOLVER_CONFIGS:
        return resolver_type
    return "system"


def curate_resolver_result(
    nameserver: str,
    records: list[str] | None,
    query_time: float,
    error: str | None = None,
) -> dict:
    """Shape a per-resolver result for propagation-style tools.

    Used by Phase 4 propagation tool. Tested now for coverage.
    """
    result: dict = {
        "nameserver": nameserver,
        "query_time_seconds": round(query_time, 3),
    }
    if error is not None:
        result["error"] = error
        result["records"] = []
    else:
        result["records"] = records or []
    result["record_count"] = len(result["records"])
    return result
