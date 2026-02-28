"""DNS OSINT tool modules — imported for side-effect registration with FastMCP."""

from . import (  # noqa: F401
    dns_bulk_query,
    dns_bulk_reverse_lookup,
    dns_propagation_check,
    dns_query,
    dns_query_all,
    dns_reverse_lookup,
    dns_wildcard_check,
)

__all__ = [
    "dns_query",
    "dns_query_all",
    "dns_reverse_lookup",
    "dns_bulk_query",
    "dns_bulk_reverse_lookup",
    "dns_propagation_check",
    "dns_wildcard_check",
]
