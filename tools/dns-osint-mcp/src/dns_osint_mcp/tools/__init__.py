"""DNS OSINT tool modules — imported for side-effect registration with FastMCP."""

from . import (  # noqa: F401
    dns_query,
    dns_query_all,
    dns_reverse_lookup,
)

__all__ = ["dns_query", "dns_query_all", "dns_reverse_lookup"]
