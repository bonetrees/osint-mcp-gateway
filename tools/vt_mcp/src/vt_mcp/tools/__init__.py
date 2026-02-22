"""VirusTotal MCP tools.

Importing this package triggers ``@mcp.tool()`` registration for all
tool modules on the shared ``FastMCP`` instance in ``server.py``.

Note: ``_curation_helpers`` is a private module and is NOT imported here.
"""

from . import (  # noqa: F401
    domain_report,
    file_report,
    ip_report,
    search,
    url_report,
    url_scan,
)

__all__ = [
    "domain_report",
    "file_report",
    "ip_report",
    "search",
    "url_report",
    "url_scan",
]
