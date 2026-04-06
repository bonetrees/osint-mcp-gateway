"""OTX MCP tool modules.

Importing this package triggers ``@mcp.tool()`` registration for all
tool modules on the shared FastMCP instance in ``server.py``.
"""

from . import (  # noqa: F401
    indicator_full,
    indicator_section,
)

__all__ = [
    "indicator_full",
    "indicator_section",
]
