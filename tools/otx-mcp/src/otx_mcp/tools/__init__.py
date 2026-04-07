"""OTX MCP tool modules.

Importing this package triggers ``@mcp.tool()`` registration for all
tool modules on the shared FastMCP instance in ``server.py``.
"""

from . import (  # noqa: F401
    create_pulse,
    indicator_full,
    indicator_section,
    my_pulses,
    pulse_details,
    pulse_indicators,
    search_pulses,
    subscribed_pulses,
)

__all__ = [
    "create_pulse",
    "indicator_full",
    "indicator_section",
    "my_pulses",
    "pulse_details",
    "pulse_indicators",
    "search_pulses",
    "subscribed_pulses",
]
