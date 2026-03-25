"""RIPEStat MCP tools package.

Tool submodules are imported here to trigger @mcp.tool() registration.
"""

from .as_routing_consistency import as_routing_consistency
from .asn_neighbours import asn_neighbours
from .bgp_updates import bgp_updates
from .looking_glass import looking_glass
from .routing_status import routing_status

__all__ = [
    "as_routing_consistency",
    "asn_neighbours",
    "bgp_updates",
    "looking_glass",
    "routing_status",
]
