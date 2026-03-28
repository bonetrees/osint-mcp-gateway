"""RIPEStat MCP tools package.

Tool submodules are imported here to trigger @mcp.tool() registration.
"""

from .announced_prefixes import announced_prefixes
from .as_routing_consistency import as_routing_consistency
from .asn_neighbours import asn_neighbours
from .bgp_updates import bgp_updates
from .looking_glass import looking_glass
from .network_info import network_info
from .related_prefixes import related_prefixes
from .routing_status import routing_status
from .visibility import visibility

__all__ = [
    "announced_prefixes",
    "as_routing_consistency",
    "asn_neighbours",
    "bgp_updates",
    "looking_glass",
    "network_info",
    "related_prefixes",
    "routing_status",
    "visibility",
]
