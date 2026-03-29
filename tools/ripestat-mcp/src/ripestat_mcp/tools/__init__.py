"""RIPEStat MCP tools package.

Tool submodules are imported here to trigger @mcp.tool() registration.
"""

from .address_space_hierarchy import address_space_hierarchy
from .announced_prefixes import announced_prefixes
from .as_routing_consistency import as_routing_consistency
from .asn_neighbours import asn_neighbours
from .bgp_updates import bgp_updates
from .historical_whois import historical_whois
from .iana_registry_info import iana_registry_info
from .looking_glass import looking_glass
from .network_info import network_info
from .related_prefixes import related_prefixes
from .rir import rir
from .rir_geo import rir_geo
from .routing_status import routing_status
from .visibility import visibility

__all__ = [
    "address_space_hierarchy",
    "announced_prefixes",
    "as_routing_consistency",
    "asn_neighbours",
    "bgp_updates",
    "historical_whois",
    "iana_registry_info",
    "looking_glass",
    "network_info",
    "related_prefixes",
    "rir",
    "rir_geo",
    "routing_status",
    "visibility",
]
