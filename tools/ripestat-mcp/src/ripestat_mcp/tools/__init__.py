"""RIPEStat MCP tools package.

Tool submodules are imported here to trigger @mcp.tool() registration.
"""

from .address_space_hierarchy import address_space_hierarchy
from .announced_prefixes import announced_prefixes
from .as_routing_consistency import as_routing_consistency
from .asn_neighbours import asn_neighbours
from .bgp_updates import bgp_updates
from .dns_blocklists import dns_blocklists
from .dns_chain import dns_chain
from .historical_whois import historical_whois
from .iana_registry_info import iana_registry_info
from .looking_glass import looking_glass
from .maxmind_geo_lite import maxmind_geo_lite
from .network_info import network_info
from .related_prefixes import related_prefixes
from .reverse_dns import reverse_dns
from .reverse_dns_consistency import reverse_dns_consistency
from .reverse_dns_ip import reverse_dns_ip
from .rir import rir
from .rir_geo import rir_geo
from .routing_status import routing_status
from .rpki_history import rpki_history
from .rpki_validation import rpki_validation
from .visibility import visibility

__all__ = [
    "address_space_hierarchy",
    "announced_prefixes",
    "as_routing_consistency",
    "asn_neighbours",
    "bgp_updates",
    "dns_blocklists",
    "dns_chain",
    "historical_whois",
    "iana_registry_info",
    "looking_glass",
    "maxmind_geo_lite",
    "network_info",
    "related_prefixes",
    "reverse_dns",
    "reverse_dns_consistency",
    "reverse_dns_ip",
    "rir",
    "rir_geo",
    "routing_status",
    "rpki_history",
    "rpki_validation",
    "visibility",
]
