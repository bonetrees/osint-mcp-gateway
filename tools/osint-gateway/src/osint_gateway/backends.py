"""Backend topology configuration.

Single source of truth for what backends exist and how to reach them.
Gateway modules iterate BACKENDS to mount proxies, check health, and
build tool listings.
"""

import os

from .logging_config import setup_logging

logger = setup_logging("osint-gateway.backends")

BACKENDS: dict[str, dict] = {
    "shodan": {
        "url": os.getenv("SHODAN_MCP_URL", "http://shodan:8000/mcp"),
        "display_name": "Shodan",
        "description": "Internet-connected device search and host reconnaissance",
    },
    "dns": {
        "url": os.getenv("DNS_MCP_URL", "http://dns-osint:8000/mcp"),
        "display_name": "DNS OSINT",
        "description": "DNS record queries, propagation checks, and bulk lookups",
    },
    "vt": {
        "url": os.getenv("VT_MCP_URL", "http://virustotal:8000/mcp"),
        "display_name": "VirusTotal",
        "description": "File, URL, domain, and IP threat intelligence",
    },
    "whois": {
        "url": os.getenv("WHOIS_MCP_URL", "http://whois:8000/mcp"),
        "display_name": "WHOIS",
        "description": "RDAP-based domain, IP, ASN, and prefix registration data",
    },
    "ripestat": {
        "url": os.getenv("RIPESTAT_MCP_URL", "http://ripestat:8000/mcp"),
        "display_name": "RIPEStat",
        "description": "BGP routing, prefix analysis, DNS delegation, and RPKI validation via RIPE NCC",
    },
    "otx": {
        "url": os.getenv("OTX_MCP_URL", "http://otx:8000/mcp"),
        "display_name": "AlienVault OTX",
        "description": "Community threat intelligence — indicator enrichment, pulse exploration, IOC extraction",
    },
}


def get_health_url(backend_key: str) -> str:
    """Derive the health check URL from the MCP endpoint URL.

    Replaces the /mcp path suffix with /health.
    Falls back to appending /health if /mcp isn't found.
    """
    normalized = BACKENDS[backend_key]["url"].rstrip("/")
    if normalized.endswith("/mcp"):
        return normalized[:-4] + "/health"
    return normalized + "/health"
