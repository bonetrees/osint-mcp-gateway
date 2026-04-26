"""Host lookup tool for Shodan MCP server.

Provides comprehensive information about IP addresses including services,
location, and organization details.
"""

from typing import Annotated

from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..client import ShodanAPIError
from ..server import mcp, get_client
from ..validation_types import IPv4Str
from ..logging_config import setup_logging

logger = setup_logging("shodan-mcp.tools.host_lookup")


def _curate_host_info(host_data: dict) -> dict:
    """Extract and rename fields from raw Shodan host data.

    Args:
        host_data: Raw host data from Shodan API.

    Returns:
        Curated dict with normalized field names and truncated banners.
    """
    response = {
        "ip": host_data.get("ip_str"),
        "country": host_data.get("country_name"),
        "city": host_data.get("city"),
        "organization": host_data.get("org"),
        "isp": host_data.get("isp"),
        "asn": host_data.get("asn"),
        "ports": host_data.get("ports", []),
        "hostnames": host_data.get("hostnames", []),
        "last_update": host_data.get("last_update"),
        "services": [],
    }

    for service in host_data.get("data", []):
        banner_raw = service.get("data", "")
        service_info = {
            "port": service.get("port"),
            "protocol": service.get("transport"),
            "service": service.get("product"),
            "version": service.get("version"),
            "banner": (
                banner_raw[:200] + "..." if len(banner_raw) > 200 else banner_raw
            ),
        }
        response["services"].append(service_info)

    return response


@mcp.tool(
    name="host_lookup",
    annotations={
        "title": "Shodan Host Lookup",
        "readOnlyHint": True,
        "openWorldHint": True,
    },
    tags={"shodan", "reconnaissance"},
)
async def shodan_host_lookup(
    ctx: Context,
    ip: Annotated[
        IPv4Str, Field(description="IPv4 address to look up (e.g., '8.8.8.8')")
    ],
    history: Annotated[bool, Field(description="Include historical scan data")] = False,
    minify: Annotated[
        bool, Field(description="Return minimal data with only essential fields")
    ] = False,
) -> dict:
    """Look up comprehensive information about a single IPv4 address using Shodan.

    Returns the full host profile from Shodan's last scan: open ports and
    running services, service banners, geographic location, ASN and network
    ownership, software products and versions, hostnames, and any known
    vulnerabilities (CVEs) Shodan has tagged for the host.

    Common phrasings this answers:
    - "what ports are open on this IP", "which services are running"
    - "service banners and versions for this host"
    - "vulnerabilities / CVEs known for this IP"
    - "geolocation, organization, or ASN for an IP"

    Best for: investigating a specific host, security assessment, network
    reconnaissance, identifying exposed services on one IP.

    Tip: use history=true for temporal analysis of how the host's services
    have changed over time.

    Args:
        ctx: FastMCP request context (injected automatically).
        ip: IPv4 address to look up (e.g., '8.8.8.8').
        history: Include historical scan data (default: False).
        minify: Return minimal data with only essential fields (default: False).

    Returns:
        Curated dict with host information.
    """
    client = get_client(ctx)

    logger.info("Looking up IP: %s (history=%s, minify=%s)", ip, history, minify)

    try:
        host_info = await client.host(ip, history=history, minify=minify)
        port_count = len(host_info.get("ports", []))
        logger.info("Successfully retrieved info for %s: %d ports", ip, port_count)
        return _curate_host_info(host_info)
    except ShodanAPIError as e:
        logger.error("Host lookup error for %s: %s", ip, e)
        raise ToolError(f"Failed to look up host: {e}") from e
