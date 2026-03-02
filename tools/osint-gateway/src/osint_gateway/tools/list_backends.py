"""List all available OSINT backend services and their tools.

Introspection tool — gives Claude orientation at the start of an
investigation by showing what capabilities are available.
"""

from fastmcp import Context

from .. import __version__
from ..backends import BACKENDS
from ..gateway import gateway, get_health_monitor


@gateway.tool(
    name="list_backends",
    annotations={"readOnlyHint": True, "openWorldHint": False},
    tags={"gateway", "introspection"},
)
async def list_backends(ctx: Context) -> dict:
    """List all available OSINT backend services and their tools.

    Returns a structured overview of each backend: what it does, whether it's
    currently healthy, and what tools it exposes. Use this at the start of an
    investigation to understand what capabilities are available.

    The gateway aggregates tools from multiple OSINT services. Tool names are
    prefixed with their backend domain (e.g., shodan_host_lookup, dns_query,
    vt_file_report).
    """
    monitor = get_health_monitor(ctx)
    health_state = monitor.state

    # Query live tools — down backends won't appear
    all_tools = await gateway.get_tools()
    tool_names = list(all_tools.keys())

    # Build per-backend details
    backends = {}
    total_tools = 0
    for key, config in BACKENDS.items():
        prefix = f"{key}_"
        backend_tools = sorted(t for t in tool_names if t.startswith(prefix))
        total_tools += len(backend_tools)
        backends[key] = {
            "display_name": config["display_name"],
            "description": config["description"],
            "status": health_state.get(key, {}).get("status", "unknown"),
            "tools": backend_tools,
        }

    return {
        "gateway_version": __version__,
        "backend_count": len(BACKENDS),
        "total_tools": total_tools,
        "backends": backends,
    }
