"""List all available OSINT backend services and their health.

Introspection tool — gives Claude orientation at the start of an
investigation by showing what capabilities are available.
"""

from fastmcp import Context

from .. import __version__
from ..backends import BACKENDS, LOCAL_TOOL_COUNT
from ..gateway import gateway, get_health_monitor


@gateway.tool(
    name="list_backends",
    annotations={"readOnlyHint": True, "openWorldHint": False},
    tags={"gateway", "introspection"},
)
async def list_backends(ctx: Context) -> dict:
    """List all available OSINT backend services and their health.

    Returns a structured overview of each backend: what it does, whether it's
    currently reachable, and how many tools it provides. Use this at the start
    of an investigation to understand what capabilities are available, then
    use search_tools to discover specific tools by intent.

    The gateway aggregates tools from multiple OSINT services. Tools are
    namespaced by backend (e.g., shodan_host_lookup, dns_query, vt_file_report)
    and discovered via the search_tools / call_tool flow rather than enumerated
    here — this keeps the catalog scalable as backends grow.

    The status field is the canonical reachability signal. tool_count reflects
    what each backend offers when healthy, not what's reachable right now;
    total_tools is the same.
    """
    monitor = get_health_monitor(ctx)
    health_state = monitor.state

    backends = {}
    for key, config in BACKENDS.items():
        backends[key] = {
            "display_name": config["display_name"],
            "description": config["description"],
            "status": health_state.get(key, {}).get("status", "unknown"),
            "tool_count": config["tool_count"],
        }

    total_tools = sum(b["tool_count"] for b in BACKENDS.values()) + LOCAL_TOOL_COUNT

    return {
        "gateway_version": __version__,
        "backend_count": len(BACKENDS),
        "total_tools": total_tools,
        "backends": backends,
    }
