"""Check the health status of all OSINT backend services.

Diagnostics tool — lets Claude verify service availability before
starting an investigation or diagnose tool failures.
"""

from fastmcp import Context

from ..backends import BACKENDS
from ..gateway import gateway, get_health_monitor


@gateway.tool(
    name="gateway_status",
    annotations={"readOnlyHint": True, "openWorldHint": False},
    tags={"gateway", "health", "introspection"},
)
async def gateway_status(ctx: Context) -> dict:
    """Check the health status of all OSINT backend services.

    Returns the current status of each backend (unknown, up, or down),
    when it was last checked, and any error details. Use this to diagnose
    tool failures or verify service availability before starting an
    investigation.

    Health checks run automatically at a configurable interval (default
    60 seconds). This tool returns the most recent check results without
    triggering a new check.
    """
    monitor = get_health_monitor(ctx)
    health_state = monitor.state

    # Derive overall status
    statuses = [s["status"] for s in health_state.values()]
    any_up = "up" in statuses
    all_up = all(s == "up" for s in statuses)

    if all_up:
        overall = "healthy"
    elif any_up:
        overall = "degraded"
    else:
        overall = "all_down"

    # Build per-backend details with display names
    down_names = []
    backends = {}
    for key, state in health_state.items():
        backends[key] = {
            "status": state["status"],
            "display_name": BACKENDS[key]["display_name"],
            "last_check": state["last_check"],
            "last_error": state["last_error"],
        }
        if state["status"] != "up":
            down_names.append(key)

    # Build summary consistent with overall status
    if overall == "healthy":
        summary = "all healthy"
    elif overall == "all_down":
        summary = f"all down: {', '.join(down_names)}"
    else:
        summary = f"degraded: {', '.join(down_names)} down"

    return {
        "status": overall,
        "summary": summary,
        "backends": backends,
    }
