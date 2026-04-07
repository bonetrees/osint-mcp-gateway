"""pulse_indicators — extract IOCs from a pulse."""

from typing import Annotated

from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..client import OTXAPIError
from ..server import get_client, mcp
from ..validation_types import PulseIdStr, IndicatorLimit
from ..logging_config import setup_logging

logger = setup_logging("otx-mcp.tools.pulse_indicators")


def _curate_pulse_indicators(raw: list[dict], pulse_id: str) -> dict:
    """Wrap flat indicator list with metadata and curate entries.

    Converts ``is_active`` from int (0/1) to bool. Drops internal fields.

    Args:
        raw: Flat list of indicator dicts from the SDK.
        pulse_id: Echoed back for context.

    Returns:
        Wrapped dict with pulse_id, returned_count, and curated indicators.
    """
    indicators = [
        {
            "indicator": entry.get("indicator", ""),
            "type": entry.get("type", ""),
            "title": entry.get("title", ""),
            "description": entry.get("description", ""),
            "created": entry.get("created", ""),
            "is_active": bool(entry.get("is_active", 0)),
            "role": entry.get("role"),
        }
        for entry in raw
    ]
    return {
        "pulse_id": pulse_id,
        "returned_count": len(indicators),
        "indicators": indicators,
    }


@mcp.tool(
    name="pulse_indicators",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"otx", "pulse", "ioc"},
)
async def pulse_indicators(
    ctx: Context,
    pulse_id: Annotated[
        PulseIdStr,
        Field(
            description=("OTX pulse ID — a 24-character alphanumeric string."),
        ),
    ],
    limit: Annotated[
        IndicatorLimit,
        Field(
            default=100,
            description=(
                "Maximum indicators to return (1-500, default: 100). "
                "Increase for large pulses."
            ),
        ),
    ] = 100,
) -> dict:
    """Extract indicators of compromise (IOCs) from an OTX pulse.

    Returns the core threat detection data: IP addresses, domains, hashes,
    URLs, and other IOCs that define the threat described in the pulse.

    Each indicator has a ``type`` field — use this with ``indicator_full``
    or ``indicator_section`` for deeper analysis of individual IOCs.

    The ``role`` field indicates the indicator's function in the attack
    chain when available (e.g., "c2", "payload_delivery").

    Examples:
        pulse_id="58f15111d3bb0b0b8ac54662"
        pulse_id="58f15111d3bb0b0b8ac54662", limit=500
    """
    client = get_client(ctx)
    logger.info("pulse_indicators: %s (limit=%d)", pulse_id, limit)
    try:
        raw = await client.get_pulse_indicators(pulse_id, limit=limit)
    except OTXAPIError as exc:
        raise ToolError(str(exc)) from exc
    except TimeoutError:
        raise ToolError(f"OTX query timed out after {client.timeout}s") from None
    return _curate_pulse_indicators(raw, pulse_id)
