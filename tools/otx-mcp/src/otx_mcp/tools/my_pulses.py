"""my_pulses — list pulses created by the authenticated user."""

from typing import Annotated

from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..client import OTXAPIError
from ..server import get_client, mcp
from ..validation_types import SearchLimit
from ..logging_config import setup_logging

logger = setup_logging("otx-mcp.tools.my_pulses")

_DESCRIPTION_MAX_LEN = 300


def _curate_my_pulse_entry(pulse: dict) -> dict:
    """Curate a single pulse for my_pulses list view.

    Args:
        pulse: Raw pulse dict from SDK.

    Returns:
        Curated pulse with description capped at 300 chars.
    """
    description = pulse.get("description", "") or ""
    if len(description) > _DESCRIPTION_MAX_LEN:
        description = description[:_DESCRIPTION_MAX_LEN]

    return {
        "id": pulse.get("id", ""),
        "name": pulse.get("name", ""),
        "description": description,
        "created": pulse.get("created", ""),
        "modified": pulse.get("modified", ""),
        "indicator_count": pulse.get("indicator_count", 0),
        "subscriber_count": pulse.get("subscriber_count", 0),
        "public": pulse.get("public", True),
        "tlp": (pulse.get("TLP", pulse.get("tlp", "")) or "").lower(),
        "tags": pulse.get("tags", []),
    }


def _curate_my_pulses(raw: list[dict]) -> dict:
    """Wrap flat pulse list with count.

    Args:
        raw: Flat list of pulse dicts from the SDK.

    Returns:
        Wrapped dict with returned_count and curated pulses.
    """
    pulses = [_curate_my_pulse_entry(p) for p in raw]
    return {
        "returned_count": len(pulses),
        "pulses": pulses,
    }


@mcp.tool(
    name="my_pulses",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"otx", "pulse", "account"},
)
async def my_pulses(
    ctx: Context,
    limit: Annotated[
        SearchLimit,
        Field(
            default=10,
            description="Maximum results (1-25, default: 10).",
        ),
    ] = 10,
) -> dict:
    """List my OTX pulses — pulses I created (the authenticated user's own pulses).

    Returns the threat intel reports the calling user has authored. Use
    to check for duplicates before creating a new pulse, or to review
    what you've previously documented. Shows subscriber count to gauge
    community interest.

    Common phrasings this answers:
    - "my OTX pulses I created"
    - "list pulses I authored"
    - "my OTX threat intel reports"

    Examples:
        (no args — returns up to 10 pulses)
        limit=25
    """
    client = get_client(ctx)
    logger.info("my_pulses: limit=%d", limit)
    try:
        raw = await client.get_my_pulses(max_items=limit)
    except OTXAPIError as exc:
        raise ToolError(str(exc)) from exc
    except TimeoutError:
        raise ToolError(f"OTX query timed out after {client.timeout}s") from None
    return _curate_my_pulses(raw)
