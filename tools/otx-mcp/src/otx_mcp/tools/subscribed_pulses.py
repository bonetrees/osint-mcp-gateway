"""subscribed_pulses — pull the user's OTX subscription feed."""

from typing import Annotated

from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..client import OTXAPIError
from ..server import get_client, mcp
from ..validation_types import ISODatetimeStr, SubscriptionLimit
from ..logging_config import setup_logging

logger = setup_logging("otx-mcp.tools.subscribed_pulses")

_DESCRIPTION_MAX_LEN = 300


def _curate_subscribed_entry(pulse: dict) -> dict:
    """Curate a single pulse for subscription feed list view.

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
        "author_name": pulse.get("author_name", ""),
        "created": pulse.get("created", ""),
        "modified": pulse.get("modified", ""),
        "tags": pulse.get("tags", []),
        "indicator_count": pulse.get("indicator_count", 0),
        "tlp": (pulse.get("TLP", pulse.get("tlp", "")) or "").lower(),
    }


def _curate_subscribed_pulses(raw: list[dict]) -> dict:
    """Wrap flat pulse list with count.

    Args:
        raw: Flat list of pulse dicts from the SDK.

    Returns:
        Wrapped dict with returned_count and curated pulses.
    """
    pulses = [_curate_subscribed_entry(p) for p in raw]
    return {
        "returned_count": len(pulses),
        "pulses": pulses,
    }


@mcp.tool(
    name="subscribed_pulses",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"otx", "pulse", "subscription"},
)
async def subscribed_pulses(
    ctx: Context,
    modified_since: Annotated[
        ISODatetimeStr | None,
        Field(
            default=None,
            description=(
                "Only return pulses modified after this ISO datetime "
                "(e.g., '2025-01-15T00:00:00'). Optional."
            ),
        ),
    ] = None,
    limit: Annotated[
        SubscriptionLimit,
        Field(
            default=20,
            description="Maximum results per page (1-50, default: 20).",
        ),
    ] = 20,
) -> dict:
    """List OTX pulses I subscribe to — the user's OTX subscription feed.

    Returns pulses from subscribed authors and groups — the threat intel
    reports flowing into the user's feed. Use ``modified_since`` to get
    only recently updated threat intel (e.g., last 24 hours). Capped to
    first page to avoid downloading thousands of pulses.

    Common phrasings this answers:
    - "list OTX pulses I subscribe to"
    - "OTX subscription feed"
    - "recent threat intel from my OTX subscriptions"
    - "what's new in my OTX subscriptions"

    Use the pulse ID from results to get full metadata or extract IOCs.

    Examples:
        (no args — returns up to 20 recent pulses)
        modified_since="2025-06-01T00:00:00"
        modified_since="2025-06-01T00:00:00", limit=50
    """
    client = get_client(ctx)
    logger.info("subscribed_pulses: modified_since=%s limit=%d", modified_since, limit)
    try:
        raw = await client.get_subscribed_pulses(
            modified_since=modified_since, limit=limit
        )
    except OTXAPIError as exc:
        raise ToolError(str(exc)) from exc
    except TimeoutError:
        raise ToolError(f"OTX query timed out after {client.timeout}s") from None
    return _curate_subscribed_pulses(raw)
