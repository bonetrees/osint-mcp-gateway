"""pulse_details — get full metadata for a specific pulse by ID."""

from typing import Annotated

from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..client import OTXAPIError
from ..server import get_client, mcp
from ..validation_types import PulseIdStr
from ..logging_config import setup_logging

logger = setup_logging("otx-mcp.tools.pulse_details")


def _curate_pulse_details(raw: dict) -> dict:
    """Extract pulse metadata, drop indicators list and internal fields.

    Args:
        raw: Single pulse dict from the SDK.

    Returns:
        Curated pulse metadata. Description is full (not truncated).
    """
    return {
        "id": raw.get("id", ""),
        "name": raw.get("name", ""),
        "description": raw.get("description", ""),
        "author_name": raw.get("author_name", ""),
        "created": raw.get("created", ""),
        "modified": raw.get("modified", ""),
        "tags": raw.get("tags", []),
        "targeted_countries": raw.get("targeted_countries", []),
        "industries": raw.get("industries", []),
        "adversary": raw.get("adversary", ""),
        "tlp": (raw.get("TLP", raw.get("tlp", "")) or "").lower(),
        "references": raw.get("references", []),
        "indicator_count": raw.get("indicator_count", 0),
        "subscriber_count": raw.get("subscriber_count", 0),
        "malware_families": raw.get("malware_families", []),
        "attack_ids": raw.get("attack_ids", []),
    }


@mcp.tool(
    name="pulse_details",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"otx", "pulse"},
)
async def pulse_details(
    ctx: Context,
    pulse_id: Annotated[
        PulseIdStr,
        Field(
            description=(
                "OTX pulse ID — a 24-character alphanumeric string "
                "(e.g., '58f15111d3bb0b0b8ac54662'). Found in indicator_full "
                "results under general → pulse_info."
            ),
        ),
    ],
) -> dict:
    """Full metadata for a specific OTX pulse / threat intel report by ID.

    Returns the complete pulse metadata: name, description, tags,
    targeted countries, adversary, TLP level, MITRE ATT&CK IDs, and
    references. A pulse is an OTX community-authored threat intelligence
    report.

    Common phrasings this answers:
    - "details on a specific OTX pulse"
    - "full metadata for an OTX pulse / threat report"
    - "OTX pulse details by ID"

    Use ``pulse_indicators`` to get the actual IOCs from this pulse.
    TLP color indicates sharing restrictions: white (unrestricted),
    green (community), amber (limited), red (restricted).

    Examples:
        pulse_id="58f15111d3bb0b0b8ac54662"
    """
    client = get_client(ctx)
    logger.info("pulse_details: %s", pulse_id)
    try:
        raw = await client.get_pulse_details(pulse_id)
    except OTXAPIError as exc:
        raise ToolError(str(exc)) from exc
    except TimeoutError:
        raise ToolError(f"OTX query timed out after {client.timeout}s") from None
    return _curate_pulse_details(raw)
