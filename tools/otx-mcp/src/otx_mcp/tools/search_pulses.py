"""search_pulses — search OTX pulses by keyword."""

from typing import Annotated

from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..client import OTXAPIError
from ..server import get_client, mcp
from ..validation_types import SearchLimit
from ..logging_config import setup_logging

logger = setup_logging("otx-mcp.tools.search_pulses")

_DESCRIPTION_MAX_LEN = 300


def _curate_pulse_summary(pulse: dict) -> dict:
    """Curate a single pulse for list views (description truncated).

    Args:
        pulse: Raw pulse dict from SDK search results.

    Returns:
        Curated pulse summary with description capped at 300 chars.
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
        "adversary": pulse.get("adversary", ""),
        "tlp": (pulse.get("TLP", pulse.get("tlp", "")) or "").lower(),
        "indicator_count": pulse.get("indicator_count", 0),
        "subscriber_count": pulse.get("subscriber_count", 0),
        "malware_families": pulse.get("malware_families", []),
        "attack_ids": pulse.get("attack_ids", []),
        "targeted_countries": pulse.get("targeted_countries", []),
    }


def _curate_search_pulses(raw: dict, query: str) -> dict:
    """Curate search results with count, exact_match, and pulse summaries.

    Args:
        raw: Dict with ``results``, ``count``, and ``exact_match`` keys.
        query: Echoed back for context.

    Returns:
        Curated search results.
    """
    results = raw.get("results", [])
    return {
        "query": query,
        "count": raw.get("count", 0),
        "exact_match": raw.get("exact_match"),
        "returned_count": len(results),
        "pulses": [_curate_pulse_summary(p) for p in results],
    }


@mcp.tool(
    name="search_pulses",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"otx", "pulse", "search"},
)
async def search_pulses(
    ctx: Context,
    query: Annotated[
        str,
        Field(
            description=(
                "Search query — threat name, CVE, actor, or keyword "
                '(e.g., "ransomware", "APT29", "CVE-2021-44228", "Log4j")'
            ),
        ),
    ],
    limit: Annotated[
        SearchLimit,
        Field(
            default=10,
            description="Maximum results (1-25, default: 10).",
        ),
    ] = 10,
) -> dict:
    """Search OTX pulses (community threat intel reports) by keyword across public threat intelligence.

    Returns pulse / threat-report summaries with metadata. A pulse is a
    community-authored threat intelligence report on AlienVault OTX —
    typically about a malware family, threat actor, campaign, or CVE.

    Common phrasings this answers:
    - "search OTX pulses by keyword"
    - "find threat intel reports about a malware family / actor"
    - "search community threat reports"
    - "OTX search for a CVE / actor / ransomware"

    Use ``pulse_details`` for full metadata on a specific pulse, or
    ``pulse_indicators`` to extract the IOCs from a pulse.

    ``exact_match`` indicates whether the query matched a specific
    indicator in OTX (useful for IOC lookups). Descriptions are
    truncated to 300 characters in search results.

    Examples:
        query="ransomware"
        query="APT29", limit=25
        query="CVE-2021-44228"
    """
    client = get_client(ctx)
    logger.info("search_pulses: %s (limit=%d)", query, limit)
    try:
        raw = await client.search_pulses(query, max_results=limit)
    except OTXAPIError as exc:
        raise ToolError(str(exc)) from exc
    except TimeoutError:
        raise ToolError(f"OTX query timed out after {client.timeout}s") from None
    return _curate_search_pulses(raw, query)
