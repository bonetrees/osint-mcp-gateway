"""create_pulse — create a new OTX pulse to document threat findings."""

from typing import Annotated

from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..client import OTXAPIError
from ..server import get_client, mcp
from ..validation_types import TLPStr
from ..logging_config import setup_logging

logger = setup_logging("otx-mcp.tools.create_pulse")


def _curate_created_pulse(raw: dict) -> dict:
    """Extract confirmation fields from the created pulse.

    Args:
        raw: Created pulse dict from the SDK.

    Returns:
        Minimal confirmation with id, name, indicator_count, created,
        public, and tlp.
    """
    return {
        "id": raw.get("id", ""),
        "name": raw.get("name", ""),
        "indicator_count": raw.get("indicator_count", 0),
        "created": raw.get("created", ""),
        "public": raw.get("public", True),
        "tlp": (raw.get("TLP", raw.get("tlp", "")) or "").lower(),
    }


@mcp.tool(
    name="create_pulse",
    annotations={"readOnlyHint": False, "openWorldHint": True},
    tags={"otx", "pulse", "write"},
)
async def create_pulse(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    ctx: Context,
    name: Annotated[
        str,
        Field(
            min_length=5,
            max_length=64,
            description="Pulse name (5-64 characters).",
        ),
    ],
    description: Annotated[
        str,
        Field(
            default="",
            description="Pulse description.",
        ),
    ] = "",
    indicators: Annotated[
        list[dict] | None,
        Field(
            default=None,
            description=(
                "List of indicator dicts, each with 'indicator' (str) and "
                "'type' (str) keys. Types include: IPv4, IPv6, domain, "
                "hostname, URL, FileHash-MD5, FileHash-SHA1, FileHash-SHA256, "
                "CVE, email, URI, FilePath, Mutex, CIDR. "
                'Example: [{"indicator": "8.8.8.8", "type": "IPv4"}]'
            ),
        ),
    ] = None,
    tags: Annotated[
        list[str] | None,
        Field(
            default=None,
            description="Tags for categorization (e.g., ['apt29', 'ransomware']).",
        ),
    ] = None,
    references: Annotated[
        list[str] | None,
        Field(
            default=None,
            description="Reference URLs.",
        ),
    ] = None,
    tlp: Annotated[
        TLPStr,
        Field(
            default="green",
            description=(
                "TLP level: white (unrestricted), green (community), "
                "amber (limited), red (restricted). Default: green."
            ),
        ),
    ] = "green",
    public: Annotated[
        bool,
        Field(
            default=True,
            description=(
                "Whether the pulse is public. Must be False if TLP is "
                "'red' or 'amber'."
            ),
        ),
    ] = True,
) -> dict:
    """Create a new OTX pulse — author a new threat intel report on AlienVault OTX.

    Use this to publish a new threat intelligence report (pulse) to OTX
    documenting a malware family, threat actor, campaign, or incident.
    This is the only write operation in the OTX backend — all other
    OTX tools are read-only.

    Common phrasings this answers:
    - "create a new threat report on OTX"
    - "publish an OTX pulse"
    - "author a threat intel report"
    - "submit IOCs to OTX as a pulse"

    Check your existing pulses first to avoid duplicates.

    Indicator types for creation accept a broader set than indicator
    lookups — includes "email", "URI", "FilePath", "Mutex", "CIDR"
    in addition to the standard types.

    If TLP is "red" or "amber", the pulse must be private
    (``public=False``). Default TLP is "green" (not "white").

    Examples:
        name="Suspicious IPs", indicators=[{"indicator": "1.2.3.4", "type": "IPv4"}]
        name="APT Report", tags=["apt"], tlp="amber", public=False
    """
    # Validate TLP/public cross-field constraint
    if tlp in ("red", "amber") and public:
        raise ToolError(
            f"TLP '{tlp}' requires public=False. "
            "Red and amber pulses cannot be public."
        )

    client = get_client(ctx)
    logger.info("create_pulse: %s (tlp=%s, public=%s)", name, tlp, public)
    try:
        raw = await client.create_pulse(
            name=name,
            description=description,
            indicators=indicators or [],
            tags=tags or [],
            references=references or [],
            tlp=tlp,
            public=public,
        )
    except OTXAPIError as exc:
        raise ToolError(str(exc)) from exc
    except TimeoutError:
        raise ToolError(f"OTX query timed out after {client.timeout}s") from None
    return _curate_created_pulse(raw)
