"""WHOIS domain registration lookup via RDAP.

Queries RDAP for domain registration data including registrant,
dates, nameservers, and privacy redaction status.
"""

from typing import Annotated

import whoisit.errors
from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import DomainStr

logger = setup_logging("whois-mcp.tools.domain")

# Keywords indicating WHOIS privacy/proxy registration (case-insensitive)
_PRIVACY_KEYWORDS = ["REDACTED", "GDPR", "Privacy", "Withheld", "DATA PROTECTED"]


def _curate_domain(raw: dict) -> dict:
    """Extract LLM-relevant fields from a whoisit domain RDAP response.

    Args:
        raw: Raw dict returned by ``whoisit.domain()``.

    Returns:
        Curated dict with 13 fields for LLM consumption.
    """
    # Registrant entity extraction
    entities = raw.get("entities") or {}
    registrant = (entities.get("registrant") or [{}])[0]
    registrant_name = registrant.get("name")
    registrant_org = registrant.get("organization")
    registrant_email = registrant.get("email")
    registrant_country = (
        registrant.get("address", {}).get("country")
        if isinstance(registrant.get("address"), dict)
        else None
    )

    # Abuse contact extraction
    abuse = (entities.get("abuse") or [{}])[0]
    abuse_email = abuse.get("email")

    # Privacy redaction heuristic
    privacy_redacted = False
    if registrant_name and any(
        kw.lower() in registrant_name.lower() for kw in _PRIVACY_KEYWORDS
    ):
        privacy_redacted = True
    elif (
        registrant
        and any(k in registrant for k in ("name", "organization", "email"))
        and registrant_name is None
        and registrant_org is None
        and registrant_email is None
    ):
        # All contact fields None despite entity having contact keys
        privacy_redacted = True

    # Date serialization — whoisit returns datetime objects
    reg_date = raw.get("registration_date")
    exp_date = raw.get("expiration_date")
    last_changed = raw.get("last_changed_date")

    return {
        "domain": raw.get("name"),
        "registry": raw.get("rir"),  # domains use registries, not RIRs
        "registration_date": reg_date.isoformat() if reg_date else None,
        "expiration_date": exp_date.isoformat() if exp_date else None,
        "last_changed_date": last_changed.isoformat() if last_changed else None,
        "status": raw.get("status"),
        "nameservers": raw.get("nameservers"),
        "registrant_name": registrant_name,
        "registrant_org": registrant_org,
        "registrant_email": registrant_email,
        "registrant_country": registrant_country,
        "abuse_email": abuse_email,
        "privacy_redacted": privacy_redacted,
    }


@mcp.tool(
    name="domain",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"whois", "domain", "registration"},
)
async def whois_domain(
    ctx: Context,
    domain: Annotated[
        DomainStr,
        Field(description="Domain name to look up (e.g. example.com)."),
    ],
) -> dict:
    """Domain WHOIS / registration lookup via RDAP.

    Use this to find who registered a domain (the registrant), when it
    was registered and when it expires, its TLD registry, nameservers,
    and whether WHOIS privacy / proxy redaction is in effect.

    Common phrasings this answers:
    - "who registered this domain" / "who owns this domain"
    - "domain registration data / record"
    - "WHOIS lookup for a domain" / "RDAP lookup for a domain"
    - "registrant for a domain" / "abuse contact for a domain"
    - "when does this domain expire"
    - "is this domain behind WHOIS privacy"

    Examples:
        - "who owns example.com" -> registrant and registry
        - "when does suspicious-site.net expire" -> expiration date
        - "is this domain behind WHOIS privacy" -> privacy_redacted field

    Tips:
        - provide a bare domain (example.com), not a URL
        - if you have an IP instead, use the IP lookup tool
        - the response returns the TLD registry (e.g. VeriSign for .com),
          not the registrar (the company the domain was bought through)
        - pivot to the IP lookup with resolved addresses for network ownership
    """
    client = get_client(ctx)
    try:
        raw = await client.domain(domain)
    except whoisit.errors.UnsupportedError as exc:
        raise ToolError(f"No RDAP service available for '{domain}': {exc}") from exc
    except whoisit.errors.QueryError as exc:
        status = getattr(exc, "status_code", None)
        if status == 404:
            raise ToolError(f"Domain '{domain}' not found in RDAP") from exc
        if status == 429:
            raise ToolError(
                f"Rate limited by RDAP server for '{domain}' — try again shortly"
            ) from exc
        raise ToolError(f"RDAP query failed for '{domain}': {exc}") from exc
    except TimeoutError as exc:
        raise ToolError(
            f"RDAP lookup timed out for '{domain}' " f"(timeout: {client.timeout}s)"
        ) from exc
    return _curate_domain(raw)
