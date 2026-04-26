"""VirusTotal domain report tool.

Looks up a domain and returns reputation, DNS records, registrar info,
and detection summary.
"""

from typing import Annotated

from fastmcp import Context
from fastmcp.exceptions import ToolError
from pydantic import Field

from ..client import VirusTotalAPIError
from ..logging_config import setup_logging
from ..server import get_client, mcp
from ..validation_types import REL_LIMIT_DEFAULT, DomainStr, RelationshipLimit
from ._curation_helpers import (
    extract_detection_stats,
    extract_top_detections,
    format_timestamp,
)

logger = setup_logging("vt-mcp.tools.domain_report")


def _curate_certificate(cert: dict | None) -> dict | None:
    """Extract LLM-relevant fields from a VT HTTPS certificate.

    Returns ``None`` when the certificate is absent.
    """
    if not cert:
        return None

    issuer = cert.get("issuer", {})
    subject = cert.get("subject", {})
    validity = cert.get("validity", {})
    cert_sig = cert.get("cert_signature", {})
    sans = (cert.get("extensions", {}).get("subject_alternative_name", []))[:20]

    return {
        "thumbprint_sha256": cert.get("thumbprint_sha256"),
        "issuer_cn": issuer.get("CN"),
        "issuer_o": issuer.get("O"),
        "subject_cn": subject.get("CN"),
        "subject_alternative_names": sans,
        "not_before": validity.get("not_before"),
        "not_after": validity.get("not_after"),
        "serial_number": cert.get("serial_number"),
        "signature_algorithm": cert_sig.get("signature_algorithm"),
    }


def _curate_domain_report(
    raw: dict,
    *,
    enrich: bool = False,
    enriched_subdomains: list[dict] | None = None,
    subdomains_limit: int = 50,
    enrich_error: str | None = None,
) -> dict:
    """Extract LLM-relevant fields from a raw VT domain report.

    Keeps detection stats, top detections (≤10), categories (≤10),
    DNS records (≤20), popularity ranks (≤5), registrar metadata,
    subdomains (bundled or enriched), and HTTPS certificate.
    """
    attrs = raw.get("attributes", {})

    # Categories: dict of vendor → category, keep ≤10
    raw_categories = attrs.get("categories", {})
    categories = dict(list(raw_categories.items())[:10])

    # DNS records: keep ≤20
    dns_records = (attrs.get("last_dns_records") or [])[:20]

    # Popularity ranks: keep ≤5
    raw_ranks = attrs.get("popularity_ranks", {})
    popularity_ranks = dict(list(raw_ranks.items())[:5])

    result = {
        "domain": raw.get("id"),
        "detection_stats": extract_detection_stats(attrs),
        "reputation": attrs.get("reputation"),
        "categories": categories,
        "registrar": attrs.get("registrar"),
        "creation_date": format_timestamp(attrs.get("creation_date")),
        "last_update_date": format_timestamp(attrs.get("last_update_date")),
        "last_analysis_date": format_timestamp(attrs.get("last_analysis_date")),
        "dns_records": dns_records,
        "popularity_ranks": popularity_ranks,
        "tags": attrs.get("tags") or [],
        "top_detections": extract_top_detections(attrs),
    }

    # Certificate — plain attribute, not a relationship
    result["last_https_certificate"] = _curate_certificate(
        attrs.get("last_https_certificate")
    )

    # Subdomains
    if enrich and enrich_error:
        result["subdomains"] = {
            "returned_count": 0,
            "requested_limit": subdomains_limit,
            "records": [],
            "enrich_error": enrich_error,
        }
    elif enrich and enriched_subdomains is not None:
        records = []
        for item in enriched_subdomains:
            sub_attrs = item.get("attributes", {})
            records.append(
                {
                    "name": item.get("id"),
                    "observed_date": None,
                    "last_analysis_date": format_timestamp(
                        sub_attrs.get("last_analysis_date")
                    ),
                    "last_analysis_stats": extract_detection_stats(sub_attrs),
                    "reputation": sub_attrs.get("reputation"),
                    "registrar": sub_attrs.get("registrar"),
                    "creation_date": format_timestamp(sub_attrs.get("creation_date")),
                }
            )
        result["subdomains"] = {
            "returned_count": len(records),
            "requested_limit": subdomains_limit,
            "records": records,
        }
    else:
        bundled = raw.get("relationships", {}).get("subdomains", {}).get("data", [])
        records = []
        for item in bundled[:subdomains_limit]:
            ctx_attrs = item.get("context_attributes") or {}
            ts = ctx_attrs.get("timestamp")
            records.append(
                {
                    "name": item.get("id"),
                    "observed_date": format_timestamp(ts),
                }
            )
        result["subdomains"] = {
            "returned_count": len(records),
            "requested_limit": subdomains_limit,
            "bundled_cap_hint": 20,
            "records": records,
        }

    return result


@mcp.tool(
    name="domain_report",
    annotations={"readOnlyHint": True, "openWorldHint": True},
    tags={"virustotal", "domain", "dns"},
)
async def vt_domain_report(
    ctx: Context,
    domain: Annotated[
        DomainStr,
        Field(description="The domain name to look up (e.g. example.com)."),
    ],
    subdomains_limit: Annotated[
        RelationshipLimit,
        Field(
            description=(
                "Maximum number of subdomains to return (1-200, "
                "default 50). In default mode the actual cap is ~20 "
                "due to VT's bundled limit."
            ),
        ),
    ] = REL_LIMIT_DEFAULT,
    enrich: Annotated[
        bool,
        Field(
            description=(
                "Set to true to fetch full subdomain details via a "
                "second API call (credit cost: 2). Default mode "
                "returns up to ~20 subdomain names at no extra cost "
                "(credit cost: 1)."
            ),
        ),
    ] = False,
) -> dict:
    """Look up a domain on VirusTotal — reputation, DNS records, subdomains, and HTTPS certificate.

    Use this when you have a domain name and want to check its threat
    reputation on VirusTotal, see its DNS records, list its subdomains,
    or find out if security vendors flag it.

    Common phrasings this answers:
    - "domain reputation on VirusTotal"
    - "is this domain malicious / safe / flagged"
    - "subdomains for a domain"
    - "VirusTotal report for a domain"
    - "HTTPS certificate / SSL certificate for a domain"

    Examples:
        - check if a domain from a phishing email is malicious
        - get DNS records and registrar info for an investigation
        - see vendor categorizations for a domain

    Tips:
        - provide a bare domain (example.com), not a full URL
        - dns_records shows up to 20 recent DNS entries
        - popularity_ranks shows traffic ranking from up to 5 sources
        - last_https_certificate shows the domain's current HTTPS cert
        - default mode returns up to ~20 subdomain names (1 API call)
        - set enrich=True for subdomain detection stats and reputation (2 API calls)
    """
    client = get_client(ctx)
    try:
        raw = await client.get_domain_report(domain)
    except VirusTotalAPIError as exc:
        raise ToolError(f"VirusTotal API error: {exc.message}") from exc

    enriched_subdomains = None
    enrich_error = None
    if enrich:
        try:
            enriched_subdomains = await client.get_domain_subdomains_enriched(
                domain, limit=subdomains_limit
            )
        except VirusTotalAPIError as exc:
            logger.warning(
                "Enrich call failed for domain %s subdomains: %s",
                domain,
                exc.message,
            )
            enrich_error = exc.message

    return _curate_domain_report(
        raw,
        enrich=enrich,
        enriched_subdomains=enriched_subdomains,
        subdomains_limit=subdomains_limit,
        enrich_error=enrich_error,
    )
