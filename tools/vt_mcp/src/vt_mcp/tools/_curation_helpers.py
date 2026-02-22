"""Shared curation helpers for VirusTotal MCP tools.

Pure functions for extracting and formatting common fields from VT API
responses. Used by all report tool curators to keep output under ~2-3 KB.

This is a **private** module — NOT imported in ``tools/__init__.py``.
"""

from datetime import datetime, timezone


# Keys we keep from last_analysis_stats. VT also returns
# "confirmed-timeout", "failure", "type-unsupported" — those are
# internal noise an LLM doesn't need.
_KEPT_STAT_KEYS: tuple[str, ...] = (
    "malicious",
    "suspicious",
    "undetected",
    "harmless",
    "timeout",
)


def extract_detection_stats(attrs: dict) -> dict:
    """Extract detection statistics from VT attributes.

    Pulls ``last_analysis_stats`` and keeps only the five fields an LLM
    needs (malicious, suspicious, undetected, harmless, timeout).
    Missing keys default to ``0``.

    Args:
        attrs: ``attributes`` dict from a VT API response.

    Returns:
        Dict with exactly five integer-valued keys.
    """
    raw_stats = attrs.get("last_analysis_stats", {})
    return {key: raw_stats.get(key, 0) for key in _KEPT_STAT_KEYS}


def extract_top_detections(attrs: dict, max_count: int = 10) -> list[dict]:
    """Extract top malicious/suspicious detections from VT attributes.

    Filters ``last_analysis_results`` to entries with ``category`` of
    ``"malicious"`` or ``"suspicious"``, and returns up to *max_count*
    items as ``{vendor, result, category}`` dicts.

    Args:
        attrs: ``attributes`` dict from a VT API response.
        max_count: Maximum number of detections to return (default 10).

    Returns:
        List of detection dicts, each with ``vendor``, ``result``, and
        ``category`` keys.
    """
    results = attrs.get("last_analysis_results", {})
    detections: list[dict] = []
    for vendor_key, entry in results.items():
        category = entry.get("category", "")
        if category in ("malicious", "suspicious"):
            detections.append(
                {
                    "vendor": entry.get("engine_name", vendor_key),
                    "result": entry.get("result"),
                    "category": category,
                }
            )
        if len(detections) >= max_count:
            break
    return detections


def format_timestamp(epoch: int | None) -> str | None:
    """Convert a Unix epoch timestamp to an ISO 8601 UTC string.

    Args:
        epoch: Unix timestamp (seconds since epoch), or ``None``.

    Returns:
        ISO 8601 string (e.g. ``"2023-11-14T22:13:20+00:00"``), or
        ``None`` if *epoch* is ``None``.
    """
    if epoch is None:
        return None
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()
