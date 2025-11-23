"""Response formatters for Shodan data.

This module provides functions to format Shodan API responses into MCP TextContent
objects with consistent styling and structure. Each formatter takes raw API data
and returns a formatted TextContent response suitable for LLM consumption.
"""

import json
from mcp.types import TextContent


def format_host_info(host_data: dict, ip: str) -> TextContent:
    """Format host information response.

    Transforms raw Shodan host data into a structured, readable format with
    clear sections for IP info, location, network details, and services.

    Args:
        host_data: Raw host data from Shodan API
        ip: IP address being looked up (for header)

    Returns:
        Formatted TextContent response with markdown header and JSON body

    Example:
        >>> host_data = {"ip_str": "8.8.8.8", "ports": [53, 443]}
        >>> result = format_host_info(host_data, "8.8.8.8")
        >>> print(result.text)
        **Shodan Host Information for 8.8.8.8**
        ...
    """
    response = {
        "ip": host_data.get("ip_str"),
        "country": host_data.get("country_name"),
        "city": host_data.get("city"),
        "organization": host_data.get("org"),
        "isp": host_data.get("isp"),
        "asn": host_data.get("asn"),
        "ports": host_data.get("ports", []),
        "hostnames": host_data.get("hostnames", []),
        "last_update": host_data.get("last_update"),
        "services": [],
    }

    # Extract service information from each port scan
    for service in host_data.get("data", []):
        service_info = {
            "port": service.get("port"),
            "protocol": service.get("transport"),
            "service": service.get("product"),
            "version": service.get("version"),
            "banner": (
                service.get("data", "")[:200] + "..."
                if len(service.get("data", "")) > 200
                else service.get("data", "")
            ),
        }
        response["services"].append(service_info)

    return TextContent(
        type="text",
        text=f"**Shodan Host Information for {ip}**\n\n"
        + json.dumps(response, indent=2, default=str),
    )


def format_search_results(results: dict, query: str) -> TextContent:
    """Format search results response.

    Transforms raw Shodan search results into a structured format with
    result count and detailed information for each match.

    Args:
        results: Raw search results from Shodan API
        query: Original search query (for header)

    Returns:
        Formatted TextContent response with markdown header and JSON body

    Example:
        >>> results = {"total": 1000, "matches": [...]}
        >>> result = format_search_results(results, "apache")
        >>> print(result.text)
        **Shodan Search Results for 'apache'**
        ...
    """
    response = {
        "query": query,
        "total_results": results.get("total", 0),
        "results_returned": len(results.get("matches", [])),
        "matches": [],
    }

    for match in results.get("matches", []):
        match_info = {
            "ip": match.get("ip_str"),
            "port": match.get("port"),
            "protocol": match.get("transport"),
            "country": match.get("location", {}).get("country_name"),
            "city": match.get("location", {}).get("city"),
            "organization": match.get("org"),
            "service": match.get("product"),
            "version": match.get("version"),
            "timestamp": match.get("timestamp"),
        }
        response["matches"].append(match_info)

    return TextContent(
        type="text",
        text=f"**Shodan Search Results for '{query}'**\n\n"
        + json.dumps(response, indent=2, default=str),
    )


def format_count_results(count_data: dict, query: str) -> TextContent:
    """Format count results response.

    Transforms raw Shodan count data into a simple format showing total
    results and optional facet breakdowns.

    Args:
        count_data: Raw count data from Shodan API
        query: Original search query (for header)

    Returns:
        Formatted TextContent response with markdown header and JSON body

    Example:
        >>> count_data = {"total": 5000, "facets": {...}}
        >>> result = format_count_results(count_data, "nginx")
        >>> print(result.text)
        **Shodan Count Results for 'nginx'**
        ...
    """
    response = {
        "query": query,
        "total_results": count_data.get("total", 0),
        "facets": count_data.get("facets", {}),
    }

    return TextContent(
        type="text",
        text=f"**Shodan Count Results for '{query}'**\n\n"
        + json.dumps(response, indent=2, default=str),
    )


def format_account_info(info: dict) -> TextContent:
    """Format account information response.

    Transforms raw Shodan account info into a readable format showing
    credits, plan details, and feature access.

    Args:
        info: Raw account info from Shodan API

    Returns:
        Formatted TextContent response with markdown header and JSON body

    Example:
        >>> info = {"query_credits": 100, "plan": "oss"}
        >>> result = format_account_info(info)
        >>> print(result.text)
        **Shodan API Account Information**
        ...
    """
    response = {
        "query_credits": info.get("query_credits"),
        "scan_credits": info.get("scan_credits"),
        "monitored_ips": info.get("monitored_ips"),
        "plan": info.get("plan"),
        "https": info.get("https"),
        "unlocked": info.get("unlocked"),
        "unlocked_left": info.get("unlocked_left"),
    }

    return TextContent(
        type="text",
        text="**Shodan API Account Information**\n\n"
        + json.dumps(response, indent=2, default=str),
    )


def format_error(error_message: str) -> TextContent:
    """Format error message response.

    Creates a consistent error message format for all error conditions.
    This ensures errors are always clearly marked and easy to parse.

    Args:
        error_message: Error message to format

    Returns:
        Formatted TextContent response with "Error: " prefix

    Example:
        >>> result = format_error("IP address is required")
        >>> print(result.text)
        Error: IP address is required
    """
    return TextContent(type="text", text=f"Error: {error_message}")
