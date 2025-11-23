"""Shodan API client wrapper.

This module provides a wrapper around the Shodan API with consistent error handling
and logging. The ShodanClient class can be instantiated with an API key or loaded
from environment variables, making it easier to test and mock.
"""

import shodan
from decouple import config, UndefinedValueError
from .logging_config import setup_logging

logger = setup_logging("shodan-mcp.client")


class ShodanClient:
    """Wrapper around Shodan API with consistent error handling.

    This class wraps the official Shodan Python library and provides:
    - Consistent error handling and logging
    - Environment-based initialization
    - Mockable interface for testing

    Example:
        >>> client = ShodanClient.from_environment()
        >>> if client:
        ...     host_info = client.host("8.8.8.8")
    """

    def __init__(self, api_key: str):
        """Initialize Shodan client with API key.

        Args:
            api_key: Shodan API key

        Raises:
            shodan.APIError: If API initialization fails
        """
        self._api = shodan.Shodan(api_key)
        logger.info("Shodan API client initialized successfully")

    @classmethod
    def from_environment(cls):
        """Create client from SHODAN_API_KEY environment variable.

        This is the recommended way to initialize the client in production.
        It handles missing or invalid API keys gracefully by returning None
        and logging appropriate error messages.

        Returns:
            ShodanClient instance or None if initialization fails

        Example:
            >>> client = ShodanClient.from_environment()
            >>> if not client:
            ...     print("Failed to initialize Shodan client")
        """
        try:
            api_key = config("SHODAN_API_KEY")
            return cls(api_key)
        except UndefinedValueError:
            logger.error("SHODAN_API_KEY environment variable not found")
            return None
        except shodan.APIError as e:
            logger.error(f"Failed to initialize Shodan API: {e}")
            return None

    def host(self, ip: str, history: bool = False, minify: bool = False) -> dict:
        """Look up host information for an IP address.

        Args:
            ip: IPv4 address to look up
            history: Include historical scan data (default: False)
            minify: Return minimal data with only essential fields (default: False)

        Returns:
            Dictionary containing host information including ports, services,
            location, organization, and other metadata

        Raises:
            shodan.APIError: If the API call fails (invalid IP, quota exceeded, etc.)

        Example:
            >>> client = ShodanClient.from_environment()
            >>> host_info = client.host("8.8.8.8")
            >>> print(host_info['ports'])
            [53, 443]
        """
        logger.info(f"Looking up host: {ip}")
        return self._api.host(ip, history=history, minify=minify)

    def search(self, query: str, limit: int = 10) -> dict:
        """Search Shodan database with a query.

        Args:
            query: Shodan search query using filters and keywords
                   Examples: 'apache port:80', 'country:US ssl:true'
            limit: Maximum number of results to return (default: 10)

        Returns:
            Dictionary containing search results with 'total' count and 'matches' list

        Raises:
            shodan.APIError: If the API call fails (invalid query, quota exceeded, etc.)

        Example:
            >>> client = ShodanClient.from_environment()
            >>> results = client.search("apache country:US", limit=5)
            >>> print(f"Found {results['total']} results")
        """
        logger.info(f"Searching Shodan: {query}")
        return self._api.search(query, limit=limit)

    def count(self, query: str) -> dict:
        """Count search results without fetching host data.

        This is useful for understanding the scale of results before running
        an expensive search operation. It's also cheaper in terms of API credits.

        Args:
            query: Shodan search query using same syntax as search()

        Returns:
            Dictionary containing 'total' count and optional 'facets' breakdown

        Raises:
            shodan.APIError: If the API call fails

        Example:
            >>> client = ShodanClient.from_environment()
            >>> count_info = client.count("apache port:80")
            >>> print(f"Total Apache servers on port 80: {count_info['total']}")
        """
        logger.info(f"Counting results for: {query}")
        return self._api.count(query)

    def info(self) -> dict:
        """Get account information including credits and plan details.

        Returns:
            Dictionary containing account information:
            - query_credits: Remaining query credits
            - scan_credits: Remaining scan credits
            - monitored_ips: Number of monitored IPs
            - plan: Current subscription plan
            - https: Whether HTTPS API access is enabled
            - unlocked: Whether certain features are unlocked
            - unlocked_left: Remaining unlocks

        Raises:
            shodan.APIError: If the API call fails

        Example:
            >>> client = ShodanClient.from_environment()
            >>> info = client.info()
            >>> print(f"Query credits remaining: {info['query_credits']}")
        """
        logger.info("Fetching account information")
        return self._api.info()
