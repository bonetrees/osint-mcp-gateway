"""Async Shodan API client using httpx.

This module provides an async HTTP client that calls the Shodan REST API
directly, replacing the synchronous ``shodan`` Python library. The
``ShodanAsyncClient`` is an async context manager that manages the
underlying ``httpx.AsyncClient`` lifecycle.
"""

from types import TracebackType

import httpx
from decouple import config, UndefinedValueError

from .logging_config import setup_logging

logger = setup_logging("shodan-mcp.client")


class ShodanAPIError(Exception):
    """Error returned by the Shodan API.

    Attributes:
        message: Human-readable error description.
        status_code: HTTP status code from the API response, or None for
            non-HTTP errors (missing key, connection failure).
    """

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class ShodanAsyncClient:
    """Async Shodan REST API client using httpx.

    Use as an async context manager to ensure the underlying HTTP session
    is properly closed on shutdown::

        async with ShodanAsyncClient(api_key="...") as client:
            info = await client.info()

    Args:
        api_key: Shodan API key, or ``None`` to defer the error to first call.
        _transport: Optional httpx transport override (used in tests).
    """

    def __init__(
        self,
        api_key: str | None,
        *,
        _transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._api_key = api_key
        self._http = httpx.AsyncClient(
            transport=_transport,
            base_url="https://api.shodan.io",
            timeout=30.0,
        )
        logger.info("Shodan async client created")

    async def __aenter__(self) -> "ShodanAsyncClient":
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        await self._http.aclose()
        logger.info("Shodan async client closed")

    @classmethod
    def from_environment(cls) -> "ShodanAsyncClient":
        """Create client from ``SHODAN_API_KEY`` environment variable.

        If the key is missing the client is still created — the error is
        deferred to the first API call so the server can start and report
        the problem through the MCP tool response instead of crashing.

        Returns:
            A new ``ShodanAsyncClient`` instance (api_key may be ``None``).
        """
        try:
            api_key = config("SHODAN_API_KEY")
        except UndefinedValueError:
            logger.warning(
                "SHODAN_API_KEY not set — client created but API calls will fail"
            )
            api_key = None
        return cls(api_key)

    async def _request(self, path: str, params: dict | None = None) -> dict:
        """Send a GET request to the Shodan API.

        Args:
            path: API endpoint path (e.g. ``/api-info``).
            params: Additional query parameters (``key`` is added automatically).

        Returns:
            Parsed JSON response as a dictionary.

        Raises:
            ShodanAPIError: On HTTP errors, JSON parse failures, or API-level
                error responses.
        """
        if self._api_key is None:
            raise ShodanAPIError(
                "SHODAN_API_KEY environment variable not set. "
                "Get your key from https://account.shodan.io/ and add it to .env"
            )

        request_params = dict(params) if params else {}
        request_params.pop("key", None)
        request_params["key"] = self._api_key

        try:
            response = await self._http.get(path, params=request_params)
        except httpx.HTTPError as exc:
            logger.error("HTTP error calling Shodan API: %s", exc)
            raise ShodanAPIError(
                "Connection error while communicating with Shodan API"
            ) from exc

        if response.status_code in (401, 403):
            raise ShodanAPIError(
                "Invalid API key or insufficient permissions",
                status_code=response.status_code,
            )
        if response.status_code == 502:
            raise ShodanAPIError(
                "Shodan API is temporarily unavailable (502)",
                status_code=502,
            )
        if response.status_code != 200:
            raise ShodanAPIError(
                f"Unexpected HTTP {response.status_code}",
                status_code=response.status_code,
            )

        try:
            data = response.json()
        except ValueError as exc:
            raise ShodanAPIError("Invalid JSON in API response") from exc

        if isinstance(data, dict) and "error" in data:
            raise ShodanAPIError(data["error"])

        return data

    async def host(self, ip: str, history: bool = False, minify: bool = False) -> dict:
        """Look up host information for an IP address.

        Args:
            ip: IPv4 address to look up.
            history: Include historical scan data.
            minify: Return minimal data with only essential fields.

        Returns:
            Dictionary containing host information.

        Raises:
            ShodanAPIError: If the API call fails.
        """
        logger.info("Looking up host: %s", ip)
        params: dict[str, str | bool] = {}
        if history:
            params["history"] = history
        if minify:
            params["minify"] = minify
        return await self._request(f"/shodan/host/{ip}", params)

    async def search(self, query: str, limit: int = 10) -> dict:
        """Search Shodan database with a query.

        Args:
            query: Shodan search query.
            limit: Maximum number of results to return.

        Returns:
            Dictionary containing search results.

        Raises:
            ShodanAPIError: If the API call fails.
        """
        logger.info("Searching Shodan: %s", query)
        data = await self._request(
            "/shodan/host/search",
            {"query": query, "page": 1, "minify": True},
        )
        # Shodan REST API returns up to 100 results per page; trim to limit
        if "matches" in data and len(data["matches"]) > limit:
            data["matches"] = data["matches"][:limit]
        return data

    async def count(self, query: str) -> dict:
        """Count search results without fetching host data.

        Args:
            query: Shodan search query.

        Returns:
            Dictionary containing total count and optional facets.

        Raises:
            ShodanAPIError: If the API call fails.
        """
        logger.info("Counting results for: %s", query)
        return await self._request("/shodan/host/count", {"query": query})

    async def info(self) -> dict:
        """Get account information including credits and plan details.

        Returns:
            Dictionary containing account information.

        Raises:
            ShodanAPIError: If the API call fails.
        """
        logger.info("Fetching account information")
        return await self._request("/api-info")
