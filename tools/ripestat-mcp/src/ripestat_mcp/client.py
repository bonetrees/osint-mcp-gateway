"""RIPEStatClient — async HTTP client for the RIPEstat Data API.

Single generic ``query(endpoint, params)`` method used by all tools.
Handles the RIPEstat response envelope, appends ``sourceapp`` to every
request, and raises ``RIPEStatAPIError`` for non-ok responses.
"""

import os
from types import TracebackType

import httpx

from .logging_config import setup_logging

logger = setup_logging("ripestat-mcp.client")

_BASE_URL = "https://stat.ripe.net/data"
_DEFAULT_TIMEOUT = 30.0
_DEFAULT_SOURCEAPP = "ripestat-mcp"


class RIPEStatAPIError(Exception):
    """Raised when RIPEstat returns a non-ok status in the response envelope."""


class RIPEStatClient:
    """Async context manager wrapping httpx for RIPEstat Data API queries.

    Usage::

        client = RIPEStatClient.from_environment()
        async with client:
            data = await client.query("asn-neighbours", {"resource": "3333"})
    """

    def __init__(
        self,
        *,
        timeout: float = _DEFAULT_TIMEOUT,
        sourceapp: str = _DEFAULT_SOURCEAPP,
    ) -> None:
        self._timeout = timeout
        self._sourceapp = sourceapp
        self._http: httpx.AsyncClient | None = None

    @property
    def timeout(self) -> float:
        """Configured timeout in seconds (read-only)."""
        return self._timeout

    @classmethod
    def from_environment(cls) -> "RIPEStatClient":
        """Create a client from environment variables.

        Reads ``RIPESTAT_TIMEOUT`` (default: 30.0) and
        ``RIPESTAT_SOURCEAPP`` (default: "ripestat-mcp").
        No API keys required — RIPEstat is a free public API.
        """
        env_timeout = os.environ.get("RIPESTAT_TIMEOUT")
        if env_timeout is None:
            timeout = _DEFAULT_TIMEOUT
        else:
            try:
                timeout = float(env_timeout)
                if timeout <= 0:
                    raise ValueError("must be positive")
            except ValueError:
                logger.warning(
                    "Invalid RIPESTAT_TIMEOUT value %r; falling back to default %.1f",
                    env_timeout,
                    _DEFAULT_TIMEOUT,
                )
                timeout = _DEFAULT_TIMEOUT
        sourceapp = os.environ.get("RIPESTAT_SOURCEAPP", _DEFAULT_SOURCEAPP)
        return cls(timeout=timeout, sourceapp=sourceapp)

    async def __aenter__(self) -> "RIPEStatClient":
        self._http = httpx.AsyncClient(
            timeout=httpx.Timeout(timeout=self._timeout),
        )
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        if self._http is not None:
            await self._http.aclose()
            self._http = None

    async def query(self, endpoint: str, params: dict) -> dict:
        """Query a RIPEstat Data API endpoint.

        Appends ``sourceapp`` to every request. Extracts ``data`` from the
        response envelope. Raises ``RIPEStatAPIError`` if the envelope
        ``status`` is not ``"ok"``.

        Args:
            endpoint: The endpoint name (e.g., "asn-neighbours").
            params: Query parameters for the endpoint.

        Returns:
            The ``data`` dict from the response envelope.

        Raises:
            RIPEStatAPIError: If the response status is not "ok".
            httpx.TimeoutException: If the request times out.
            httpx.HTTPStatusError: If the HTTP status code indicates an error.
        """
        if self._http is None:
            raise RuntimeError("Client not entered — use 'async with'")

        params = {**params, "sourceapp": self._sourceapp}
        url = f"{_BASE_URL}/{endpoint}/data.json"

        logger.debug("Querying %s with params %s", url, params)

        resp = await self._http.get(url, params=params)
        resp.raise_for_status()

        envelope = resp.json()
        logger.debug("Raw response from %s: %s", endpoint, envelope)

        status = envelope.get("status")
        if status != "ok":
            status_code = envelope.get("status_code", "unknown")
            raise RIPEStatAPIError(
                f"RIPEstat {endpoint} returned status '{status}' "
                f"(status_code={status_code})"
            )

        return envelope["data"]
