"""WhoisClient — async wrapper around whoisit (RDAP) and httpx (RIPEstat).

whoisit is a synchronous library; all calls are wrapped with
``anyio.to_thread.run_sync()`` inside ``anyio.fail_after()`` for timeout
enforcement. RIPEstat calls use ``httpx.AsyncClient`` directly.
"""

import os
from types import TracebackType

import anyio
import httpx
import whoisit

from .logging_config import setup_logging

logger = setup_logging("whois-mcp.client")

# Default timeout for RDAP + RIPEstat calls (seconds)
_DEFAULT_TIMEOUT = 10


class WhoisClient:
    """Async context manager wrapping whoisit (RDAP) and httpx (RIPEstat).

    Usage::

        client = WhoisClient.from_environment()
        async with client:
            await client.bootstrap()
            result = await client.domain("example.com")
    """

    def __init__(self, *, timeout: float = _DEFAULT_TIMEOUT) -> None:
        self._timeout = timeout
        self._http: httpx.AsyncClient | None = None

    @property
    def timeout(self) -> float:
        """Configured timeout in seconds (read-only)."""
        return self._timeout

    @classmethod
    def from_environment(cls) -> "WhoisClient":
        """Create a client from environment variables.

        Reads ``WHOIS_MCP_HTTP_TIMEOUT`` (default: 10s). No API keys
        required — all data sources are public.
        """
        timeout = float(os.environ.get("WHOIS_MCP_HTTP_TIMEOUT", str(_DEFAULT_TIMEOUT)))
        return cls(timeout=timeout)

    async def __aenter__(self) -> "WhoisClient":
        self._http = httpx.AsyncClient(timeout=self._timeout)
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

    async def bootstrap(self) -> None:
        """Bootstrap whoisit's IANA routing data.

        Must be called exactly once, inside the async context, before
        any query methods. Uses ``overrides=True`` for broader TLD coverage.
        Timeout is 3x the per-query timeout since bootstrap fetches from
        multiple IANA registries.
        """
        with anyio.fail_after(self._timeout * 3):
            await anyio.to_thread.run_sync(lambda: whoisit.bootstrap(overrides=True))
        logger.info("whoisit RDAP bootstrap complete")

    async def domain(self, domain: str) -> dict:
        """Look up domain registration via RDAP.

        Uses ``follow_related=True`` first; falls back to ``False`` if
        the related endpoint returns malformed data. Both attempts share
        a single ``fail_after`` timeout.
        """
        with anyio.fail_after(self._timeout):
            try:
                return await anyio.to_thread.run_sync(
                    lambda: whoisit.domain(domain, follow_related=True)
                )
            except Exception:  # noqa: BLE001 pylint: disable=broad-exception-caught
                return await anyio.to_thread.run_sync(
                    lambda: whoisit.domain(domain, follow_related=False)
                )

    async def ip(self, ip: str) -> dict:
        """Look up IP address registration via RDAP."""
        with anyio.fail_after(self._timeout):
            return await anyio.to_thread.run_sync(lambda: whoisit.ip(ip))

    async def asn(self, asn: int) -> dict:
        """Look up ASN registration via RDAP."""
        with anyio.fail_after(self._timeout):
            return await anyio.to_thread.run_sync(lambda: whoisit.asn(asn))

    async def prefix_registration(self, prefix: str) -> dict:
        """Look up prefix/CIDR registration via RDAP."""
        with anyio.fail_after(self._timeout):
            return await anyio.to_thread.run_sync(lambda: whoisit.ip(prefix))

    async def prefix_routing(self, prefix: str) -> dict:
        """Query RIPEstat for prefix routing visibility.

        Returns the parsed JSON response dict.
        """
        if self._http is None:
            raise RuntimeError("Client not entered — use 'async with'")
        resp = await self._http.get(
            "https://stat.ripe.net/data/prefix-overview/data.json",
            params={"resource": prefix, "sourceapp": "whois-mcp"},
        )
        resp.raise_for_status()
        return resp.json()
