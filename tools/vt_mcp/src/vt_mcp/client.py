"""Async VirusTotal API client wrapping the official vt-py SDK.

This module provides ``VirusTotalClient``, an async context manager that
manages the underlying ``vt.Client`` lifecycle. All API calls use the
SDK's async methods and convert ``vt.Object`` responses to plain dicts
via ``.to_dict()`` before leaving the client layer.

Error chain: ``vt.APIError`` -> ``VirusTotalAPIError`` (client)
-> ``ToolError`` (tool layer) -> ``is_error=True`` MCP response.
"""

from types import TracebackType

import vt
from decouple import config, UndefinedValueError

from . import __version__
from .logging_config import setup_logging

logger = setup_logging("vt-mcp.client")


class VirusTotalAPIError(Exception):
    """Error returned by the VirusTotal API.

    Attributes:
        code: Machine-readable error code from the API (e.g.
            ``"NotFoundError"``, ``"WrongCredentialsError"``).
        message: Human-readable error description.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class VirusTotalClient:
    """Async VirusTotal API client wrapping the vt-py SDK.

    Use as an async context manager to ensure the underlying
    ``vt.Client`` is properly closed on shutdown::

        async with VirusTotalClient(api_key="...") as client:
            report = await client.get_file_report("abc123...")

    Args:
        api_key: VirusTotal API key.
    """

    def __init__(self, api_key: str) -> None:
        self._api_key = api_key
        self._vt_client: vt.Client | None = None

    @classmethod
    def from_environment(cls) -> "VirusTotalClient":
        """Create client from ``VT_API_KEY`` environment variable.

        Unlike Shodan (deferred), VirusTotal fails fast if the key is
        missing — ``vt.Client`` requires a non-empty key at construction.

        Returns:
            A new ``VirusTotalClient`` instance.

        Raises:
            RuntimeError: If ``VT_API_KEY`` is not set or is empty.
        """
        try:
            api_key = config("VT_API_KEY")
        except UndefinedValueError as exc:
            raise RuntimeError(
                "VT_API_KEY environment variable not set. "
                "Get your key from https://www.virustotal.com/gui/my-apikey "
                "and add it to .env"
            ) from exc

        if not api_key or not api_key.strip():
            raise RuntimeError(
                "VT_API_KEY environment variable is empty. "
                "Get your key from https://www.virustotal.com/gui/my-apikey "
                "and add it to .env"
            )

        return cls(api_key)

    async def __aenter__(self) -> "VirusTotalClient":
        self._vt_client = vt.Client(
            self._api_key, agent=f"virustotal-mcp/{__version__}"
        )
        logger.info("VirusTotal client created")
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        if self._vt_client is not None:
            await self._vt_client.close_async()
            self._vt_client = None
            logger.info("VirusTotal client closed")

    @property
    def vt(self) -> vt.Client:
        """Return the underlying ``vt.Client``, or raise if not in context.

        Returns:
            The active ``vt.Client`` instance.

        Raises:
            RuntimeError: If accessed outside an ``async with`` block.
        """
        if self._vt_client is None:
            raise RuntimeError(
                "VirusTotalClient must be used inside an 'async with' block"
            )
        return self._vt_client

    async def get_file_report(self, file_hash: str) -> dict:
        """Get a file analysis report by hash.

        Args:
            file_hash: SHA-256, SHA-1, or MD5 hash of the file.

        Returns:
            File report as a dictionary.

        Raises:
            VirusTotalAPIError: If the API call fails.
        """
        logger.info("Getting file report for: %s", file_hash)
        try:
            obj = await self.vt.get_object_async(f"/files/{file_hash}")
            return obj.to_dict()
        except vt.APIError as exc:
            logger.error("VT API error for file %s: %s", file_hash, exc)
            raise VirusTotalAPIError(code=exc.code, message=str(exc)) from exc

    async def get_url_report(self, url: str) -> dict:
        """Get a URL analysis report.

        Uses ``vt.url_id()`` to convert the URL to VT's base64-encoded
        ID format before querying.

        Args:
            url: The URL to look up.

        Returns:
            URL report as a dictionary.

        Raises:
            VirusTotalAPIError: If the API call fails.
        """
        logger.info("Getting URL report for: %s", url)
        url_id = vt.url_id(url)
        try:
            obj = await self.vt.get_object_async(f"/urls/{url_id}")
            return obj.to_dict()
        except vt.APIError as exc:
            logger.error("VT API error for URL %s: %s", url, exc)
            raise VirusTotalAPIError(code=exc.code, message=str(exc)) from exc

    async def get_domain_report(self, domain: str) -> dict:
        """Get a domain analysis report.

        Args:
            domain: The domain name to look up.

        Returns:
            Domain report as a dictionary.

        Raises:
            VirusTotalAPIError: If the API call fails.
        """
        logger.info("Getting domain report for: %s", domain)
        try:
            obj = await self.vt.get_object_async(f"/domains/{domain}")
            return obj.to_dict()
        except vt.APIError as exc:
            logger.error("VT API error for domain %s: %s", domain, exc)
            raise VirusTotalAPIError(code=exc.code, message=str(exc)) from exc

    async def get_ip_report(self, ip: str) -> dict:
        """Get an IP address analysis report.

        Args:
            ip: The IPv4 address to look up.

        Returns:
            IP report as a dictionary.

        Raises:
            VirusTotalAPIError: If the API call fails.
        """
        logger.info("Getting IP report for: %s", ip)
        try:
            obj = await self.vt.get_object_async(f"/ip_addresses/{ip}")
            return obj.to_dict()
        except vt.APIError as exc:
            logger.error("VT API error for IP %s: %s", ip, exc)
            raise VirusTotalAPIError(code=exc.code, message=str(exc)) from exc

    async def scan_url(self, url: str) -> dict:
        """Submit a URL for scanning.

        Does NOT set ``wait_for_completion`` — returns the analysis ID
        immediately. Caller should check ``get_url_report()`` later.

        Args:
            url: The URL to scan.

        Returns:
            Scan submission result as a dictionary.

        Raises:
            VirusTotalAPIError: If the API call fails.
        """
        logger.info("Submitting URL for scan: %s", url)
        try:
            analysis = await self.vt.scan_url_async(url)
            return analysis.to_dict()
        except vt.APIError as exc:
            logger.error("VT API error scanning URL %s: %s", url, exc)
            raise VirusTotalAPIError(code=exc.code, message=str(exc)) from exc

    async def search(self, query: str, limit: int = 10) -> list[dict]:
        """Search VirusTotal Intelligence.

        Uses ``vt.Client.iterator()`` for paginated results. This is a
        premium/enterprise feature — free API keys will get an API error.

        Args:
            query: VT Intelligence search query.
            limit: Maximum number of results (default: 10).

        Returns:
            List of matching objects as dictionaries.

        Raises:
            VirusTotalAPIError: If the API call fails.
        """
        logger.info("Searching VT Intelligence: %s (limit=%d)", query, limit)
        try:
            results: list[dict] = []
            async_iterator = self.vt.iterator(
                "/intelligence/search",
                params={"query": query},
                limit=limit,
            )
            async for obj in async_iterator:
                results.append(obj.to_dict())
            return results
        except vt.APIError as exc:
            logger.error("VT API error for search '%s': %s", query, exc)
            raise VirusTotalAPIError(code=exc.code, message=str(exc)) from exc
