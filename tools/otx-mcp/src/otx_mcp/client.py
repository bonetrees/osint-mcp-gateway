"""Async OTX API client wrapping the synchronous OTXv2 SDK.

This module provides ``OTXAsyncClient``, an async context manager that
wraps the synchronous OTXv2 SDK using ``anyio.to_thread.run_sync()``
to avoid blocking the FastMCP event loop.

Error chain: SDK exceptions -> ``OTXAPIError`` (client)
-> ``ToolError`` (tool layer) -> ``is_error=True`` MCP response.
"""

import os
from types import TracebackType

import anyio
from OTXv2 import OTXv2, IndicatorTypes
from OTXv2 import InvalidAPIKey, BadRequest, NotFound, RetryError
import requests

from .logging_config import setup_logging

logger = setup_logging("otx-mcp.client")


# ---------------------------------------------------------------------------
# IndicatorType resolution
# ---------------------------------------------------------------------------

INDICATOR_TYPE_MAP: dict[str, object] = {
    it.name: it for it in IndicatorTypes.supported_api_types
}


# ---------------------------------------------------------------------------
# Exception
# ---------------------------------------------------------------------------


class OTXAPIError(Exception):
    """Error from OTX API or SDK operations.

    Attributes:
        message: Human-readable error description.
    """

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


# ---------------------------------------------------------------------------
# Async client
# ---------------------------------------------------------------------------


class OTXAsyncClient:
    """Async wrapper around the synchronous OTXv2 SDK.

    Use as an async context manager to manage the underlying ``OTXv2``
    instance lifecycle::

        async with OTXAsyncClient(api_key="...", timeout=60.0) as client:
            result = await client.get_indicator_details_full("IPv4", "8.8.8.8")

    Args:
        api_key: OTX API key.
        timeout: Timeout in seconds for SDK calls (default: 60.0).
    """

    def __init__(self, api_key: str, timeout: float = 60.0) -> None:
        self._api_key = api_key
        self._timeout = timeout
        self._otx: OTXv2 | None = None

    @classmethod
    def from_environment(cls) -> "OTXAsyncClient":
        """Create client from environment variables.

        Reads ``OTX_API_KEY`` (required, fail-fast) and ``OTX_TIMEOUT``
        (optional, default 60.0).

        Returns:
            A new ``OTXAsyncClient`` instance.

        Raises:
            RuntimeError: If ``OTX_API_KEY`` is not set or is empty.
        """
        api_key = os.environ.get("OTX_API_KEY", "").strip()
        if not api_key:
            raise RuntimeError(
                "OTX_API_KEY environment variable not set or empty. "
                "Get your free key from https://otx.alienvault.com/settings "
                "and add it to .env"
            )

        timeout_str = os.environ.get("OTX_TIMEOUT", "60.0").strip()
        try:
            timeout = float(timeout_str)
            if timeout <= 0:
                timeout = 60.0
        except (ValueError, TypeError):
            timeout = 60.0

        return cls(api_key=api_key, timeout=timeout)

    async def __aenter__(self) -> "OTXAsyncClient":
        self._otx = OTXv2(self._api_key)
        logger.info("OTX client created")
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        if self._otx is not None and self._otx.request_session is not None:
            self._otx.request_session.close()
            logger.info("OTX client session closed")
        self._otx = None

    @property
    def otx(self) -> OTXv2:
        """Return the underlying ``OTXv2``, or raise if not in context.

        Returns:
            The active ``OTXv2`` instance.

        Raises:
            RuntimeError: If accessed outside an ``async with`` block.
        """
        if self._otx is None:
            raise RuntimeError(
                "OTXAsyncClient must be used inside an 'async with' block"
            )
        return self._otx

    @property
    def timeout(self) -> float:
        """Return the configured timeout in seconds."""
        return self._timeout

    def _resolve_indicator_type(self, type_str: str) -> object:
        """Resolve an indicator type string to an SDK IndicatorType object.

        The returned object has ``.name``, ``.slug``, ``.sections``, and
        ``.api_support`` attributes (plain class instances, not enums).

        Args:
            type_str: Indicator type name (e.g., "IPv4", "domain").

        Returns:
            The matching IndicatorType object.

        Raises:
            OTXAPIError: If the type string is not recognized.
        """
        itype = INDICATOR_TYPE_MAP.get(type_str)
        if itype is None:
            valid = ", ".join(sorted(INDICATOR_TYPE_MAP.keys()))
            raise OTXAPIError(
                f"Unknown indicator type '{type_str}'. Valid types: {valid}"
            )
        return itype

    def _handle_sdk_error(self, exc: Exception, context: str) -> OTXAPIError:
        """Convert an SDK exception to OTXAPIError.

        Args:
            exc: The caught SDK exception.
            context: Description of the operation for logging.

        Returns:
            An OTXAPIError wrapping the original exception.
        """
        if isinstance(exc, InvalidAPIKey):
            logger.error("OTX API key invalid: %s", context)
            return OTXAPIError("OTX API key is invalid or expired")
        if isinstance(exc, BadRequest):
            logger.error("OTX bad request for %s: %s", context, exc)
            return OTXAPIError(f"OTX bad request: {exc}")
        if isinstance(exc, NotFound):
            logger.error("OTX resource not found: %s", context)
            return OTXAPIError(f"OTX resource not found: {context}")
        if isinstance(exc, RetryError):
            logger.error("OTX API unavailable after retries: %s", context)
            return OTXAPIError("OTX API unavailable after retries")
        if isinstance(exc, requests.ConnectionError):
            logger.error("Cannot reach OTX API: %s", context)
            return OTXAPIError("Cannot reach OTX API")
        # Generic fallback
        logger.error("OTX unexpected error for %s: %s", context, exc)
        return OTXAPIError(f"OTX error: {exc}")

    # -------------------------------------------------------------------
    # Indicator methods
    # -------------------------------------------------------------------

    async def get_indicator_details_full(
        self, indicator_type: str, indicator: str
    ) -> dict:
        """Get all sections for an indicator.

        Args:
            indicator_type: Indicator type name (e.g., "IPv4", "domain").
            indicator: The indicator value.

        Returns:
            Dict keyed by section name with section data.

        Raises:
            OTXAPIError: On SDK or API errors.
        """
        itype = self._resolve_indicator_type(indicator_type)

        def _call() -> dict:
            return self.otx.get_indicator_details_full(itype, indicator)

        try:
            with anyio.fail_after(self._timeout):
                return await anyio.to_thread.run_sync(_call, abandon_on_cancel=True)
        except (OTXAPIError, TimeoutError):
            raise
        except Exception as exc:
            raise self._handle_sdk_error(
                exc, f"indicator_full({indicator_type}, {indicator})"
            ) from exc

    async def get_indicator_details_by_section(
        self, indicator_type: str, indicator: str, section: str
    ) -> dict:
        """Get a specific section for an indicator.

        Args:
            indicator_type: Indicator type name.
            indicator: The indicator value.
            section: Section name (e.g., "general", "passive_dns").

        Returns:
            Section data as a dict.

        Raises:
            OTXAPIError: On SDK or API errors, including invalid section.
        """
        itype = self._resolve_indicator_type(indicator_type)

        def _call() -> dict:
            return self.otx.get_indicator_details_by_section(itype, indicator, section)

        try:
            with anyio.fail_after(self._timeout):
                return await anyio.to_thread.run_sync(_call, abandon_on_cancel=True)
        except (OTXAPIError, TimeoutError):
            raise
        except TypeError as exc:
            # SDK raises TypeError for invalid section
            valid_sections = ", ".join(itype.sections)
            raise OTXAPIError(
                f"Invalid section '{section}' for type '{indicator_type}'. "
                f"Valid sections: {valid_sections}"
            ) from exc
        except Exception as exc:
            raise self._handle_sdk_error(
                exc,
                f"indicator_section({indicator_type}, {indicator}, {section})",
            ) from exc

    # -------------------------------------------------------------------
    # Pulse methods
    # -------------------------------------------------------------------

    async def get_pulse_details(self, pulse_id: str) -> dict:
        """Get full metadata for a pulse.

        Args:
            pulse_id: 24-character pulse ID.

        Returns:
            Pulse metadata as a dict.

        Raises:
            OTXAPIError: On SDK or API errors.
        """

        def _call() -> dict:
            return self.otx.get_pulse_details(pulse_id)

        try:
            with anyio.fail_after(self._timeout):
                return await anyio.to_thread.run_sync(_call, abandon_on_cancel=True)
        except (OTXAPIError, TimeoutError):
            raise
        except Exception as exc:
            raise self._handle_sdk_error(exc, f"pulse_details({pulse_id})") from exc

    async def get_pulse_indicators(self, pulse_id: str, limit: int = 100) -> list[dict]:
        """Extract IOCs from a pulse.

        Args:
            pulse_id: 24-character pulse ID.
            limit: Maximum indicators to return.

        Returns:
            Flat list of indicator dicts.

        Raises:
            OTXAPIError: On SDK or API errors.
        """

        def _call() -> list[dict]:
            return self.otx.get_pulse_indicators(pulse_id, limit=limit)

        try:
            with anyio.fail_after(self._timeout):
                return await anyio.to_thread.run_sync(_call, abandon_on_cancel=True)
        except (OTXAPIError, TimeoutError):
            raise
        except Exception as exc:
            raise self._handle_sdk_error(exc, f"pulse_indicators({pulse_id})") from exc

    async def search_pulses(self, query: str, max_results: int = 10) -> dict:
        """Search OTX pulses by keyword.

        Args:
            query: Search query string.
            max_results: Maximum results to return.

        Returns:
            Dict with ``results``, ``count``, and ``exact_match`` keys.

        Raises:
            OTXAPIError: On SDK or API errors.
        """

        def _call() -> dict:
            return self.otx.search_pulses(query, max_results=max_results)

        try:
            with anyio.fail_after(self._timeout):
                return await anyio.to_thread.run_sync(_call, abandon_on_cancel=True)
        except (OTXAPIError, TimeoutError):
            raise
        except Exception as exc:
            raise self._handle_sdk_error(exc, f"search_pulses({query})") from exc

    async def get_subscribed_pulses(
        self,
        modified_since: str | None = None,
        limit: int = 20,
    ) -> list[dict]:
        """Get pulses from the user's subscription feed.

        Args:
            modified_since: ISO datetime filter (optional).
            limit: Page size (max_page=1 to cap at one page).

        Returns:
            Flat list of pulse dicts.

        Raises:
            OTXAPIError: On SDK or API errors.
        """

        def _call() -> list[dict]:
            return self.otx.getall(
                modified_since=modified_since,
                limit=limit,
                max_page=1,
            )

        try:
            with anyio.fail_after(self._timeout):
                return await anyio.to_thread.run_sync(_call, abandon_on_cancel=True)
        except (OTXAPIError, TimeoutError):
            raise
        except Exception as exc:
            raise self._handle_sdk_error(exc, "subscribed_pulses") from exc

    async def create_pulse(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        name: str,
        description: str = "",
        indicators: list[dict] | None = None,
        tags: list[str] | None = None,
        references: list[str] | None = None,
        tlp: str = "green",
        public: bool = True,
    ) -> dict:
        """Create a new OTX pulse.

        Args:
            name: Pulse name (5-64 chars).
            description: Pulse description.
            indicators: List of indicator dicts with ``indicator`` and
                ``type`` keys.
            tags: Tags for categorization.
            references: Reference URLs.
            tlp: TLP level (white/green/amber/red).
            public: Whether the pulse is public.

        Returns:
            Created pulse metadata as a dict.

        Raises:
            OTXAPIError: On SDK or API errors.
        """

        def _call() -> dict:
            return self.otx.create_pulse(
                name=name,
                description=description,
                indicators=indicators or [],
                tags=tags or [],
                references=references or [],
                TLP=tlp,
                public=public,
            )

        try:
            with anyio.fail_after(self._timeout):
                return await anyio.to_thread.run_sync(_call, abandon_on_cancel=True)
        except (OTXAPIError, TimeoutError):
            raise
        except ValueError as exc:
            raise OTXAPIError(str(exc)) from exc
        except Exception as exc:
            raise self._handle_sdk_error(exc, "create_pulse") from exc

    async def get_my_pulses(self, max_items: int = 10) -> list[dict]:
        """List pulses created by the authenticated user.

        Args:
            max_items: Maximum pulses to return.

        Returns:
            Flat list of pulse dicts.

        Raises:
            OTXAPIError: On SDK or API errors.
        """

        def _call() -> list[dict]:
            return self.otx.get_my_pulses(max_items=max_items)

        try:
            with anyio.fail_after(self._timeout):
                return await anyio.to_thread.run_sync(_call, abandon_on_cancel=True)
        except (OTXAPIError, TimeoutError):
            raise
        except Exception as exc:
            raise self._handle_sdk_error(exc, "my_pulses") from exc
