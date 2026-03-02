"""Background health monitor for backend MCP servers.

Runs as an asyncio task, checks backends periodically, logs status
transitions. Exposes current state for the gateway_status tool.
"""

import asyncio
from datetime import datetime, timezone

import httpx

from .backends import BACKENDS, get_health_url
from .logging_config import setup_logging

logger = setup_logging("osint-gateway.health")


class HealthMonitor:
    """Periodic health checker for backend MCP servers.

    Tracks status per backend, logs transitions (UP → DOWN, DOWN → UP).
    Exposes current state for the gateway_status tool.
    """

    def __init__(self, interval: int = 60, timeout: float = 5.0) -> None:
        self._interval = interval
        self._timeout = timeout
        self._state: dict[str, dict] = {}
        self._task: asyncio.Task | None = None
        self._client: httpx.AsyncClient | None = None

        # Initialize state for all backends
        for key in BACKENDS:
            self._state[key] = {
                "status": "unknown",
                "last_check": None,
                "last_error": None,
            }

    async def start(self) -> None:
        """Start the health check loop. No-op if already running."""
        if self._client is not None:
            return
        self._client = httpx.AsyncClient(timeout=self._timeout)
        # Run initial check immediately
        await self._check_all()
        # Start periodic loop (if interval > 0)
        if self._interval > 0:
            self._task = asyncio.create_task(self._loop())
            logger.info("Health monitor started (interval=%ss)", self._interval)
        else:
            logger.info("Health monitor started (periodic checks disabled)")

    async def stop(self) -> None:
        """Stop the health check loop and close HTTP client."""
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            finally:
                self._task = None
        if self._client:
            await self._client.aclose()
            self._client = None
        logger.info("Health monitor stopped")

    @property
    def state(self) -> dict[str, dict]:
        """Current health state for all backends. Read-only copy."""
        return {k: dict(v) for k, v in self._state.items()}

    @property
    def all_healthy(self) -> bool:
        """True if all backends are up."""
        return all(s["status"] == "up" for s in self._state.values())

    @property
    def summary(self) -> str:
        """One-line summary: 'all healthy' or 'degraded: vt down'."""
        down = [k for k, s in self._state.items() if s["status"] != "up"]
        if not down:
            return "all healthy"
        return f"degraded: {', '.join(down)} down"

    async def _loop(self) -> None:
        """Periodic check loop. Runs until cancelled."""
        while True:
            await asyncio.sleep(self._interval)
            await self._check_all()

    async def _check_all(self) -> None:
        """Check all backends concurrently."""
        tasks = [self._check_one(key) for key in BACKENDS]
        await asyncio.gather(*tasks)

    async def _check_one(self, key: str) -> None:
        """Check a single backend's health endpoint."""
        if self._client is None:
            raise RuntimeError(
                "HealthMonitor client not initialized; call start() first"
            )
        url = get_health_url(key)
        now = datetime.now(timezone.utc).isoformat()
        previous_status = self._state[key]["status"]

        try:
            response = await self._client.get(url)
            if response.status_code == 200:
                new_status = "up"
                error = None
            else:
                new_status = "down"
                error = f"HTTP {response.status_code}"
        except httpx.ConnectError:
            new_status = "down"
            error = "Connection refused"
        except httpx.TimeoutException:
            new_status = "down"
            error = "Timeout"
        except (  # pylint: disable=broad-exception-caught
            Exception
        ) as exc:  # noqa: BLE001
            new_status = "down"
            error = str(exc)

        self._state[key] = {
            "status": new_status,
            "last_check": now,
            "last_error": error,
        }

        # Log transitions
        if previous_status not in (new_status, "unknown"):
            if new_status == "up":
                logger.warning(
                    "Backend %s: %s → UP (%s)",
                    key,
                    previous_status.upper(),
                    BACKENDS[key]["display_name"],
                )
            else:
                logger.warning(
                    "Backend %s: %s → DOWN — %s (%s)",
                    key,
                    previous_status.upper(),
                    error,
                    BACKENDS[key]["display_name"],
                )
        elif previous_status == "unknown":
            # First check — log initial state at INFO
            logger.info(
                "Backend %s: initial status %s (%s)",
                key,
                new_status.upper(),
                BACKENDS[key]["display_name"],
            )
