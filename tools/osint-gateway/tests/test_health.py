"""Tests for the HealthMonitor class.

Uses httpx.MockTransport to simulate backend health endpoints without
real HTTP servers. Tests cover state transitions, summary output,
logging, and the periodic loop disable feature.
"""

import asyncio
import logging

import httpx
import pytest

from osint_gateway.health import HealthMonitor


def _make_transport(handler):
    """Create an httpx.MockTransport from a request handler function."""
    return httpx.MockTransport(handler)


def _ok_handler(request: httpx.Request) -> httpx.Response:
    """Return 200 for all requests."""
    return httpx.Response(200, json={"status": "ok"})


def _error_handler(request: httpx.Request) -> httpx.Response:
    """Return 500 for all requests."""
    return httpx.Response(500, json={"status": "error"})


def _timeout_handler(request: httpx.Request):
    """Raise a timeout for all requests."""
    raise httpx.ReadTimeout("Timed out")


def _connect_error_handler(request: httpx.Request):
    """Raise a connection error for all requests."""
    raise httpx.ConnectError("Connection refused")


# ── Initial State ───────────────────────────────────────────────────


class TestInitialState:
    """Verify HealthMonitor state before start()."""

    def test_all_backends_unknown(self) -> None:
        monitor = HealthMonitor(interval=0)
        for entry in monitor.state.values():
            assert entry["status"] == "unknown"
            assert entry["last_check"] is None
            assert entry["last_error"] is None

    def test_state_has_all_backends(self) -> None:
        monitor = HealthMonitor(interval=0)
        assert set(monitor.state.keys()) == {"shodan", "dns", "vt", "whois", "ripestat", "otx"}

    def test_summary_before_start(self) -> None:
        monitor = HealthMonitor(interval=0)
        assert "down" in monitor.summary

    def test_all_healthy_false_before_start(self) -> None:
        monitor = HealthMonitor(interval=0)
        assert monitor.all_healthy is False


# ── All Backends Healthy ────────────────────────────────────────────


class TestAllHealthy:
    """Verify state when all backends return 200."""

    async def test_all_up(self) -> None:
        monitor = HealthMonitor(interval=0)
        monitor._client = httpx.AsyncClient(transport=_make_transport(_ok_handler))
        await monitor._check_all()
        for entry in monitor.state.values():
            assert entry["status"] == "up"
            assert entry["last_check"] is not None
            assert entry["last_error"] is None

    async def test_all_healthy_property(self) -> None:
        monitor = HealthMonitor(interval=0)
        monitor._client = httpx.AsyncClient(transport=_make_transport(_ok_handler))
        await monitor._check_all()
        assert monitor.all_healthy is True

    async def test_summary_all_healthy(self) -> None:
        monitor = HealthMonitor(interval=0)
        monitor._client = httpx.AsyncClient(transport=_make_transport(_ok_handler))
        await monitor._check_all()
        assert monitor.summary == "all healthy"


# ── All Backends Down ───────────────────────────────────────────────


class TestAllDown:
    """Verify state when all backends fail."""

    async def test_http_500(self) -> None:
        monitor = HealthMonitor(interval=0)
        monitor._client = httpx.AsyncClient(transport=_make_transport(_error_handler))
        await monitor._check_all()
        for entry in monitor.state.values():
            assert entry["status"] == "down"
            assert "HTTP 500" in entry["last_error"]

    async def test_connection_refused(self) -> None:
        monitor = HealthMonitor(interval=0)
        monitor._client = httpx.AsyncClient(
            transport=_make_transport(_connect_error_handler)
        )
        await monitor._check_all()
        for entry in monitor.state.values():
            assert entry["status"] == "down"
            assert "Connection refused" in entry["last_error"]

    async def test_timeout(self) -> None:
        monitor = HealthMonitor(interval=0)
        monitor._client = httpx.AsyncClient(transport=_make_transport(_timeout_handler))
        await monitor._check_all()
        for entry in monitor.state.values():
            assert entry["status"] == "down"
            assert "Timeout" in entry["last_error"]

    async def test_summary_all_down(self) -> None:
        monitor = HealthMonitor(interval=0)
        monitor._client = httpx.AsyncClient(transport=_make_transport(_error_handler))
        await monitor._check_all()
        assert "degraded" in monitor.summary

    async def test_all_healthy_false(self) -> None:
        monitor = HealthMonitor(interval=0)
        monitor._client = httpx.AsyncClient(transport=_make_transport(_error_handler))
        await monitor._check_all()
        assert monitor.all_healthy is False


# ── State Transitions ──────────────────────────────────────────────


class TestStateTransitions:
    """Verify status transitions and logging."""

    async def test_unknown_to_up(self) -> None:
        monitor = HealthMonitor(interval=0)
        monitor._client = httpx.AsyncClient(transport=_make_transport(_ok_handler))
        assert monitor.state["shodan"]["status"] == "unknown"
        await monitor._check_all()
        assert monitor.state["shodan"]["status"] == "up"

    async def test_up_to_down(self) -> None:
        monitor = HealthMonitor(interval=0)
        # First: all up
        monitor._client = httpx.AsyncClient(transport=_make_transport(_ok_handler))
        await monitor._check_all()
        assert monitor.state["shodan"]["status"] == "up"
        # Then: all down
        await monitor._client.aclose()
        monitor._client = httpx.AsyncClient(transport=_make_transport(_error_handler))
        await monitor._check_all()
        assert monitor.state["shodan"]["status"] == "down"

    async def test_down_to_up(self) -> None:
        monitor = HealthMonitor(interval=0)
        # First: all down
        monitor._client = httpx.AsyncClient(transport=_make_transport(_error_handler))
        await monitor._check_all()
        assert monitor.state["shodan"]["status"] == "down"
        # Then: all up
        await monitor._client.aclose()
        monitor._client = httpx.AsyncClient(transport=_make_transport(_ok_handler))
        await monitor._check_all()
        assert monitor.state["shodan"]["status"] == "up"

    async def test_initial_state_logged_at_info(self, caplog) -> None:
        monitor = HealthMonitor(interval=0)
        monitor._client = httpx.AsyncClient(transport=_make_transport(_ok_handler))
        health_logger = logging.getLogger("osint-gateway.health")
        original_propagate = health_logger.propagate
        health_logger.propagate = True
        try:
            with caplog.at_level(logging.INFO, logger="osint-gateway.health"):
                await monitor._check_all()
            assert any("initial status UP" in msg for msg in caplog.messages)
        finally:
            health_logger.propagate = original_propagate

    async def test_transition_logged_at_warning(self, caplog) -> None:
        monitor = HealthMonitor(interval=0)
        # First: up
        monitor._client = httpx.AsyncClient(transport=_make_transport(_ok_handler))
        await monitor._check_all()
        # Then: down — should log WARNING
        await monitor._client.aclose()
        monitor._client = httpx.AsyncClient(transport=_make_transport(_error_handler))
        health_logger = logging.getLogger("osint-gateway.health")
        original_propagate = health_logger.propagate
        health_logger.propagate = True
        try:
            with caplog.at_level(logging.WARNING, logger="osint-gateway.health"):
                await monitor._check_all()
            assert any("DOWN" in msg for msg in caplog.messages)
        finally:
            health_logger.propagate = original_propagate

    async def test_no_log_when_status_unchanged(self, caplog) -> None:
        monitor = HealthMonitor(interval=0)
        monitor._client = httpx.AsyncClient(transport=_make_transport(_ok_handler))
        health_logger = logging.getLogger("osint-gateway.health")
        original_propagate = health_logger.propagate
        health_logger.propagate = True
        try:
            await monitor._check_all()  # unknown → up (INFO)
            caplog.clear()
            with caplog.at_level(logging.DEBUG, logger="osint-gateway.health"):
                await monitor._check_all()  # up → up (no log)
            # No transition messages
            transition_msgs = [m for m in caplog.messages if "→" in m or "initial" in m]
            assert len(transition_msgs) == 0
        finally:
            health_logger.propagate = original_propagate


# ── State is Read-Only Copy ────────────────────────────────────────


class TestStateIsolation:
    """Verify that state property returns a copy."""

    def test_state_is_copy(self) -> None:
        monitor = HealthMonitor(interval=0)
        state = monitor.state
        state["shodan"]["status"] = "tampered"
        assert monitor.state["shodan"]["status"] == "unknown"


# ── Start / Stop Lifecycle ─────────────────────────────────────────


def _mock_async_client(handler=_ok_handler):
    """Return a factory that replaces httpx.AsyncClient with a mock-transport version."""
    original_cls = httpx.AsyncClient

    def factory(**kw):
        kw["transport"] = _make_transport(handler)
        return original_cls(**kw)

    return factory


class TestLifecycle:
    """Verify start/stop behavior."""

    async def test_start_runs_initial_check(self, monkeypatch) -> None:
        monkeypatch.setattr(httpx, "AsyncClient", _mock_async_client())
        monitor = HealthMonitor(interval=0)
        await monitor.start()
        assert monitor.state["shodan"]["status"] == "up"
        await monitor.stop()

    async def test_interval_zero_no_task(self, monkeypatch) -> None:
        monkeypatch.setattr(httpx, "AsyncClient", _mock_async_client())
        monitor = HealthMonitor(interval=0)
        await monitor.start()
        assert monitor._task is None
        await monitor.stop()

    async def test_start_idempotent(self, monkeypatch) -> None:
        call_count = 0
        original_cls = httpx.AsyncClient

        def counting_client(**kw):
            nonlocal call_count
            call_count += 1
            kw["transport"] = _make_transport(_ok_handler)
            return original_cls(**kw)

        monkeypatch.setattr(httpx, "AsyncClient", counting_client)
        monitor = HealthMonitor(interval=0)
        await monitor.start()
        await monitor.start()  # second call should be no-op
        assert call_count == 1
        await monitor.stop()

    async def test_stop_cancels_task(self, monkeypatch) -> None:
        monkeypatch.setattr(httpx, "AsyncClient", _mock_async_client())
        monitor = HealthMonitor(interval=3600)
        await monitor.start()
        assert monitor._task is not None
        assert not monitor._task.done()
        await monitor.stop()
        # stop() sets _task = None after cancellation
        assert monitor._task is None

    async def test_stop_clears_client(self, monkeypatch) -> None:
        monkeypatch.setattr(httpx, "AsyncClient", _mock_async_client())
        monitor = HealthMonitor(interval=0)
        await monitor.start()
        assert monitor._client is not None
        await monitor.stop()
        assert monitor._client is None

    async def test_check_without_client_raises(self) -> None:
        monitor = HealthMonitor(interval=0)
        with pytest.raises(RuntimeError, match="call start\\(\\) first"):
            await monitor._check_all()


# ── Mixed Backend States ───────────────────────────────────────────


class TestMixedState:
    """Verify behavior when some backends are up and some are down."""

    async def test_degraded_summary(self) -> None:
        """One backend down, others up — route on URL for determinism."""

        def mixed_handler(request: httpx.Request) -> httpx.Response:
            # Fail shodan, pass others
            if "shodan" in str(request.url):
                return httpx.Response(500)
            return httpx.Response(200, json={"status": "ok"})

        monitor = HealthMonitor(interval=0)
        monitor._client = httpx.AsyncClient(transport=_make_transport(mixed_handler))
        await monitor._check_all()
        assert monitor.all_healthy is False
        assert "degraded" in monitor.summary
        assert monitor.state["shodan"]["status"] == "down"
        assert monitor.state["dns"]["status"] == "up"
        assert monitor.state["vt"]["status"] == "up"
        assert monitor.state["whois"]["status"] == "up"
