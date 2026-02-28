"""Tests for the /health endpoint."""

from starlette.testclient import TestClient

from dns_osint_mcp.server import mcp


def test_health_returns_ok():
    """GET /health returns 200 with expected JSON body."""
    app = mcp.http_app()
    client = TestClient(app)
    response = client.get("/health")

    assert response.status_code == 200
    body = response.json()
    assert body == {"status": "ok", "server": "dns-osint-mcp"}
