"""Phase 1 smoke tests for CryptX minimal routes."""

from __future__ import annotations


def test_home_route_returns_ok(client):
    """GET / renders the Phase 1 CryptX page with HTTP 200."""
    response = client.get("/")

    assert response.status_code == 200
    assert b"CryptX" in response.data
    assert response.headers.get("X-Content-Type-Options") == "nosniff"


def test_health_route_returns_expected_json(client):
    """GET /health returns the PRD-specified health status payload."""
    response = client.get("/health")

    assert response.status_code == 200
    assert response.get_json() == {"status": "ok", "application": "CryptX"}
