"""Phase 1 & Phase 3 tests for CryptX page routes, health endpoint, and static assets."""

from __future__ import annotations

import pytest


def test_home_route_returns_ok(client):
    """GET / renders the CryptX dashboard with HTTP 200 and expected security headers."""
    response = client.get("/")

    assert response.status_code == 200
    assert b"Your Files. Protected." in response.data
    assert response.headers.get("X-Content-Type-Options") == "nosniff"
    assert response.headers.get("X-Frame-Options") == "DENY"


def test_health_route_returns_expected_json(client):
    """GET /health returns the PRD-specified health status payload."""
    response = client.get("/health")

    assert response.status_code == 200
    assert response.get_json() == {"status": "ok", "application": "CryptX"}


@pytest.mark.parametrize(
    ("path", "expected_text"),
    [
        ("/", b"Your Files. Protected."),
        ("/encrypt", b"Encrypt a File"),
        ("/decrypt", b"Decrypt a File"),
        ("/mathlab", b"Password Search-Space Calculator"),
        ("/math-lab", b"Caesar Cipher Demonstration"),
        ("/about", b"Discrete Mathematical Structures"),
    ],
)
def test_all_page_routes_render_successfully(client, path, expected_text):
    """All required CryptX pages render cleanly with HTTP 200."""
    response = client.get(path)

    assert response.status_code == 200
    assert expected_text in response.data
    assert b'href="/encrypt"' in response.data
    assert b'href="/decrypt"' in response.data
    assert b'href="/mathlab"' in response.data
    assert b'href="/about"' in response.data


@pytest.mark.parametrize(
    "asset_path",
    [
        "/static/css/style.css",
        "/static/images/cryptx-logo.svg",
        "/static/js/main.js",
        "/static/js/encrypt.js",
        "/static/js/decrypt.js",
        "/static/js/mathlab.js",
    ],
)
def test_static_assets_are_served(client, asset_path):
    """All frontend CSS, SVG, and JavaScript assets load with HTTP 200."""
    response = client.get(asset_path)

    assert response.status_code == 200
    assert len(response.data) > 0
