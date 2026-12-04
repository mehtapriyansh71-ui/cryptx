"""Shared pytest fixtures for CryptX test suites."""

from __future__ import annotations

import pytest

from app import create_app


@pytest.fixture()
def app():
    """Create a Flask application instance configured for testing."""
    test_app = create_app()
    test_app.config.update(TESTING=True)
    return test_app


@pytest.fixture()
def client(app):
    """Return a Flask test client."""
    return app.test_client()
