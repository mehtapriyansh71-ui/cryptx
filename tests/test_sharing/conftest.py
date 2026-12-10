"""Shared test fixtures for CryptX Secure Share Stage 7B+ suites."""

from __future__ import annotations

import pytest

from app import create_app
from sharing.email_service import MockEmailTransport


class FakeClock:
    """Deterministic controllable UTC epoch clock for expiry and rate-limit tests."""

    def __init__(self, initial: float = 1_765_000_000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += seconds
        return self.now


@pytest.fixture()
def fake_clock() -> FakeClock:
    """Provide a deterministic UTC clock starting at a fixed epoch."""
    return FakeClock()


@pytest.fixture()
def mock_transport(fake_clock: FakeClock) -> MockEmailTransport:
    """Provide an in-memory mock email transport sharing the test clock."""
    return MockEmailTransport(clock=fake_clock)


@pytest.fixture()
def sharing_app(tmp_path, fake_clock: FakeClock, mock_transport: MockEmailTransport):
    """Create a Flask app configured with an isolated temporary SQLite DB and mock mail."""
    db_path = tmp_path / "cryptx_sharing_test.db"
    storage_dir = tmp_path / "cryptx_storage_test"
    app = create_app(
        test_config={
            "TESTING": True,
            "CRYPTX_ENV": "development",
            "DATABASE_PATH": str(db_path),
            "STORAGE_PATH": str(storage_dir),
            "PUBLIC_BASE_URL": "https://share.cryptx.test",
            "SECRET_KEY": "stage7b-test-secret-key-at-least-thirty-two-bytes-long",
            "SESSION_COOKIE_SECURE": False,
        },
        sharing_clock=fake_clock,
        transport_override=mock_transport,
    )
    app.extensions["cryptx_db"].initialize()
    return app


@pytest.fixture()
def sharing_client(sharing_app):
    """Return a Flask test client bound to the isolated sharing test app."""
    return sharing_app.test_client()
