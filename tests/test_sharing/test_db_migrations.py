"""Stage 7B tests for SQLite connection hardening, foreign keys, and ordered migrations."""

from __future__ import annotations

import sqlite3

import pytest

from sharing import db as db_module
from sharing.db import DatabaseManager, Migration
from sharing.models import IdentityRepository
from sharing.validators import epoch_to_utc_iso


def test_fresh_database_init_and_repeat_idempotency(tmp_path, fake_clock):
    """Fresh init creates all Stage 7B/7C tables; repeat init preserves existing data."""
    db_path = tmp_path / "fresh_and_repeat.db"
    manager = DatabaseManager(str(db_path), clock=fake_clock)

    applied_first = manager.initialize()
    assert applied_first == [1, 2]

    with manager.connection() as conn:
        tables = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
    assert {
        "schema_migrations",
        "users",
        "user_sessions",
        "email_verification_challenges",
        "email_outbox",
        "rate_limit_events",
        "stored_files",
    }.issubset(tables)

    repo = IdentityRepository(manager, clock=fake_clock)
    user = repo.upsert_verified_user("alice@example.com")

    applied_second = manager.initialize()
    assert applied_second == []
    assert [m[0] for m in manager.get_applied_migrations()] == [1, 2]

    preserved = repo.get_user_by_email("alice@example.com")
    assert preserved is not None
    assert preserved.id == user.id


def test_sqlite_pragmas_and_foreign_key_enforcement(tmp_path, fake_clock):
    """Every connection enforces PRAGMA foreign_keys = ON and busy_timeout = 5000."""
    manager = DatabaseManager(str(tmp_path / "pragmas.db"), clock=fake_clock)
    manager.initialize()

    with manager.connection() as conn:
        fk = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
        busy = conn.execute("PRAGMA busy_timeout;").fetchone()[0]
        assert fk == 1
        assert busy == 5000

        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                """
                INSERT INTO user_sessions (
                    id, user_id, session_token_hash, csrf_secret,
                    created_at, last_seen_at, last_rotated_at,
                    idle_expires_at, absolute_expires_at, revoked_at
                ) VALUES ('s1', 'missing-user', 'h1', 'c1', ?, ?, ?, ?, ?, NULL)
                """,
                (epoch_to_utc_iso(fake_clock()),) * 5,
            )


def test_upgrade_from_stage7b_v1_database_to_v2(tmp_path, fake_clock, monkeypatch):
    """Existing Stage 7B v1 database upgrades cleanly to v2 without losing v1 records."""
    db_path = tmp_path / "v1_upgrade.db"
    v1_only = (db_module.MIGRATIONS[0],)
    full_migrations = db_module.MIGRATIONS

    monkeypatch.setattr(db_module, "MIGRATIONS", v1_only)
    manager_v1 = DatabaseManager(str(db_path), clock=fake_clock)
    assert manager_v1.initialize() == [1]

    repo_v1 = IdentityRepository(manager_v1, clock=fake_clock)
    user = repo_v1.upsert_verified_user("existing.v1@example.com")
    _sess, raw_sess = repo_v1.create_session(
        user.id,
        idle_timeout_seconds=1800,
        absolute_lifetime_seconds=86400,
    )

    monkeypatch.setattr(db_module, "MIGRATIONS", full_migrations)
    manager_v2 = DatabaseManager(str(db_path), clock=fake_clock)
    assert manager_v2.initialize() == [2]
    assert [m[0] for m in manager_v2.get_applied_migrations()] == [1, 2]

    repo_v2 = IdentityRepository(manager_v2, clock=fake_clock)
    resolved = repo_v2.resolve_and_touch_session(raw_sess, idle_timeout_seconds=1800)
    assert resolved is not None
    assert resolved[0].id == user.id

    with manager_v2.connection() as conn:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                """
                INSERT INTO stored_files (
                    id, owner_id, original_filename, media_type,
                    encrypted_storage_key, encrypted_file_size, original_file_size,
                    created_at, updated_at, deleted_at, storage_status
                ) VALUES ('f1', 'nonexistent-owner', 'a.txt', NULL, 'a0b1c2d3e4f56789a0b1c2d3e4f56789', 50, 5, ?, ?, NULL, 'active')
                """,
                (epoch_to_utc_iso(fake_clock()), epoch_to_utc_iso(fake_clock())),
            )


def test_ordered_migrations_apply_pending_versions_sequentially(tmp_path, fake_clock, monkeypatch):
    """Pending higher-version migrations run cleanly on an already-initialized Stage 7C DB."""
    db_path = tmp_path / "upgrade_order.db"
    manager = DatabaseManager(str(db_path), clock=fake_clock)
    assert manager.initialize() == [1, 2]

    original_migrations = db_module.MIGRATIONS
    extra = Migration(
        version=3,
        name="synthetic_audit_marker",
        statements=(
            "CREATE TABLE IF NOT EXISTS migration_test_marker (id INTEGER PRIMARY KEY)",
        ),
    )
    monkeypatch.setattr(db_module, "MIGRATIONS", original_migrations + (extra,))

    assert manager.initialize() == [3]
    assert manager.initialize() == []
    assert [m[0] for m in manager.get_applied_migrations()] == [1, 2, 3]


def test_transaction_rolls_back_atomically_on_exception(tmp_path, fake_clock):
    """Unhandled exceptions inside db.transaction() undo all changes in that unit of work."""
    manager = DatabaseManager(str(tmp_path / "tx_rollback.db"), clock=fake_clock)
    manager.initialize()

    with pytest.raises(RuntimeError):
        with manager.transaction() as conn:
            conn.execute(
                """
                INSERT INTO users (id, email, email_verified, created_at, last_login_at, account_status)
                VALUES ('u1', 'rollback@example.com', 1, ?, ?, 'active')
                """,
                (epoch_to_utc_iso(fake_clock()), epoch_to_utc_iso(fake_clock())),
            )
            raise RuntimeError("Simulated mid-transaction failure")

    repo = IdentityRepository(manager, clock=fake_clock)
    assert repo.get_user_by_email("rollback@example.com") is None
