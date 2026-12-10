"""Stage 7B tests for SQLite connection hardening, foreign keys, and ordered migrations."""

from __future__ import annotations

import sqlite3

import pytest

from sharing import db as db_module
from sharing.db import DatabaseManager, Migration
from sharing.models import IdentityRepository
from sharing.validators import epoch_to_utc_iso


def test_fresh_database_init_and_repeat_idempotency(tmp_path, fake_clock):
    """Fresh init creates all Stage 7B/7C/7D tables; repeat init preserves existing data."""
    db_path = tmp_path / "fresh_and_repeat.db"
    manager = DatabaseManager(str(db_path), clock=fake_clock)

    applied_first = manager.initialize()
    assert applied_first == [1, 2, 3]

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
        "share_invitations",
        "recipient_access_grants",
        "access_events",
    }.issubset(tables)

    repo = IdentityRepository(manager, clock=fake_clock)
    user = repo.upsert_verified_user("alice@example.com")

    applied_second = manager.initialize()
    assert applied_second == []
    assert [m[0] for m in manager.get_applied_migrations()] == [1, 2, 3]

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


def test_upgrade_from_stage7b_v1_and_stage7c_v2_to_v3(tmp_path, fake_clock, monkeypatch):
    """Existing Stage 7B v1 and Stage 7C v2 DBs upgrade cleanly to v3 without data loss."""
    from sharing.models import StoredFileRepository

    db_path = tmp_path / "v1_v2_upgrade.db"
    v1_only = (db_module.MIGRATIONS[0],)
    v1_v2 = db_module.MIGRATIONS[:2]
    full_migrations = db_module.MIGRATIONS

    # Start at Stage 7B v1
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

    # Upgrade v1 -> v2 (Stage 7C) and insert a stored_file
    monkeypatch.setattr(db_module, "MIGRATIONS", v1_v2)
    manager_v2 = DatabaseManager(str(db_path), clock=fake_clock)
    assert manager_v2.initialize() == [2]
    assert [m[0] for m in manager_v2.get_applied_migrations()] == [1, 2]

    files_repo = StoredFileRepository(manager_v2, clock=fake_clock)
    saved_file = files_repo.insert_stored_file(
        file_id="file-from-v2",
        owner_id=user.id,
        original_filename="v2doc.pdf",
        media_type="application/pdf",
        encrypted_storage_key="a0b1c2d3e4f56789a0b1c2d3e4f56789",
        encrypted_file_size=256,
        original_file_size=12,
    )

    # Upgrade (v1, v2) -> v3 (Stage 7D) preserving existing users, sessions, and files
    monkeypatch.setattr(db_module, "MIGRATIONS", full_migrations)
    manager_v3 = DatabaseManager(str(db_path), clock=fake_clock)
    assert manager_v3.initialize() == [3]
    assert [m[0] for m in manager_v3.get_applied_migrations()] == [1, 2, 3]

    repo_v3 = IdentityRepository(manager_v3, clock=fake_clock)
    resolved = repo_v3.resolve_and_touch_session(raw_sess, idle_timeout_seconds=1800)
    assert resolved is not None
    assert resolved[0].id == user.id
    preserved_file = StoredFileRepository(manager_v3, clock=fake_clock).require_owned_active_file(
        saved_file.id, user.id
    )
    assert preserved_file.original_filename == "v2doc.pdf"

    # Verify v3 foreign keys and active-recipient partial unique constraint
    now_iso = epoch_to_utc_iso(fake_clock())
    with manager_v3.connection() as conn:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                """
                INSERT INTO share_invitations (
                    id, file_id, owner_id, recipient_email, share_token_hash,
                    invitation_status, allow_view, allow_download,
                    created_at, updated_at, expires_at, revoked_at, verified_at
                ) VALUES ('inv1', 'missing-file', ?, 'bob@example.com', 'h1', 'pending', 1, 0, ?, ?, ?, NULL, NULL)
                """,
                (user.id, now_iso, now_iso, now_iso),
            )

        conn.execute(
            """
            INSERT INTO share_invitations (
                id, file_id, owner_id, recipient_email, share_token_hash,
                invitation_status, allow_view, allow_download,
                created_at, updated_at, expires_at, revoked_at, verified_at
            ) VALUES ('inv-ok', ?, ?, 'bob@example.com', 'h-ok', 'pending', 1, 0, ?, ?, ?, NULL, NULL)
            """,
            (saved_file.id, user.id, now_iso, now_iso, now_iso),
        )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                """
                INSERT INTO share_invitations (
                    id, file_id, owner_id, recipient_email, share_token_hash,
                    invitation_status, allow_view, allow_download,
                    created_at, updated_at, expires_at, revoked_at, verified_at
                ) VALUES ('inv-dup', ?, ?, 'bob@example.com', 'h-dup', 'pending', 1, 0, ?, ?, ?, NULL, NULL)
                """,
                (saved_file.id, user.id, now_iso, now_iso, now_iso),
            )


def test_ordered_migrations_apply_pending_versions_sequentially(tmp_path, fake_clock, monkeypatch):
    """Pending higher-version migrations run cleanly on an already-initialized Stage 7D DB."""
    db_path = tmp_path / "upgrade_order.db"
    manager = DatabaseManager(str(db_path), clock=fake_clock)
    assert manager.initialize() == [1, 2, 3]

    original_migrations = db_module.MIGRATIONS
    extra = Migration(
        version=4,
        name="synthetic_audit_marker",
        statements=(
            "CREATE TABLE IF NOT EXISTS migration_test_marker (id INTEGER PRIMARY KEY)",
        ),
    )
    monkeypatch.setattr(db_module, "MIGRATIONS", original_migrations + (extra,))

    assert manager.initialize() == [4]
    assert manager.initialize() == []
    assert [m[0] for m in manager.get_applied_migrations()] == [1, 2, 3, 4]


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
