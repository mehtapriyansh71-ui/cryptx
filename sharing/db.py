"""SQLite database management, connection hardening, and ordered schema migrations."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import os
import sqlite3
from typing import Callable, Iterator

from sharing.validators import now_epoch, utc_now_iso


@dataclass(frozen=True)
class Migration:
    """Ordered, idempotent database schema migration step."""

    version: int
    name: str
    statements: tuple[str, ...]


MIGRATIONS: tuple[Migration, ...] = (
    Migration(
        version=1,
        name="stage7b_identity_sessions_challenges_ratelimits_outbox",
        statements=(
            """
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                email TEXT NOT NULL UNIQUE,
                email_verified INTEGER NOT NULL DEFAULT 0 CHECK (email_verified IN (0, 1)),
                created_at TEXT NOT NULL,
                last_login_at TEXT,
                account_status TEXT NOT NULL DEFAULT 'active' CHECK (account_status IN ('active', 'suspended'))
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS user_sessions (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                session_token_hash TEXT NOT NULL UNIQUE,
                csrf_secret TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                last_rotated_at TEXT NOT NULL,
                idle_expires_at TEXT NOT NULL,
                absolute_expires_at TEXT NOT NULL,
                revoked_at TEXT
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_user_sessions_user_id
            ON user_sessions(user_id)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_user_sessions_abs_exp
            ON user_sessions(absolute_expires_at)
            """,
            """
            CREATE TABLE IF NOT EXISTS email_verification_challenges (
                id TEXT PRIMARY KEY,
                purpose TEXT NOT NULL CHECK (purpose IN ('account_auth', 'recipient_verify')),
                user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
                target_email TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                code_hash TEXT,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
                max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts > 0),
                consumed_at TEXT,
                invalidated_reason TEXT
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_challenges_purpose_email
            ON email_verification_challenges(purpose, target_email)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_challenges_expires
            ON email_verification_challenges(expires_at)
            """,
            """
            CREATE TABLE IF NOT EXISTS email_outbox (
                id TEXT PRIMARY KEY,
                challenge_id TEXT REFERENCES email_verification_challenges(id) ON DELETE SET NULL,
                email_type TEXT NOT NULL CHECK (
                    email_type IN ('auth_verification', 'share_invitation', 'recipient_verification')
                ),
                recipient_email TEXT NOT NULL,
                subject TEXT NOT NULL,
                status TEXT NOT NULL CHECK (
                    status IN ('pending', 'delivered', 'failed', 'cancelled')
                ),
                attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
                max_attempts INTEGER NOT NULL DEFAULT 3 CHECK (max_attempts > 0),
                last_error TEXT,
                next_retry_at TEXT,
                transport_name TEXT,
                transport_message_id TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                delivered_at TEXT
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_email_outbox_status_retry
            ON email_outbox(status, next_retry_at)
            """,
            """
            CREATE TABLE IF NOT EXISTS rate_limit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scope_key TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_rate_limit_scope_created
            ON rate_limit_events(scope_key, created_at)
            """,
        ),
    ),
    Migration(
        version=2,
        name="stage7c_private_stored_files",
        statements=(
            """
            CREATE TABLE IF NOT EXISTS stored_files (
                id TEXT PRIMARY KEY,
                owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                original_filename TEXT NOT NULL,
                media_type TEXT,
                encrypted_storage_key TEXT NOT NULL UNIQUE,
                encrypted_file_size INTEGER NOT NULL CHECK (encrypted_file_size >= 29),
                original_file_size INTEGER NOT NULL CHECK (
                    original_file_size >= 0 AND original_file_size <= 20971520
                ),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                deleted_at TEXT,
                storage_status TEXT NOT NULL DEFAULT 'active' CHECK (
                    storage_status IN ('active', 'deleting', 'deleted')
                )
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_stored_files_owner_status
            ON stored_files(owner_id, storage_status, created_at)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_stored_files_status_created
            ON stored_files(storage_status, created_at)
            """,
        ),
    ),
    Migration(
        version=3,
        name="stage7d_invitations_grants_and_events",
        statements=(
            """
            CREATE TABLE IF NOT EXISTS share_invitations (
                id TEXT PRIMARY KEY,
                file_id TEXT NOT NULL REFERENCES stored_files(id) ON DELETE CASCADE,
                owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                recipient_email TEXT NOT NULL,
                share_token_hash TEXT NOT NULL UNIQUE,
                invitation_status TEXT NOT NULL DEFAULT 'pending' CHECK (
                    invitation_status IN ('pending', 'verified', 'revoked', 'expired', 'delivery_failed')
                ),
                allow_view INTEGER NOT NULL DEFAULT 1 CHECK (allow_view IN (0, 1)),
                allow_download INTEGER NOT NULL DEFAULT 0 CHECK (allow_download IN (0, 1)),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                revoked_at TEXT,
                verified_at TEXT
            )
            """,
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_active_share_recipient
            ON share_invitations(file_id, recipient_email)
            WHERE revoked_at IS NULL
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_share_inv_owner_created
            ON share_invitations(owner_id, created_at)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_share_inv_file_id
            ON share_invitations(file_id)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_share_inv_recipient
            ON share_invitations(recipient_email, invitation_status)
            """,
            """
            CREATE TABLE IF NOT EXISTS recipient_access_grants (
                id TEXT PRIMARY KEY,
                share_id TEXT NOT NULL REFERENCES share_invitations(id) ON DELETE CASCADE,
                file_id TEXT NOT NULL REFERENCES stored_files(id) ON DELETE CASCADE,
                recipient_email TEXT NOT NULL,
                grant_token_hash TEXT NOT NULL UNIQUE,
                auth_session_id TEXT REFERENCES user_sessions(id) ON DELETE CASCADE,
                email_verified_at TEXT NOT NULL,
                password_verified_at TEXT,
                password_unlock_expires_at TEXT,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                revoked_at TEXT
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_grants_share_id
            ON recipient_access_grants(share_id)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_grants_auth_session
            ON recipient_access_grants(auth_session_id)
            """,
            """
            CREATE TABLE IF NOT EXISTS access_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                share_id TEXT REFERENCES share_invitations(id) ON DELETE SET NULL,
                file_id TEXT REFERENCES stored_files(id) ON DELETE SET NULL,
                actor_email TEXT,
                event_type TEXT NOT NULL,
                outcome TEXT NOT NULL CHECK (outcome IN ('success', 'failure')),
                reason_code TEXT,
                created_at TEXT NOT NULL
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_access_events_share_time
            ON access_events(share_id, created_at)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_access_events_file_time
            ON access_events(file_id, created_at)
            """,
            """
            ALTER TABLE email_verification_challenges
            ADD COLUMN share_id TEXT REFERENCES share_invitations(id) ON DELETE CASCADE
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_challenges_share_id
            ON email_verification_challenges(share_id)
            """,
            """
            ALTER TABLE email_outbox
            ADD COLUMN share_id TEXT REFERENCES share_invitations(id) ON DELETE SET NULL
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_outbox_share_id
            ON email_outbox(share_id)
            """,
        ),
    ),
)


class DatabaseManager:
    """SQLite database connection factory and ordered schema migration runner."""

    def __init__(self, db_path: str, clock: Callable[[], float] = now_epoch) -> None:
        self.db_path = os.path.abspath(db_path)
        self.clock = clock
        self._initialized = False

    def ensure_parent_dir(self) -> None:
        """Create parent directory for the SQLite file if needed."""
        parent = os.path.dirname(self.db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)

    def connect(self) -> sqlite3.Connection:
        """Open a hardened SQLite connection enforcing foreign keys and busy timeout."""
        self.ensure_parent_dir()
        conn = sqlite3.connect(
            self.db_path,
            timeout=5.0,
            isolation_level=None,
            detect_types=0,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        try:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
        except sqlite3.DatabaseError:
            pass
        return conn

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        """Yield a hardened SQLite connection and guarantee deterministic closure."""
        conn = self.connect()
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def transaction(self, conn: sqlite3.Connection | None = None) -> Iterator[sqlite3.Connection]:
        """Run an explicit IMMEDIATE transaction and roll back on any failure."""
        if conn is not None:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            return

        with self.connection() as owned_conn:
            owned_conn.execute("BEGIN IMMEDIATE")
            try:
                yield owned_conn
                owned_conn.execute("COMMIT")
            except Exception:
                if owned_conn.in_transaction:
                    owned_conn.execute("ROLLBACK")
                raise

    def initialize(self) -> list[int]:
        """Apply pending ordered migrations without dropping or altering existing data."""
        with self.transaction() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    applied_at TEXT NOT NULL
                )
                """
            )
            rows = conn.execute("SELECT version FROM schema_migrations").fetchall()
            applied_versions = {int(row["version"]) for row in rows}
            newly_applied: list[int] = []

            for migration in sorted(MIGRATIONS, key=lambda item: item.version):
                if migration.version in applied_versions:
                    continue
                for statement in migration.statements:
                    conn.execute(statement)
                conn.execute(
                    """
                    INSERT INTO schema_migrations (version, name, applied_at)
                    VALUES (?, ?, ?)
                    """,
                    (migration.version, migration.name, utc_now_iso(self.clock)),
                )
                newly_applied.append(migration.version)

        self._initialized = True
        return newly_applied

    def ensure_initialized(self) -> None:
        """Idempotently initialize schema if this manager instance has not run yet."""
        if not self._initialized:
            self.initialize()

    def get_applied_migrations(self) -> list[tuple[int, str, str]]:
        """Return all applied migration records ordered by version."""
        self.ensure_initialized()
        with self.connection() as conn:
            rows = conn.execute(
                "SELECT version, name, applied_at FROM schema_migrations ORDER BY version ASC"
            ).fetchall()
            return [(int(row["version"]), str(row["name"]), str(row["applied_at"])) for row in rows]
