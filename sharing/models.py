"""Database models and parameterized repository operations for Stage 7B identity."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import secrets
import sqlite3
from typing import Callable, Sequence
import uuid

from sharing.db import DatabaseManager
from sharing.validators import (
    AuthenticationRequiredError,
    ChallengeError,
    OwnershipError,
    RateLimitExceededError,
    StoredObjectNotFoundError,
    epoch_to_utc_iso,
    normalize_email,
    normalize_verification_code,
    now_epoch,
    utc_iso_to_epoch,
)


CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
VERIFICATION_CODE_LENGTH = 8
MAX_ERROR_SUMMARY_CHARS = 240


@dataclass(frozen=True)
class User:
    """Normalized CryptX user identity record."""

    id: str
    email: str
    email_verified: bool
    created_at: str
    last_login_at: str | None
    account_status: str


@dataclass(frozen=True)
class UserSession:
    """Server-side authenticated user session metadata (never holds raw session token)."""

    id: str
    user_id: str
    csrf_secret: str
    created_at: str
    last_seen_at: str
    last_rotated_at: str
    idle_expires_at: str
    absolute_expires_at: str
    revoked_at: str | None


@dataclass(frozen=True)
class EmailVerificationChallenge:
    """Expiring single-use email challenge metadata (stores hashes only)."""

    id: str
    purpose: str
    user_id: str | None
    target_email: str
    created_at: str
    expires_at: str
    attempts: int
    max_attempts: int
    consumed_at: str | None
    invalidated_reason: str | None


@dataclass(frozen=True)
class EmailOutboxEntry:
    """Transactional email delivery state record (stores zero plaintext tokens/codes)."""

    id: str
    challenge_id: str | None
    email_type: str
    recipient_email: str
    subject: str
    status: str
    attempts: int
    max_attempts: int
    last_error: str | None
    next_retry_at: str | None
    transport_name: str | None
    transport_message_id: str | None
    created_at: str
    updated_at: str
    delivered_at: str | None


@dataclass(frozen=True)
class StoredFile:
    """Private encrypted file metadata record (never holds plaintext or passwords)."""

    id: str
    owner_id: str
    original_filename: str
    media_type: str | None
    encrypted_storage_key: str
    encrypted_file_size: int
    original_file_size: int
    created_at: str
    updated_at: str
    deleted_at: str | None
    storage_status: str


@dataclass(frozen=True)
class RecoveredOutboxItem:
    """Prepared outbox entry replacing a stale interrupted pending delivery."""

    superseded_outbox_id: str
    superseded_challenge_id: str | None
    new_outbox: EmailOutboxEntry
    new_challenge: EmailVerificationChallenge
    raw_token: str
    raw_code: str


def generate_opaque_token() -> str:
    """Generate a 256-bit cryptographically random URL-safe opaque token."""
    return secrets.token_urlsafe(32)


def generate_verification_code() -> str:
    """Generate an 8-character unambiguous verification code (~40 bits of entropy)."""
    return "".join(secrets.choice(CODE_ALPHABET) for _ in range(VERIFICATION_CODE_LENGTH))


def hash_opaque_token(raw_token: str) -> str:
    """Return the SHA-256 hex digest of a high-entropy opaque token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def hash_verification_code(
    hmac_secret: bytes,
    challenge_id: str,
    purpose: str,
    target_email: str,
    code: str,
) -> str:
    """Bind a one-time code to its challenge, purpose, and normalized target email via HMAC."""
    payload = f"code:{challenge_id}:{purpose}:{target_email}:{code}".encode("utf-8")
    return hmac.new(hmac_secret, payload, hashlib.sha256).hexdigest()


def _sanitize_error_summary(summary: str | None) -> str:
    if not summary:
        return "Delivery failed"
    cleaned = " ".join(str(summary).split())
    return cleaned[:MAX_ERROR_SUMMARY_CHARS]


def _row_to_user(row: sqlite3.Row) -> User:
    return User(
        id=str(row["id"]),
        email=str(row["email"]),
        email_verified=bool(row["email_verified"]),
        created_at=str(row["created_at"]),
        last_login_at=str(row["last_login_at"]) if row["last_login_at"] is not None else None,
        account_status=str(row["account_status"]),
    )


def _row_to_session(row: sqlite3.Row) -> UserSession:
    return UserSession(
        id=str(row["id"]),
        user_id=str(row["user_id"]),
        csrf_secret=str(row["csrf_secret"]),
        created_at=str(row["created_at"]),
        last_seen_at=str(row["last_seen_at"]),
        last_rotated_at=str(row["last_rotated_at"]),
        idle_expires_at=str(row["idle_expires_at"]),
        absolute_expires_at=str(row["absolute_expires_at"]),
        revoked_at=str(row["revoked_at"]) if row["revoked_at"] is not None else None,
    )


def _row_to_challenge(row: sqlite3.Row) -> EmailVerificationChallenge:
    return EmailVerificationChallenge(
        id=str(row["id"]),
        purpose=str(row["purpose"]),
        user_id=str(row["user_id"]) if row["user_id"] is not None else None,
        target_email=str(row["target_email"]),
        created_at=str(row["created_at"]),
        expires_at=str(row["expires_at"]),
        attempts=int(row["attempts"]),
        max_attempts=int(row["max_attempts"]),
        consumed_at=str(row["consumed_at"]) if row["consumed_at"] is not None else None,
        invalidated_reason=(
            str(row["invalidated_reason"]) if row["invalidated_reason"] is not None else None
        ),
    )


def _row_to_outbox(row: sqlite3.Row) -> EmailOutboxEntry:
    return EmailOutboxEntry(
        id=str(row["id"]),
        challenge_id=str(row["challenge_id"]) if row["challenge_id"] is not None else None,
        email_type=str(row["email_type"]),
        recipient_email=str(row["recipient_email"]),
        subject=str(row["subject"]),
        status=str(row["status"]),
        attempts=int(row["attempts"]),
        max_attempts=int(row["max_attempts"]),
        last_error=str(row["last_error"]) if row["last_error"] is not None else None,
        next_retry_at=str(row["next_retry_at"]) if row["next_retry_at"] is not None else None,
        transport_name=str(row["transport_name"]) if row["transport_name"] is not None else None,
        transport_message_id=(
            str(row["transport_message_id"]) if row["transport_message_id"] is not None else None
        ),
        created_at=str(row["created_at"]),
        updated_at=str(row["updated_at"]),
        delivered_at=str(row["delivered_at"]) if row["delivered_at"] is not None else None,
    )


class IdentityRepository:
    """Parameterized persistence layer for Stage 7B users, sessions, challenges, and outbox."""

    def __init__(self, db: DatabaseManager, clock: Callable[[], float] = now_epoch) -> None:
        self.db = db
        self.clock = clock

    def _enforce_rate_limits_in_tx(
        self,
        conn: sqlite3.Connection,
        scopes: Sequence[tuple[str, int, int]],
        now_ts: float,
    ) -> None:
        now_iso = epoch_to_utc_iso(now_ts)
        for scope_key, limit, window_seconds in scopes:
            cutoff_iso = epoch_to_utc_iso(now_ts - float(window_seconds))
            conn.execute(
                "DELETE FROM rate_limit_events WHERE scope_key = ? AND created_at < ?",
                (scope_key, cutoff_iso),
            )
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM rate_limit_events
                WHERE scope_key = ? AND created_at >= ?
                """,
                (scope_key, cutoff_iso),
            ).fetchone()
            current_count = int(row["cnt"]) if row is not None else 0
            if current_count >= limit:
                raise RateLimitExceededError()

        for scope_key, _limit, _window_seconds in scopes:
            conn.execute(
                "INSERT INTO rate_limit_events (scope_key, created_at) VALUES (?, ?)",
                (scope_key, now_iso),
            )

    def check_and_record_rate_limit(
        self,
        scopes: Sequence[tuple[str, int, int]],
    ) -> None:
        """Persistently enforce sliding-window rate limits across restarts."""
        self.db.ensure_initialized()
        now_ts = self.clock()
        with self.db.transaction() as conn:
            self._enforce_rate_limits_in_tx(conn, scopes, now_ts)

    def create_challenge_with_outbox(
        self,
        *,
        purpose: str,
        target_email: str,
        email_type: str,
        subject: str,
        ttl_seconds: int,
        max_attempts: int,
        hmac_secret: bytes,
        rate_limit_scopes: Sequence[tuple[str, int, int]] = (),
        user_id: str | None = None,
        outbox_max_attempts: int = 3,
    ) -> tuple[EmailVerificationChallenge, EmailOutboxEntry, str, str]:
        """Atomically enforce limits, create a hashed challenge, and enqueue an outbox entry."""
        self.db.ensure_initialized()
        normalized_email = normalize_email(target_email)
        now_ts = self.clock()
        now_iso = epoch_to_utc_iso(now_ts)
        expires_iso = epoch_to_utc_iso(now_ts + float(ttl_seconds))

        challenge_id = uuid.uuid4().hex
        outbox_id = uuid.uuid4().hex
        raw_token = generate_opaque_token()
        raw_code = generate_verification_code()
        token_hash = hash_opaque_token(raw_token)
        code_hash = hash_verification_code(
            hmac_secret,
            challenge_id=challenge_id,
            purpose=purpose,
            target_email=normalized_email,
            code=raw_code,
        )

        with self.db.transaction() as conn:
            if rate_limit_scopes:
                self._enforce_rate_limits_in_tx(conn, rate_limit_scopes, now_ts)

            conn.execute(
                """
                UPDATE email_verification_challenges
                SET invalidated_reason = 'superseded'
                WHERE purpose = ?
                  AND target_email = ?
                  AND consumed_at IS NULL
                  AND invalidated_reason IS NULL
                """,
                (purpose, normalized_email),
            )

            conn.execute(
                """
                INSERT INTO email_verification_challenges (
                    id, purpose, user_id, target_email, token_hash, code_hash,
                    created_at, expires_at, attempts, max_attempts,
                    consumed_at, invalidated_reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, NULL, NULL)
                """,
                (
                    challenge_id,
                    purpose,
                    user_id,
                    normalized_email,
                    token_hash,
                    code_hash,
                    now_iso,
                    expires_iso,
                    max_attempts,
                ),
            )

            conn.execute(
                """
                INSERT INTO email_outbox (
                    id, challenge_id, email_type, recipient_email, subject,
                    status, attempts, max_attempts, last_error, next_retry_at,
                    transport_name, transport_message_id,
                    created_at, updated_at, delivered_at
                ) VALUES (?, ?, ?, ?, ?, 'pending', 0, ?, NULL, NULL, NULL, NULL, ?, ?, NULL)
                """,
                (
                    outbox_id,
                    challenge_id,
                    email_type,
                    normalized_email,
                    subject,
                    outbox_max_attempts,
                    now_iso,
                    now_iso,
                ),
            )

            c_row = conn.execute(
                "SELECT * FROM email_verification_challenges WHERE id = ?",
                (challenge_id,),
            ).fetchone()
            o_row = conn.execute(
                "SELECT * FROM email_outbox WHERE id = ?",
                (outbox_id,),
            ).fetchone()

        return _row_to_challenge(c_row), _row_to_outbox(o_row), raw_token, raw_code

    def mark_outbox_delivered(
        self,
        outbox_id: str,
        *,
        transport_name: str,
        message_id: str | None = None,
    ) -> EmailOutboxEntry:
        """Record successful email delivery in the outbox table."""
        self.db.ensure_initialized()
        now_iso = epoch_to_utc_iso(self.clock())
        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE email_outbox
                SET status = 'delivered',
                    attempts = attempts + 1,
                    last_error = NULL,
                    next_retry_at = NULL,
                    transport_name = ?,
                    transport_message_id = ?,
                    updated_at = ?,
                    delivered_at = ?
                WHERE id = ?
                """,
                (transport_name, message_id, now_iso, now_iso, outbox_id),
            )
            row = conn.execute("SELECT * FROM email_outbox WHERE id = ?", (outbox_id,)).fetchone()
        if row is None:
            raise KeyError(f"Unknown outbox entry: {outbox_id}")
        return _row_to_outbox(row)

    def mark_outbox_failed(
        self,
        outbox_id: str,
        *,
        transport_name: str,
        error_summary: str,
        retry_backoff_seconds: int = 60,
        invalidate_challenge: bool = False,
    ) -> EmailOutboxEntry:
        """Record failed email delivery and schedule safe next_retry_at when attempts remain."""
        self.db.ensure_initialized()
        now_ts = self.clock()
        now_iso = epoch_to_utc_iso(now_ts)
        safe_error = _sanitize_error_summary(error_summary)

        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM email_outbox WHERE id = ?", (outbox_id,)).fetchone()
            if row is None:
                raise KeyError(f"Unknown outbox entry: {outbox_id}")

            next_attempt_num = int(row["attempts"]) + 1
            max_attempts = int(row["max_attempts"])
            next_retry_iso = (
                epoch_to_utc_iso(now_ts + float(retry_backoff_seconds))
                if next_attempt_num < max_attempts
                else None
            )

            conn.execute(
                """
                UPDATE email_outbox
                SET status = 'failed',
                    attempts = ?,
                    last_error = ?,
                    next_retry_at = ?,
                    transport_name = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    next_attempt_num,
                    safe_error,
                    next_retry_iso,
                    transport_name,
                    now_iso,
                    outbox_id,
                ),
            )

            if invalidate_challenge and row["challenge_id"] is not None:
                conn.execute(
                    """
                    UPDATE email_verification_challenges
                    SET invalidated_reason = 'delivery_failed'
                    WHERE id = ?
                      AND consumed_at IS NULL
                      AND invalidated_reason IS NULL
                    """,
                    (row["challenge_id"],),
                )

            updated = conn.execute("SELECT * FROM email_outbox WHERE id = ?", (outbox_id,)).fetchone()
        return _row_to_outbox(updated)

    def prepare_outbox_retry(
        self,
        outbox_id: str,
        *,
        ttl_seconds: int,
        max_attempts: int,
        hmac_secret: bytes,
    ) -> tuple[EmailOutboxEntry, EmailVerificationChallenge, str, str] | None:
        """
        Safely prepare a failed outbox item for retry by rotating the challenge secret.

        Because raw verification tokens/codes are never persisted in SQLite, retries mint
        a fresh single-use challenge hash and supersede the prior unconsumed challenge.
        Returns None if the outbox item is non-retryable, not yet due, or already consumed.
        """
        self.db.ensure_initialized()
        now_ts = self.clock()
        now_iso = epoch_to_utc_iso(now_ts)
        expires_iso = epoch_to_utc_iso(now_ts + float(ttl_seconds))

        with self.db.transaction() as conn:
            outbox_row = conn.execute(
                "SELECT * FROM email_outbox WHERE id = ?",
                (outbox_id,),
            ).fetchone()
            if outbox_row is None or str(outbox_row["status"]) != "failed":
                return None

            if int(outbox_row["attempts"]) >= int(outbox_row["max_attempts"]):
                return None

            next_retry_at = outbox_row["next_retry_at"]
            if next_retry_at is not None and now_ts < utc_iso_to_epoch(str(next_retry_at)):
                return None

            prior_challenge_id = outbox_row["challenge_id"]
            purpose = "account_auth"
            user_id = None
            target_email = normalize_email(str(outbox_row["recipient_email"]))
            if prior_challenge_id is not None:
                prior_c = conn.execute(
                    "SELECT * FROM email_verification_challenges WHERE id = ?",
                    (prior_challenge_id,),
                ).fetchone()
                if prior_c is not None:
                    if prior_c["consumed_at"] is not None:
                        conn.execute(
                            """
                            UPDATE email_outbox
                            SET status = 'cancelled', next_retry_at = NULL, updated_at = ?
                            WHERE id = ?
                            """,
                            (now_iso, outbox_id),
                        )
                        return None
                    purpose = str(prior_c["purpose"])
                    user_id = str(prior_c["user_id"]) if prior_c["user_id"] is not None else None
                    target_email = str(prior_c["target_email"])

            new_challenge_id = uuid.uuid4().hex
            raw_token = generate_opaque_token()
            raw_code = generate_verification_code()
            token_hash = hash_opaque_token(raw_token)
            code_hash = hash_verification_code(
                hmac_secret,
                challenge_id=new_challenge_id,
                purpose=purpose,
                target_email=target_email,
                code=raw_code,
            )

            conn.execute(
                """
                UPDATE email_verification_challenges
                SET invalidated_reason = 'superseded_on_retry'
                WHERE purpose = ?
                  AND target_email = ?
                  AND consumed_at IS NULL
                  AND invalidated_reason IS NULL
                """,
                (purpose, target_email),
            )

            conn.execute(
                """
                INSERT INTO email_verification_challenges (
                    id, purpose, user_id, target_email, token_hash, code_hash,
                    created_at, expires_at, attempts, max_attempts,
                    consumed_at, invalidated_reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, NULL, NULL)
                """,
                (
                    new_challenge_id,
                    purpose,
                    user_id,
                    target_email,
                    token_hash,
                    code_hash,
                    now_iso,
                    expires_iso,
                    max_attempts,
                ),
            )

            conn.execute(
                """
                UPDATE email_outbox
                SET challenge_id = ?,
                    status = 'pending',
                    updated_at = ?
                WHERE id = ?
                """,
                (new_challenge_id, now_iso, outbox_id),
            )

            updated_outbox = conn.execute(
                "SELECT * FROM email_outbox WHERE id = ?",
                (outbox_id,),
            ).fetchone()
            new_challenge = conn.execute(
                "SELECT * FROM email_verification_challenges WHERE id = ?",
                (new_challenge_id,),
            ).fetchone()

        return _row_to_outbox(updated_outbox), _row_to_challenge(new_challenge), raw_token, raw_code

    def get_outbox_entry(self, outbox_id: str) -> EmailOutboxEntry | None:
        """Fetch an email outbox metadata record by ID."""
        self.db.ensure_initialized()
        with self.db.connection() as conn:
            row = conn.execute("SELECT * FROM email_outbox WHERE id = ?", (outbox_id,)).fetchone()
            return _row_to_outbox(row) if row is not None else None

    def consume_challenge_by_token(
        self,
        *,
        purpose: str,
        raw_token: str,
    ) -> EmailVerificationChallenge:
        """Atomically verify and consume a one-time link challenge token."""
        self.db.ensure_initialized()
        token_hash = hash_opaque_token(raw_token)
        now_ts = self.clock()
        now_iso = epoch_to_utc_iso(now_ts)

        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM email_verification_challenges WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
            if row is None:
                raise ChallengeError()

            if (
                str(row["purpose"]) != purpose
                or row["consumed_at"] is not None
                or row["invalidated_reason"] is not None
                or int(row["attempts"]) >= int(row["max_attempts"])
                or now_ts >= utc_iso_to_epoch(str(row["expires_at"]))
            ):
                raise ChallengeError()

            result = conn.execute(
                """
                UPDATE email_verification_challenges
                SET consumed_at = ?
                WHERE id = ?
                  AND consumed_at IS NULL
                  AND invalidated_reason IS NULL
                """,
                (now_iso, row["id"]),
            )
            if result.rowcount != 1:
                raise ChallengeError()

            conn.execute(
                """
                UPDATE email_verification_challenges
                SET invalidated_reason = 'superseded'
                WHERE purpose = ?
                  AND target_email = ?
                  AND id != ?
                  AND consumed_at IS NULL
                  AND invalidated_reason IS NULL
                """,
                (purpose, row["target_email"], row["id"]),
            )

            consumed = conn.execute(
                "SELECT * FROM email_verification_challenges WHERE id = ?",
                (row["id"],),
            ).fetchone()
        return _row_to_challenge(consumed)

    def consume_challenge_by_code(
        self,
        *,
        purpose: str,
        target_email: str,
        raw_code: str,
        hmac_secret: bytes,
    ) -> EmailVerificationChallenge:
        """Verify and consume the latest active challenge using an email-bound OTP code."""
        self.db.ensure_initialized()
        normalized_email = normalize_email(target_email)
        code = normalize_verification_code(raw_code)
        now_ts = self.clock()
        now_iso = epoch_to_utc_iso(now_ts)

        rejected = False
        consumed_row: sqlite3.Row | None = None

        with self.db.transaction() as conn:
            row = conn.execute(
                """
                SELECT *
                FROM email_verification_challenges
                WHERE purpose = ?
                  AND target_email = ?
                  AND consumed_at IS NULL
                  AND invalidated_reason IS NULL
                ORDER BY created_at DESC
                LIMIT 1
                """,
                (purpose, normalized_email),
            ).fetchone()

            if row is None:
                rejected = True
            else:
                attempts = int(row["attempts"])
                max_attempts = int(row["max_attempts"])
                is_expired = now_ts >= utc_iso_to_epoch(str(row["expires_at"]))
                stored_code_hash = str(row["code_hash"]) if row["code_hash"] is not None else ""

                if is_expired:
                    conn.execute(
                        """
                        UPDATE email_verification_challenges
                        SET invalidated_reason = 'expired'
                        WHERE id = ? AND consumed_at IS NULL AND invalidated_reason IS NULL
                        """,
                        (row["id"],),
                    )
                    rejected = True
                elif attempts >= max_attempts or not stored_code_hash:
                    rejected = True
                else:
                    candidate_hash = hash_verification_code(
                        hmac_secret,
                        challenge_id=str(row["id"]),
                        purpose=purpose,
                        target_email=normalized_email,
                        code=code,
                    )
                    if hmac.compare_digest(candidate_hash, stored_code_hash):
                        result = conn.execute(
                            """
                            UPDATE email_verification_challenges
                            SET consumed_at = ?
                            WHERE id = ?
                              AND consumed_at IS NULL
                              AND invalidated_reason IS NULL
                            """,
                            (now_iso, row["id"]),
                        )
                        if result.rowcount != 1:
                            rejected = True
                        else:
                            conn.execute(
                                """
                                UPDATE email_verification_challenges
                                SET invalidated_reason = 'superseded'
                                WHERE purpose = ?
                                  AND target_email = ?
                                  AND id != ?
                                  AND consumed_at IS NULL
                                  AND invalidated_reason IS NULL
                                """,
                                (purpose, normalized_email, row["id"]),
                            )
                            consumed_row = conn.execute(
                                "SELECT * FROM email_verification_challenges WHERE id = ?",
                                (row["id"],),
                            ).fetchone()
                    else:
                        new_attempts = attempts + 1
                        lock_reason = "max_attempts_exceeded" if new_attempts >= max_attempts else None
                        conn.execute(
                            """
                            UPDATE email_verification_challenges
                            SET attempts = ?,
                                invalidated_reason = COALESCE(?, invalidated_reason)
                            WHERE id = ?
                            """,
                            (new_attempts, lock_reason, row["id"]),
                        )
                        rejected = True

        if rejected or consumed_row is None:
            raise ChallengeError()
        return _row_to_challenge(consumed_row)

    def upsert_verified_user(self, email: str) -> User:
        """Create or update a verified user identity for normalized email."""
        self.db.ensure_initialized()
        normalized_email = normalize_email(email)
        now_iso = epoch_to_utc_iso(self.clock())

        with self.db.transaction() as conn:
            existing = conn.execute(
                "SELECT * FROM users WHERE email = ?",
                (normalized_email,),
            ).fetchone()
            if existing is None:
                user_id = uuid.uuid4().hex
                conn.execute(
                    """
                    INSERT INTO users (id, email, email_verified, created_at, last_login_at, account_status)
                    VALUES (?, ?, 1, ?, ?, 'active')
                    """,
                    (user_id, normalized_email, now_iso, now_iso),
                )
                row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            else:
                if str(existing["account_status"]) != "active":
                    raise AuthenticationRequiredError("This account is currently suspended.")
                conn.execute(
                    """
                    UPDATE users
                    SET email_verified = 1,
                        last_login_at = ?
                    WHERE id = ?
                    """,
                    (now_iso, existing["id"]),
                )
                row = conn.execute("SELECT * FROM users WHERE id = ?", (existing["id"],)).fetchone()
        return _row_to_user(row)

    def get_user_by_email(self, email: str) -> User | None:
        """Look up a user record by normalized email."""
        self.db.ensure_initialized()
        normalized = normalize_email(email)
        with self.db.connection() as conn:
            row = conn.execute("SELECT * FROM users WHERE email = ?", (normalized,)).fetchone()
            return _row_to_user(row) if row is not None else None

    def create_session(
        self,
        user_id: str,
        *,
        idle_timeout_seconds: int,
        absolute_lifetime_seconds: int,
        previous_session_id: str | None = None,
    ) -> tuple[UserSession, str]:
        """Mint a fresh DB-backed session and optionally revoke an old session (anti-fixation)."""
        self.db.ensure_initialized()
        now_ts = self.clock()
        now_iso = epoch_to_utc_iso(now_ts)
        abs_ts = now_ts + float(absolute_lifetime_seconds)
        idle_ts = min(now_ts + float(idle_timeout_seconds), abs_ts)

        session_id = uuid.uuid4().hex
        raw_token = generate_opaque_token()
        token_hash = hash_opaque_token(raw_token)
        csrf_secret = generate_opaque_token()

        with self.db.transaction() as conn:
            if previous_session_id:
                conn.execute(
                    """
                    UPDATE user_sessions
                    SET revoked_at = ?
                    WHERE id = ? AND revoked_at IS NULL
                    """,
                    (now_iso, previous_session_id),
                )

            conn.execute(
                """
                INSERT INTO user_sessions (
                    id, user_id, session_token_hash, csrf_secret,
                    created_at, last_seen_at, last_rotated_at,
                    idle_expires_at, absolute_expires_at, revoked_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                """,
                (
                    session_id,
                    user_id,
                    token_hash,
                    csrf_secret,
                    now_iso,
                    now_iso,
                    now_iso,
                    epoch_to_utc_iso(idle_ts),
                    epoch_to_utc_iso(abs_ts),
                ),
            )
            row = conn.execute("SELECT * FROM user_sessions WHERE id = ?", (session_id,)).fetchone()

        return _row_to_session(row), raw_token

    def resolve_and_touch_session(
        self,
        raw_token: str,
        *,
        idle_timeout_seconds: int,
    ) -> tuple[User, UserSession] | None:
        """Validate session revocation/idle/absolute deadlines and slide idle window if active."""
        self.db.ensure_initialized()
        if not raw_token:
            return None

        token_hash = hash_opaque_token(raw_token)
        now_ts = self.clock()
        now_iso = epoch_to_utc_iso(now_ts)

        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM user_sessions WHERE session_token_hash = ?",
                (token_hash,),
            ).fetchone()
            if row is None or row["revoked_at"] is not None:
                return None

            idle_exp_ts = utc_iso_to_epoch(str(row["idle_expires_at"]))
            abs_exp_ts = utc_iso_to_epoch(str(row["absolute_expires_at"]))
            if now_ts >= idle_exp_ts or now_ts >= abs_exp_ts:
                conn.execute(
                    "UPDATE user_sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                    (now_iso, row["id"]),
                )
                return None

            user_row = conn.execute(
                "SELECT * FROM users WHERE id = ?",
                (row["user_id"],),
            ).fetchone()
            if user_row is None or str(user_row["account_status"]) != "active":
                conn.execute(
                    "UPDATE user_sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                    (now_iso, row["id"]),
                )
                return None

            new_idle_ts = min(now_ts + float(idle_timeout_seconds), abs_exp_ts)
            conn.execute(
                """
                UPDATE user_sessions
                SET last_seen_at = ?,
                    idle_expires_at = ?
                WHERE id = ?
                """,
                (now_iso, epoch_to_utc_iso(new_idle_ts), row["id"]),
            )
            updated_row = conn.execute(
                "SELECT * FROM user_sessions WHERE id = ?",
                (row["id"],),
            ).fetchone()

        return _row_to_user(user_row), _row_to_session(updated_row)

    def rotate_session(
        self,
        current_session_id: str,
        *,
        idle_timeout_seconds: int,
    ) -> tuple[UserSession, str] | None:
        """Rotate an active session into a new session ID, opaque token, and CSRF secret."""
        self.db.ensure_initialized()
        now_ts = self.clock()
        now_iso = epoch_to_utc_iso(now_ts)

        new_session_id = uuid.uuid4().hex
        raw_token = generate_opaque_token()
        token_hash = hash_opaque_token(raw_token)
        csrf_secret = generate_opaque_token()

        with self.db.transaction() as conn:
            current = conn.execute(
                "SELECT * FROM user_sessions WHERE id = ?",
                (current_session_id,),
            ).fetchone()
            if current is None or current["revoked_at"] is not None:
                return None

            idle_exp_ts = utc_iso_to_epoch(str(current["idle_expires_at"]))
            abs_exp_ts = utc_iso_to_epoch(str(current["absolute_expires_at"]))
            if now_ts >= idle_exp_ts or now_ts >= abs_exp_ts:
                conn.execute(
                    "UPDATE user_sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                    (now_iso, current_session_id),
                )
                return None

            # Preserve the original absolute deadline so rotation cannot prolong session max life.
            new_idle_ts = min(now_ts + float(idle_timeout_seconds), abs_exp_ts)
            result = conn.execute(
                """
                UPDATE user_sessions
                SET revoked_at = ?
                WHERE id = ? AND revoked_at IS NULL
                """,
                (now_iso, current_session_id),
            )
            if result.rowcount != 1:
                return None

            conn.execute(
                """
                INSERT INTO user_sessions (
                    id, user_id, session_token_hash, csrf_secret,
                    created_at, last_seen_at, last_rotated_at,
                    idle_expires_at, absolute_expires_at, revoked_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                """,
                (
                    new_session_id,
                    current["user_id"],
                    token_hash,
                    csrf_secret,
                    current["created_at"],
                    now_iso,
                    now_iso,
                    epoch_to_utc_iso(new_idle_ts),
                    current["absolute_expires_at"],
                ),
            )
            new_row = conn.execute(
                "SELECT * FROM user_sessions WHERE id = ?",
                (new_session_id,),
            ).fetchone()

        return _row_to_session(new_row), raw_token

    def revoke_session(self, session_id: str) -> bool:
        """Revoke a single session server-side."""
        self.db.ensure_initialized()
        now_iso = epoch_to_utc_iso(self.clock())
        with self.db.transaction() as conn:
            result = conn.execute(
                "UPDATE user_sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                (now_iso, session_id),
            )
            return result.rowcount > 0

    def revoke_all_user_sessions(self, user_id: str) -> int:
        """Revoke every active session belonging to a user."""
        self.db.ensure_initialized()
        now_iso = epoch_to_utc_iso(self.clock())
        with self.db.transaction() as conn:
            result = conn.execute(
                "UPDATE user_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                (now_iso, user_id),
            )
            return int(result.rowcount)

    def prepare_interrupted_pending_recoveries(
        self,
        *,
        pending_grace_seconds: int,
        ttl_seconds: int,
        max_attempts: int,
        hmac_secret: bytes,
    ) -> tuple[list[RecoveredOutboxItem], list[str]]:
        """
        Safely recover stale 'pending' email_outbox entries left by a mid-send process crash.

        Never reads or resends obsolete unstored secrets. Marks the stale pending entry
        'cancelled', invalidates any obsolete unconsumed challenge, creates a fresh hashed
        challenge, and queues a new 'pending' email_outbox row. Returns
        (prepared_new_items, cancelled_consumed_outbox_ids).
        """
        self.db.ensure_initialized()
        now_ts = self.clock()
        now_iso = epoch_to_utc_iso(now_ts)
        cutoff_iso = epoch_to_utc_iso(now_ts - float(pending_grace_seconds))
        expires_iso = epoch_to_utc_iso(now_ts + float(ttl_seconds))

        prepared_items: list[RecoveredOutboxItem] = []
        cancelled_consumed_ids: list[str] = []

        with self.db.connection() as read_conn:
            stale_rows = read_conn.execute(
                """
                SELECT id FROM email_outbox
                WHERE status = 'pending'
                  AND updated_at <= ?
                ORDER BY created_at ASC
                """,
                (cutoff_iso,),
            ).fetchall()

        for stale in stale_rows:
            stale_outbox_id = str(stale["id"])
            with self.db.transaction() as conn:
                outbox_row = conn.execute(
                    "SELECT * FROM email_outbox WHERE id = ?",
                    (stale_outbox_id,),
                ).fetchone()
                if outbox_row is None or str(outbox_row["status"]) != "pending":
                    continue
                if str(outbox_row["updated_at"]) > cutoff_iso:
                    continue

                prior_challenge_id = (
                    str(outbox_row["challenge_id"])
                    if outbox_row["challenge_id"] is not None
                    else None
                )
                purpose = "account_auth"
                user_id: str | None = None
                target_email = normalize_email(str(outbox_row["recipient_email"]))
                already_consumed = False

                if prior_challenge_id is not None:
                    prior_c = conn.execute(
                        "SELECT * FROM email_verification_challenges WHERE id = ?",
                        (prior_challenge_id,),
                    ).fetchone()
                    if prior_c is not None:
                        if prior_c["consumed_at"] is not None:
                            already_consumed = True
                        else:
                            purpose = str(prior_c["purpose"])
                            user_id = (
                                str(prior_c["user_id"])
                                if prior_c["user_id"] is not None
                                else None
                            )
                            target_email = str(prior_c["target_email"])

                if already_consumed:
                    conn.execute(
                        """
                        UPDATE email_outbox
                        SET status = 'cancelled',
                            last_error = 'Challenge already consumed prior to recovery',
                            next_retry_at = NULL,
                            updated_at = ?
                        WHERE id = ? AND status = 'pending'
                        """,
                        (now_iso, stale_outbox_id),
                    )
                    cancelled_consumed_ids.append(stale_outbox_id)
                    continue

                if prior_challenge_id is not None:
                    conn.execute(
                        """
                        UPDATE email_verification_challenges
                        SET invalidated_reason = 'interrupted_superseded'
                        WHERE id = ?
                          AND consumed_at IS NULL
                          AND invalidated_reason IS NULL
                        """,
                        (prior_challenge_id,),
                    )

                conn.execute(
                    """
                    UPDATE email_verification_challenges
                    SET invalidated_reason = 'interrupted_superseded'
                    WHERE purpose = ?
                      AND target_email = ?
                      AND consumed_at IS NULL
                      AND invalidated_reason IS NULL
                    """,
                    (purpose, target_email),
                )

                conn.execute(
                    """
                    UPDATE email_outbox
                    SET status = 'cancelled',
                        last_error = 'Superseded after process interruption recovery',
                        next_retry_at = NULL,
                        updated_at = ?
                    WHERE id = ? AND status = 'pending'
                    """,
                    (now_iso, stale_outbox_id),
                )

                new_challenge_id = uuid.uuid4().hex
                new_outbox_id = uuid.uuid4().hex
                raw_token = generate_opaque_token()
                raw_code = generate_verification_code()
                token_hash = hash_opaque_token(raw_token)
                code_hash = hash_verification_code(
                    hmac_secret,
                    challenge_id=new_challenge_id,
                    purpose=purpose,
                    target_email=target_email,
                    code=raw_code,
                )

                conn.execute(
                    """
                    INSERT INTO email_verification_challenges (
                        id, purpose, user_id, target_email, token_hash, code_hash,
                        created_at, expires_at, attempts, max_attempts,
                        consumed_at, invalidated_reason
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, NULL, NULL)
                    """,
                    (
                        new_challenge_id,
                        purpose,
                        user_id,
                        target_email,
                        token_hash,
                        code_hash,
                        now_iso,
                        expires_iso,
                        max_attempts,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO email_outbox (
                        id, challenge_id, email_type, recipient_email, subject,
                        status, attempts, max_attempts, last_error, next_retry_at,
                        transport_name, transport_message_id,
                        created_at, updated_at, delivered_at
                    ) VALUES (?, ?, ?, ?, ?, 'pending', 0, ?, NULL, NULL, NULL, NULL, ?, ?, NULL)
                    """,
                    (
                        new_outbox_id,
                        new_challenge_id,
                        str(outbox_row["email_type"]),
                        target_email,
                        str(outbox_row["subject"]),
                        int(outbox_row["max_attempts"]),
                        now_iso,
                        now_iso,
                    ),
                )

                new_c_row = conn.execute(
                    "SELECT * FROM email_verification_challenges WHERE id = ?",
                    (new_challenge_id,),
                ).fetchone()
                new_o_row = conn.execute(
                    "SELECT * FROM email_outbox WHERE id = ?",
                    (new_outbox_id,),
                ).fetchone()

                prepared_items.append(
                    RecoveredOutboxItem(
                        superseded_outbox_id=stale_outbox_id,
                        superseded_challenge_id=prior_challenge_id,
                        new_outbox=_row_to_outbox(new_o_row),
                        new_challenge=_row_to_challenge(new_c_row),
                        raw_token=raw_token,
                        raw_code=raw_code,
                    )
                )

        return prepared_items, cancelled_consumed_ids


def _row_to_stored_file(row: sqlite3.Row) -> StoredFile:
    return StoredFile(
        id=str(row["id"]),
        owner_id=str(row["owner_id"]),
        original_filename=str(row["original_filename"]),
        media_type=str(row["media_type"]) if row["media_type"] is not None else None,
        encrypted_storage_key=str(row["encrypted_storage_key"]),
        encrypted_file_size=int(row["encrypted_file_size"]),
        original_file_size=int(row["original_file_size"]),
        created_at=str(row["created_at"]),
        updated_at=str(row["updated_at"]),
        deleted_at=str(row["deleted_at"]) if row["deleted_at"] is not None else None,
        storage_status=str(row["storage_status"]),
    )


class StoredFileRepository:
    """Parameterized persistence operations for private stored_files metadata (Stage 7C)."""

    def __init__(self, db: DatabaseManager, clock: Callable[[], float] = now_epoch) -> None:
        self.db = db
        self.clock = clock

    def require_active_owner(self, owner_id: str) -> User:
        """Verify owner_id refers to an existing, active, email-verified user."""
        self.db.ensure_initialized()
        with self.db.connection() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (owner_id,)).fetchone()
        if row is None or str(row["account_status"]) != "active" or not bool(row["email_verified"]):
            raise AuthenticationRequiredError("An active verified account is required.")
        return _row_to_user(row)

    def insert_stored_file(
        self,
        *,
        file_id: str,
        owner_id: str,
        original_filename: str,
        media_type: str | None,
        encrypted_storage_key: str,
        encrypted_file_size: int,
        original_file_size: int,
    ) -> StoredFile:
        """Persist encrypted package metadata inside an explicit IMMEDIATE transaction."""
        self.db.ensure_initialized()
        now_iso = epoch_to_utc_iso(self.clock())

        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO stored_files (
                    id, owner_id, original_filename, media_type,
                    encrypted_storage_key, encrypted_file_size, original_file_size,
                    created_at, updated_at, deleted_at, storage_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'active')
                """,
                (
                    file_id,
                    owner_id,
                    original_filename,
                    media_type,
                    encrypted_storage_key,
                    encrypted_file_size,
                    original_file_size,
                    now_iso,
                    now_iso,
                ),
            )
            row = conn.execute(
                "SELECT * FROM stored_files WHERE id = ?",
                (file_id,),
            ).fetchone()
        return _row_to_stored_file(row)

    def get_stored_file(self, file_id: str) -> StoredFile | None:
        """Fetch stored_file record by primary ID regardless of owner (internal use only)."""
        self.db.ensure_initialized()
        with self.db.connection() as conn:
            row = conn.execute("SELECT * FROM stored_files WHERE id = ?", (file_id,)).fetchone()
        return _row_to_stored_file(row) if row is not None else None

    def require_owned_active_file(self, file_id: str, owner_id: str) -> StoredFile:
        """Fetch an active file strictly verifying ownership before returning metadata."""
        self.db.ensure_initialized()
        with self.db.connection() as conn:
            row = conn.execute("SELECT * FROM stored_files WHERE id = ?", (file_id,)).fetchone()
        if row is None or str(row["storage_status"]) != "active" or row["deleted_at"] is not None:
            raise StoredObjectNotFoundError()
        if str(row["owner_id"]) != owner_id:
            raise OwnershipError()
        return _row_to_stored_file(row)

    def list_owned_files(self, owner_id: str) -> list[StoredFile]:
        """Return active encrypted file records owned by owner_id ordered newest first."""
        self.db.ensure_initialized()
        with self.db.connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM stored_files
                WHERE owner_id = ?
                  AND storage_status = 'active'
                  AND deleted_at IS NULL
                ORDER BY created_at DESC
                """,
                (owner_id,),
            ).fetchall()
        return [_row_to_stored_file(r) for r in rows]

    def mark_file_deleting(self, file_id: str, owner_id: str) -> StoredFile:
        """Transition an owned active file to 'deleting' prior to removing private storage."""
        self.db.ensure_initialized()
        now_iso = epoch_to_utc_iso(self.clock())
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM stored_files WHERE id = ?", (file_id,)).fetchone()
            if row is None or str(row["storage_status"]) == "deleted":
                raise StoredObjectNotFoundError()
            if str(row["owner_id"]) != owner_id:
                raise OwnershipError()
            conn.execute(
                """
                UPDATE stored_files
                SET storage_status = 'deleting',
                    updated_at = ?
                WHERE id = ? AND owner_id = ?
                """,
                (now_iso, file_id, owner_id),
            )
            updated = conn.execute("SELECT * FROM stored_files WHERE id = ?", (file_id,)).fetchone()
        return _row_to_stored_file(updated)

    def mark_file_deleted(self, file_id: str, owner_id: str) -> StoredFile:
        """Finalize logical deletion after removing private encrypted storage object."""
        self.db.ensure_initialized()
        now_iso = epoch_to_utc_iso(self.clock())
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM stored_files WHERE id = ?", (file_id,)).fetchone()
            if row is None:
                raise StoredObjectNotFoundError()
            if str(row["owner_id"]) != owner_id:
                raise OwnershipError()
            conn.execute(
                """
                UPDATE stored_files
                SET storage_status = 'deleted',
                    deleted_at = COALESCE(deleted_at, ?),
                    updated_at = ?
                WHERE id = ? AND owner_id = ?
                """,
                (now_iso, now_iso, file_id, owner_id),
            )
            updated = conn.execute("SELECT * FROM stored_files WHERE id = ?", (file_id,)).fetchone()
        return _row_to_stored_file(updated)

    def is_storage_key_referenced(self, storage_key: str) -> bool:
        """Return True when storage_key is held by an active or deleting stored_files row."""
        self.db.ensure_initialized()
        with self.db.connection() as conn:
            row = conn.execute(
                """
                SELECT storage_status FROM stored_files
                WHERE encrypted_storage_key = ?
                """,
                (storage_key,),
            ).fetchone()
        if row is None:
            return False
        return str(row["storage_status"]) in {"active", "deleting"}
