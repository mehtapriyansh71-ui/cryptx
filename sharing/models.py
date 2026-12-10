"""Database models and parameterized repository operations for Stage 7B identity."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import secrets
import sqlite3
from typing import Any, Callable, Sequence
import uuid

from sharing.db import DatabaseManager
from sharing.validators import (
    AccessDeniedError,
    AuthenticationRequiredError,
    ChallengeError,
    DuplicateInvitationError,
    InvalidShareStateError,
    InvitationUnavailableError,
    OwnershipError,
    RateLimitExceededError,
    SharingValidationError,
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
    share_id: str | None = None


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
    share_id: str | None = None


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
    new_challenge: EmailVerificationChallenge | None
    raw_token: str
    raw_code: str | None
    email_type: str = "auth_verification"
    share_id: str | None = None


@dataclass(frozen=True)
class ShareInvitation:
    """Per-recipient share invitation metadata (never exposes share_token_hash)."""

    id: str
    file_id: str
    owner_id: str
    recipient_email: str
    invitation_status: str
    allow_view: bool
    allow_download: bool
    created_at: str
    updated_at: str
    expires_at: str
    revoked_at: str | None
    verified_at: str | None


@dataclass(frozen=True)
class RecipientAccessGrant:
    """Scoped recipient verification & short-lived password unlock state."""

    id: str
    share_id: str
    file_id: str
    recipient_email: str
    auth_session_id: str | None
    email_verified_at: str
    password_verified_at: str | None
    password_unlock_expires_at: str | None
    created_at: str
    expires_at: str
    revoked_at: str | None


@dataclass(frozen=True)
class AccessEvent:
    """Sanitized share and access audit trail entry (zero secrets)."""

    id: int
    share_id: str | None
    file_id: str | None
    actor_email: str | None
    event_type: str
    outcome: str
    reason_code: str | None
    created_at: str


@dataclass(frozen=True)
class CreatedShareInvite:
    """Transient in-memory creation bundle carrying newly minted one-time token."""

    invitation: ShareInvitation
    outbox: EmailOutboxEntry
    raw_token: str


@dataclass(frozen=True)
class PaginatedResult:
    """Bounded pagination envelope for dashboard lists and audit logs."""

    items: list[Any]
    page: int
    per_page: int
    total: int
    total_pages: int


@dataclass(frozen=True)
class OwnerFileSummary:
    """Server-authoritative summary of an owner's privately stored shared file."""

    file: StoredFile
    recipient_count: int
    active_recipient_count: int
    verified_recipient_count: int
    expired_recipient_count: int
    revoked_recipient_count: int
    delivery_failed_count: int
    delivery_summary: str
    any_view: bool
    any_download: bool
    earliest_expiry_at: str | None
    latest_expiry_at: str | None
    effective_state: str
    last_activity_at: str | None
    last_event_type: str | None


@dataclass(frozen=True)
class OwnerRecipientDetail:
    """Server-authoritative invitation, outbox delivery, and active grant status per recipient."""

    invitation: ShareInvitation
    effective_status: str
    delivery_status: str
    delivery_transport: str | None
    delivery_attempts: int
    delivery_error: str | None
    has_active_grant: bool
    has_password_unlock: bool
    last_access_at: str | None


@dataclass(frozen=True)
class RecipientInvitationItem:
    """Recipient-scoped invitation entry with verification-gated sender/size disclosure."""

    invitation: ShareInvitation
    effective_status: str
    original_filename: str
    file_storage_status: str
    original_file_size: int | None
    sender_email: str | None
    verification_status: str
    last_access_at: str | None


def _effective_invitation_status(
    inv: ShareInvitation,
    file_status: str,
    now_ts: float,
) -> str:
    """Compute effective invitation lifecycle state against server UTC time and file status."""
    if file_status in {"deleting", "deleted"} or inv.revoked_at is not None or inv.invitation_status == "revoked":
        return "revoked"
    if inv.invitation_status == "expired" or now_ts >= utc_iso_to_epoch(inv.expires_at):
        return "expired"
    return inv.invitation_status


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
    *,
    share_id: str | None = None,
) -> str:
    """Bind a one-time code to challenge, purpose, normalized email, and optional share_id."""
    if share_id is None:
        payload = f"code:{challenge_id}:{purpose}:{target_email}:{code}".encode("utf-8")
    else:
        payload = f"code:{challenge_id}:{purpose}:{target_email}:{share_id}:{code}".encode("utf-8")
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
    row_keys = set(row.keys())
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
        share_id=(
            str(row["share_id"])
            if "share_id" in row_keys and row["share_id"] is not None
            else None
        ),
    )


def _row_to_outbox(row: sqlite3.Row) -> EmailOutboxEntry:
    row_keys = set(row.keys())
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
        share_id=(
            str(row["share_id"])
            if "share_id" in row_keys and row["share_id"] is not None
            else None
        ),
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
        share_id: str | None = None,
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
            share_id=share_id,
        )

        with self.db.transaction() as conn:
            if rate_limit_scopes:
                self._enforce_rate_limits_in_tx(conn, rate_limit_scopes, now_ts)

            if share_id is None:
                conn.execute(
                    """
                    UPDATE email_verification_challenges
                    SET invalidated_reason = 'superseded'
                    WHERE purpose = ?
                      AND target_email = ?
                      AND share_id IS NULL
                      AND consumed_at IS NULL
                      AND invalidated_reason IS NULL
                    """,
                    (purpose, normalized_email),
                )
            else:
                conn.execute(
                    """
                    UPDATE email_verification_challenges
                    SET invalidated_reason = 'superseded'
                    WHERE purpose = ?
                      AND target_email = ?
                      AND share_id = ?
                      AND consumed_at IS NULL
                      AND invalidated_reason IS NULL
                    """,
                    (purpose, normalized_email, share_id),
                )

            conn.execute(
                """
                INSERT INTO email_verification_challenges (
                    id, purpose, user_id, target_email, token_hash, code_hash,
                    created_at, expires_at, attempts, max_attempts,
                    consumed_at, invalidated_reason, share_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, NULL, NULL, ?)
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
                    share_id,
                ),
            )

            conn.execute(
                """
                INSERT INTO email_outbox (
                    id, challenge_id, email_type, recipient_email, subject,
                    status, attempts, max_attempts, last_error, next_retry_at,
                    transport_name, transport_message_id,
                    created_at, updated_at, delivered_at, share_id
                ) VALUES (?, ?, ?, ?, ?, 'pending', 0, ?, NULL, NULL, NULL, NULL, ?, ?, NULL, ?)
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
                    share_id,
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
            share_id = (
                str(outbox_row["share_id"])
                if "share_id" in outbox_row.keys() and outbox_row["share_id"] is not None
                else None
            )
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
                    if "share_id" in prior_c.keys() and prior_c["share_id"] is not None:
                        share_id = str(prior_c["share_id"])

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
                share_id=share_id,
            )

            if share_id is None:
                conn.execute(
                    """
                    UPDATE email_verification_challenges
                    SET invalidated_reason = 'superseded_on_retry'
                    WHERE purpose = ?
                      AND target_email = ?
                      AND share_id IS NULL
                      AND consumed_at IS NULL
                      AND invalidated_reason IS NULL
                    """,
                    (purpose, target_email),
                )
            else:
                conn.execute(
                    """
                    UPDATE email_verification_challenges
                    SET invalidated_reason = 'superseded_on_retry'
                    WHERE purpose = ?
                      AND target_email = ?
                      AND share_id = ?
                      AND consumed_at IS NULL
                      AND invalidated_reason IS NULL
                    """,
                    (purpose, target_email, share_id),
                )

            conn.execute(
                """
                INSERT INTO email_verification_challenges (
                    id, purpose, user_id, target_email, token_hash, code_hash,
                    created_at, expires_at, attempts, max_attempts,
                    consumed_at, invalidated_reason, share_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, NULL, NULL, ?)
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
                    share_id,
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
        share_id: str | None = None,
        expected_email: str | None = None,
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

            row_share_id = (
                str(row["share_id"])
                if "share_id" in row.keys() and row["share_id"] is not None
                else None
            )
            if (
                str(row["purpose"]) != purpose
                or row_share_id != share_id
                or (expected_email is not None and str(row["target_email"]) != expected_email)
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

            if share_id is None:
                conn.execute(
                    """
                    UPDATE email_verification_challenges
                    SET invalidated_reason = 'superseded'
                    WHERE purpose = ?
                      AND target_email = ?
                      AND share_id IS NULL
                      AND id != ?
                      AND consumed_at IS NULL
                      AND invalidated_reason IS NULL
                    """,
                    (purpose, row["target_email"], row["id"]),
                )
            else:
                conn.execute(
                    """
                    UPDATE email_verification_challenges
                    SET invalidated_reason = 'superseded'
                    WHERE purpose = ?
                      AND target_email = ?
                      AND share_id = ?
                      AND id != ?
                      AND consumed_at IS NULL
                      AND invalidated_reason IS NULL
                    """,
                    (purpose, row["target_email"], share_id, row["id"]),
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
        share_id: str | None = None,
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
            if share_id is None:
                row = conn.execute(
                    """
                    SELECT *
                    FROM email_verification_challenges
                    WHERE purpose = ?
                      AND target_email = ?
                      AND share_id IS NULL
                      AND consumed_at IS NULL
                      AND invalidated_reason IS NULL
                    ORDER BY created_at DESC
                    LIMIT 1
                    """,
                    (purpose, normalized_email),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    SELECT *
                    FROM email_verification_challenges
                    WHERE purpose = ?
                      AND target_email = ?
                      AND share_id = ?
                      AND consumed_at IS NULL
                      AND invalidated_reason IS NULL
                    ORDER BY created_at DESC
                    LIMIT 1
                    """,
                    (purpose, normalized_email, share_id),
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
                        share_id=share_id,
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
                            if share_id is None:
                                conn.execute(
                                    """
                                    UPDATE email_verification_challenges
                                    SET invalidated_reason = 'superseded'
                                    WHERE purpose = ?
                                      AND target_email = ?
                                      AND share_id IS NULL
                                      AND id != ?
                                      AND consumed_at IS NULL
                                      AND invalidated_reason IS NULL
                                    """,
                                    (purpose, normalized_email, row["id"]),
                                )
                            else:
                                conn.execute(
                                    """
                                    UPDATE email_verification_challenges
                                    SET invalidated_reason = 'superseded'
                                    WHERE purpose = ?
                                      AND target_email = ?
                                      AND share_id = ?
                                      AND id != ?
                                      AND consumed_at IS NULL
                                      AND invalidated_reason IS NULL
                                    """,
                                    (purpose, normalized_email, share_id, row["id"]),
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
            conn.execute(
                """
                UPDATE recipient_access_grants
                SET auth_session_id = ?
                WHERE auth_session_id = ? AND revoked_at IS NULL
                """,
                (new_session_id, current_session_id),
            )
            new_row = conn.execute(
                "SELECT * FROM user_sessions WHERE id = ?",
                (new_session_id,),
            ).fetchone()

        return _row_to_session(new_row), raw_token

    def revoke_session(self, session_id: str) -> bool:
        """Revoke a single session server-side alongside any session-bound share grants."""
        self.db.ensure_initialized()
        now_iso = epoch_to_utc_iso(self.clock())
        with self.db.transaction() as conn:
            result = conn.execute(
                "UPDATE user_sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                (now_iso, session_id),
            )
            conn.execute(
                """
                UPDATE recipient_access_grants
                SET revoked_at = COALESCE(revoked_at, ?)
                WHERE auth_session_id = ? AND revoked_at IS NULL
                """,
                (now_iso, session_id),
            )
            return result.rowcount > 0

    def revoke_all_user_sessions(self, user_id: str) -> int:
        """Revoke every active session belonging to a user and bound recipient grants."""
        self.db.ensure_initialized()
        now_iso = epoch_to_utc_iso(self.clock())
        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE recipient_access_grants
                SET revoked_at = COALESCE(revoked_at, ?)
                WHERE revoked_at IS NULL
                  AND auth_session_id IN (SELECT id FROM user_sessions WHERE user_id = ?)
                """,
                (now_iso, user_id),
            )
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
                row_keys = set(outbox_row.keys())
                share_id = (
                    str(outbox_row["share_id"])
                    if "share_id" in row_keys and outbox_row["share_id"] is not None
                    else None
                )
                email_type = str(outbox_row["email_type"])
                target_email = normalize_email(str(outbox_row["recipient_email"]))

                # Handle interrupted share_invitation delivery by rotating share_token_hash.
                if email_type == "share_invitation":
                    if share_id is None:
                        conn.execute(
                            """
                            UPDATE email_outbox
                            SET status = 'cancelled',
                                last_error = 'Missing share reference during recovery',
                                next_retry_at = NULL,
                                updated_at = ?
                            WHERE id = ? AND status = 'pending'
                            """,
                            (now_iso, stale_outbox_id),
                        )
                        cancelled_consumed_ids.append(stale_outbox_id)
                        continue

                    inv_row = conn.execute(
                        """
                        SELECT si.*, sf.storage_status, sf.deleted_at
                        FROM share_invitations si
                        JOIN stored_files sf ON sf.id = si.file_id
                        WHERE si.id = ?
                        """,
                        (share_id,),
                    ).fetchone()
                    inv_inactive = (
                        inv_row is None
                        or inv_row["revoked_at"] is not None
                        or str(inv_row["invitation_status"]) == "revoked"
                        or str(inv_row["storage_status"]) != "active"
                        or inv_row["deleted_at"] is not None
                        or now_ts >= utc_iso_to_epoch(str(inv_row["expires_at"]))
                    )
                    if inv_inactive:
                        conn.execute(
                            """
                            UPDATE email_outbox
                            SET status = 'cancelled',
                                last_error = 'Invitation inactive, revoked, or expired prior to recovery',
                                next_retry_at = NULL,
                                updated_at = ?
                            WHERE id = ? AND status = 'pending'
                            """,
                            (now_iso, stale_outbox_id),
                        )
                        cancelled_consumed_ids.append(stale_outbox_id)
                        continue

                    # Rotate invitation token hash so any unconfirmed previous email link stops working.
                    new_invite_token = generate_opaque_token()
                    new_token_hash = hash_opaque_token(new_invite_token)
                    new_outbox_id = uuid.uuid4().hex
                    conn.execute(
                        """
                        UPDATE share_invitations
                        SET share_token_hash = ?,
                            invitation_status = CASE
                                WHEN invitation_status = 'delivery_failed' THEN 'pending'
                                ELSE invitation_status
                            END,
                            updated_at = ?
                        WHERE id = ?
                        """,
                        (new_token_hash, now_iso, share_id),
                    )
                    conn.execute(
                        """
                        UPDATE email_verification_challenges
                        SET invalidated_reason = 'interrupted_superseded'
                        WHERE share_id = ?
                          AND consumed_at IS NULL
                          AND invalidated_reason IS NULL
                        """,
                        (share_id,),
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
                    conn.execute(
                        """
                        INSERT INTO email_outbox (
                            id, challenge_id, email_type, recipient_email, subject,
                            status, attempts, max_attempts, last_error, next_retry_at,
                            transport_name, transport_message_id,
                            created_at, updated_at, delivered_at, share_id
                        ) VALUES (?, NULL, 'share_invitation', ?, ?, 'pending', 0, ?, NULL, NULL, NULL, NULL, ?, ?, NULL, ?)
                        """,
                        (
                            new_outbox_id,
                            str(inv_row["recipient_email"]),
                            str(outbox_row["subject"]),
                            int(outbox_row["max_attempts"]),
                            now_iso,
                            now_iso,
                            share_id,
                        ),
                    )
                    conn.execute(
                        """
                        INSERT INTO access_events (
                            share_id, file_id, actor_email, event_type, outcome, reason_code, created_at
                        ) VALUES (?, ?, ?, 'INVITATION_REISSUED_ON_RECOVERY', 'success', 'INTERRUPTED_PENDING_ROTATED', ?)
                        """,
                        (
                            share_id,
                            str(inv_row["file_id"]),
                            str(inv_row["recipient_email"]),
                            now_iso,
                        ),
                    )
                    new_o_row = conn.execute(
                        "SELECT * FROM email_outbox WHERE id = ?",
                        (new_outbox_id,),
                    ).fetchone()
                    prepared_items.append(
                        RecoveredOutboxItem(
                            superseded_outbox_id=stale_outbox_id,
                            superseded_challenge_id=None,
                            new_outbox=_row_to_outbox(new_o_row),
                            new_challenge=None,
                            raw_token=new_invite_token,
                            raw_code=None,
                            email_type="share_invitation",
                            share_id=share_id,
                        )
                    )
                    continue

                purpose = "account_auth"
                user_id: str | None = None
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
                            if "share_id" in prior_c.keys() and prior_c["share_id"] is not None:
                                share_id = str(prior_c["share_id"])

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

                if share_id is None:
                    conn.execute(
                        """
                        UPDATE email_verification_challenges
                        SET invalidated_reason = 'interrupted_superseded'
                        WHERE purpose = ?
                          AND target_email = ?
                          AND share_id IS NULL
                          AND consumed_at IS NULL
                          AND invalidated_reason IS NULL
                        """,
                        (purpose, target_email),
                    )
                else:
                    conn.execute(
                        """
                        UPDATE email_verification_challenges
                        SET invalidated_reason = 'interrupted_superseded'
                        WHERE purpose = ?
                          AND target_email = ?
                          AND share_id = ?
                          AND consumed_at IS NULL
                          AND invalidated_reason IS NULL
                        """,
                        (purpose, target_email, share_id),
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
                    share_id=share_id,
                )

                conn.execute(
                    """
                    INSERT INTO email_verification_challenges (
                        id, purpose, user_id, target_email, token_hash, code_hash,
                        created_at, expires_at, attempts, max_attempts,
                        consumed_at, invalidated_reason, share_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, NULL, NULL, ?)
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
                        share_id,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO email_outbox (
                        id, challenge_id, email_type, recipient_email, subject,
                        status, attempts, max_attempts, last_error, next_retry_at,
                        transport_name, transport_message_id,
                        created_at, updated_at, delivered_at, share_id
                    ) VALUES (?, ?, ?, ?, ?, 'pending', 0, ?, NULL, NULL, NULL, NULL, ?, ?, NULL, ?)
                    """,
                    (
                        new_outbox_id,
                        new_challenge_id,
                        email_type,
                        target_email,
                        str(outbox_row["subject"]),
                        int(outbox_row["max_attempts"]),
                        now_iso,
                        now_iso,
                        share_id,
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
                        email_type=email_type,
                        share_id=share_id,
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


def _row_to_invitation(row: sqlite3.Row) -> ShareInvitation:
    return ShareInvitation(
        id=str(row["id"]),
        file_id=str(row["file_id"]),
        owner_id=str(row["owner_id"]),
        recipient_email=str(row["recipient_email"]),
        invitation_status=str(row["invitation_status"]),
        allow_view=bool(row["allow_view"]),
        allow_download=bool(row["allow_download"]),
        created_at=str(row["created_at"]),
        updated_at=str(row["updated_at"]),
        expires_at=str(row["expires_at"]),
        revoked_at=str(row["revoked_at"]) if row["revoked_at"] is not None else None,
        verified_at=str(row["verified_at"]) if row["verified_at"] is not None else None,
    )


def _row_to_grant(row: sqlite3.Row) -> RecipientAccessGrant:
    return RecipientAccessGrant(
        id=str(row["id"]),
        share_id=str(row["share_id"]),
        file_id=str(row["file_id"]),
        recipient_email=str(row["recipient_email"]),
        auth_session_id=str(row["auth_session_id"]) if row["auth_session_id"] is not None else None,
        email_verified_at=str(row["email_verified_at"]),
        password_verified_at=(
            str(row["password_verified_at"]) if row["password_verified_at"] is not None else None
        ),
        password_unlock_expires_at=(
            str(row["password_unlock_expires_at"])
            if row["password_unlock_expires_at"] is not None
            else None
        ),
        created_at=str(row["created_at"]),
        expires_at=str(row["expires_at"]),
        revoked_at=str(row["revoked_at"]) if row["revoked_at"] is not None else None,
    )


def _row_to_access_event(row: sqlite3.Row) -> AccessEvent:
    return AccessEvent(
        id=int(row["id"]),
        share_id=str(row["share_id"]) if row["share_id"] is not None else None,
        file_id=str(row["file_id"]) if row["file_id"] is not None else None,
        actor_email=str(row["actor_email"]) if row["actor_email"] is not None else None,
        event_type=str(row["event_type"]),
        outcome=str(row["outcome"]),
        reason_code=str(row["reason_code"]) if row["reason_code"] is not None else None,
        created_at=str(row["created_at"]),
    )


class ShareRepository:
    """Parameterized persistence operations for invitations, grants, and audit events."""

    def __init__(self, db: DatabaseManager, clock: Callable[[], float] = now_epoch) -> None:
        self.db = db
        self.clock = clock

    def record_access_event(
        self,
        *,
        share_id: str | None,
        file_id: str | None,
        actor_email: str | None,
        event_type: str,
        outcome: str,
        reason_code: str | None = None,
    ) -> None:
        """Append a sanitized access or audit event safely."""
        self.db.ensure_initialized()
        now_iso = epoch_to_utc_iso(self.clock())
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO access_events (
                    share_id, file_id, actor_email, event_type, outcome, reason_code, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (share_id, file_id, actor_email, event_type, outcome, reason_code, now_iso),
            )

    def create_invitations_with_outbox(
        self,
        *,
        file_id: str,
        owner_id: str,
        recipient_emails: Sequence[str],
        allow_view: bool,
        allow_download: bool,
        expires_at: str,
        subject: str,
        outbox_max_attempts: int = 3,
    ) -> list[CreatedShareInvite]:
        """Atomically create per-recipient hashed invitations and pending outbox items."""
        self.db.ensure_initialized()
        now_iso = epoch_to_utc_iso(self.clock())
        created_bundles: list[tuple[str, str, str]] = []

        with self.db.transaction() as conn:
            owner_row = conn.execute(
                "SELECT * FROM users WHERE id = ?",
                (owner_id,),
            ).fetchone()
            if (
                owner_row is None
                or str(owner_row["account_status"]) != "active"
                or not bool(owner_row["email_verified"])
            ):
                raise AuthenticationRequiredError("An active verified owner account is required.")
            owner_email = str(owner_row["email"])

            file_row = conn.execute(
                "SELECT * FROM stored_files WHERE id = ?",
                (file_id,),
            ).fetchone()
            if (
                file_row is None
                or str(file_row["storage_status"]) != "active"
                or file_row["deleted_at"] is not None
            ):
                raise StoredObjectNotFoundError()
            if str(file_row["owner_id"]) != owner_id:
                raise OwnershipError()

            for raw_recipient in recipient_emails:
                recipient = normalize_email(raw_recipient)
                existing = conn.execute(
                    """
                    SELECT id FROM share_invitations
                    WHERE file_id = ?
                      AND recipient_email = ?
                      AND revoked_at IS NULL
                    """,
                    (file_id, recipient),
                ).fetchone()
                if existing is not None:
                    raise DuplicateInvitationError(
                        f"An active invitation already exists for {recipient} on this file."
                    )

                inv_id = uuid.uuid4().hex
                outbox_id = uuid.uuid4().hex
                raw_token = generate_opaque_token()
                token_hash = hash_opaque_token(raw_token)

                conn.execute(
                    """
                    INSERT INTO share_invitations (
                        id, file_id, owner_id, recipient_email, share_token_hash,
                        invitation_status, allow_view, allow_download,
                        created_at, updated_at, expires_at, revoked_at, verified_at
                    ) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, NULL, NULL)
                    """,
                    (
                        inv_id,
                        file_id,
                        owner_id,
                        recipient,
                        token_hash,
                        1 if allow_view else 0,
                        1 if allow_download else 0,
                        now_iso,
                        now_iso,
                        expires_at,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO email_outbox (
                        id, challenge_id, email_type, recipient_email, subject,
                        status, attempts, max_attempts, last_error, next_retry_at,
                        transport_name, transport_message_id,
                        created_at, updated_at, delivered_at, share_id
                    ) VALUES (?, NULL, 'share_invitation', ?, ?, 'pending', 0, ?, NULL, NULL, NULL, NULL, ?, ?, NULL, ?)
                    """,
                    (
                        outbox_id,
                        recipient,
                        subject,
                        outbox_max_attempts,
                        now_iso,
                        now_iso,
                        inv_id,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO access_events (
                        share_id, file_id, actor_email, event_type, outcome, reason_code, created_at
                    ) VALUES (?, ?, ?, 'INVITATION_CREATED', 'success', NULL, ?)
                    """,
                    (inv_id, file_id, owner_email, now_iso),
                )
                created_bundles.append((inv_id, outbox_id, raw_token))

            results: list[CreatedShareInvite] = []
            for inv_id, outbox_id, raw_token in created_bundles:
                inv_row = conn.execute(
                    "SELECT * FROM share_invitations WHERE id = ?",
                    (inv_id,),
                ).fetchone()
                out_row = conn.execute(
                    "SELECT * FROM email_outbox WHERE id = ?",
                    (outbox_id,),
                ).fetchone()
                results.append(
                    CreatedShareInvite(
                        invitation=_row_to_invitation(inv_row),
                        outbox=_row_to_outbox(out_row),
                        raw_token=raw_token,
                    )
                )
            return results

    def mark_invitation_delivery_failed(
        self,
        *,
        invitation_id: str,
        outbox_id: str,
        file_id: str,
        recipient_email: str,
        transport_name: str,
        error_summary: str,
        retry_backoff_seconds: int = 60,
    ) -> ShareInvitation:
        """Persist failed outbox delivery and reflect delivery_failed honestly on invitation."""
        self.db.ensure_initialized()
        now_ts = self.clock()
        now_iso = epoch_to_utc_iso(now_ts)
        safe_error = _sanitize_error_summary(error_summary)

        with self.db.transaction() as conn:
            out_row = conn.execute("SELECT * FROM email_outbox WHERE id = ?", (outbox_id,)).fetchone()
            if out_row is not None:
                attempts = int(out_row["attempts"]) + 1
                next_retry_iso = (
                    epoch_to_utc_iso(now_ts + float(retry_backoff_seconds))
                    if attempts < int(out_row["max_attempts"])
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
                    (attempts, safe_error, next_retry_iso, transport_name, now_iso, outbox_id),
                )

            conn.execute(
                """
                UPDATE share_invitations
                SET invitation_status = CASE
                    WHEN revoked_at IS NULL AND invitation_status = 'pending' THEN 'delivery_failed'
                    ELSE invitation_status
                END,
                updated_at = ?
                WHERE id = ?
                """,
                (now_iso, invitation_id),
            )
            conn.execute(
                """
                INSERT INTO access_events (
                    share_id, file_id, actor_email, event_type, outcome, reason_code, created_at
                ) VALUES (?, ?, ?, 'INVITATION_DELIVERY_FAILED', 'failure', ?, ?)
                """,
                (invitation_id, file_id, recipient_email, safe_error[:64], now_iso),
            )
            inv_row = conn.execute(
                "SELECT * FROM share_invitations WHERE id = ?",
                (invitation_id,),
            ).fetchone()
        return _row_to_invitation(inv_row)

    def mark_invitation_delivery_succeeded(
        self,
        *,
        invitation_id: str,
        outbox_id: str,
        transport_name: str,
        message_id: str | None,
    ) -> ShareInvitation:
        """Persist confirmed delivery in outbox and keep active invitation status consistent."""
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
            conn.execute(
                """
                UPDATE share_invitations
                SET invitation_status = CASE
                    WHEN revoked_at IS NULL AND invitation_status = 'delivery_failed' THEN 'pending'
                    ELSE invitation_status
                END,
                updated_at = ?
                WHERE id = ?
                """,
                (now_iso, invitation_id),
            )
            inv_row = conn.execute(
                "SELECT * FROM share_invitations WHERE id = ?",
                (invitation_id,),
            ).fetchone()
        return _row_to_invitation(inv_row)

    def reissue_invitation_with_outbox(
        self,
        *,
        invitation_id: str,
        file_id: str,
        owner_id: str,
        subject: str,
        outbox_max_attempts: int = 3,
    ) -> CreatedShareInvite:
        """Rotate invitation token hash atomically, invalidate old grants/challenges, and queue mail."""
        self.db.ensure_initialized()
        now_ts = self.clock()
        now_iso = epoch_to_utc_iso(now_ts)
        raw_token = generate_opaque_token()
        token_hash = hash_opaque_token(raw_token)
        outbox_id = uuid.uuid4().hex

        with self.db.transaction() as conn:
            file_row = conn.execute("SELECT * FROM stored_files WHERE id = ?", (file_id,)).fetchone()
            if (
                file_row is None
                or str(file_row["storage_status"]) != "active"
                or file_row["deleted_at"] is not None
            ):
                raise StoredObjectNotFoundError()
            if str(file_row["owner_id"]) != owner_id:
                raise OwnershipError()

            inv_row = conn.execute(
                "SELECT * FROM share_invitations WHERE id = ? AND file_id = ?",
                (invitation_id, file_id),
            ).fetchone()
            if inv_row is None:
                raise InvitationUnavailableError("Invitation record not found.")
            if str(inv_row["owner_id"]) != owner_id:
                raise OwnershipError()

            if (
                inv_row["revoked_at"] is not None
                or str(inv_row["invitation_status"]) == "revoked"
                or now_ts >= utc_iso_to_epoch(str(inv_row["expires_at"]))
            ):
                raise InvitationUnavailableError(
                    "Revoked or expired invitations cannot be reissued; create a new invitation instead."
                )

            recipient = str(inv_row["recipient_email"])
            conn.execute(
                """
                UPDATE share_invitations
                SET share_token_hash = ?,
                    invitation_status = CASE
                        WHEN invitation_status = 'delivery_failed' THEN 'pending'
                        ELSE invitation_status
                    END,
                    updated_at = ?
                WHERE id = ?
                """,
                (token_hash, now_iso, invitation_id),
            )
            conn.execute(
                """
                UPDATE email_verification_challenges
                SET invalidated_reason = 'superseded_on_reissue'
                WHERE share_id = ?
                  AND consumed_at IS NULL
                  AND invalidated_reason IS NULL
                """,
                (invitation_id,),
            )
            conn.execute(
                """
                UPDATE recipient_access_grants
                SET revoked_at = ?
                WHERE share_id = ? AND revoked_at IS NULL
                """,
                (now_iso, invitation_id),
            )
            conn.execute(
                """
                UPDATE email_outbox
                SET status = 'cancelled',
                    last_error = COALESCE(last_error, 'Superseded by invitation reissue'),
                    next_retry_at = NULL,
                    updated_at = ?
                WHERE share_id = ?
                  AND status IN ('pending', 'failed')
                """,
                (now_iso, invitation_id),
            )
            conn.execute(
                """
                INSERT INTO email_outbox (
                    id, challenge_id, email_type, recipient_email, subject,
                    status, attempts, max_attempts, last_error, next_retry_at,
                    transport_name, transport_message_id,
                    created_at, updated_at, delivered_at, share_id
                ) VALUES (?, NULL, 'share_invitation', ?, ?, 'pending', 0, ?, NULL, NULL, NULL, NULL, ?, ?, NULL, ?)
                """,
                (
                    outbox_id,
                    recipient,
                    subject,
                    outbox_max_attempts,
                    now_iso,
                    now_iso,
                    invitation_id,
                ),
            )
            conn.execute(
                """
                INSERT INTO access_events (
                    share_id, file_id, actor_email, event_type, outcome, reason_code, created_at
                ) VALUES (?, ?, ?, 'INVITATION_REISSUED', 'success', NULL, ?)
                """,
                (invitation_id, file_id, recipient, now_iso),
            )

            updated_inv = conn.execute(
                "SELECT * FROM share_invitations WHERE id = ?",
                (invitation_id,),
            ).fetchone()
            new_outbox = conn.execute(
                "SELECT * FROM email_outbox WHERE id = ?",
                (outbox_id,),
            ).fetchone()

        return CreatedShareInvite(
            invitation=_row_to_invitation(updated_inv),
            outbox=_row_to_outbox(new_outbox),
            raw_token=raw_token,
        )

    def revoke_recipient_invitation(
        self,
        *,
        file_id: str,
        invitation_id: str,
        owner_id: str,
    ) -> ShareInvitation:
        """Revoke one recipient's invitation & active grants without affecting sibling grants."""
        self.db.ensure_initialized()
        now_iso = epoch_to_utc_iso(self.clock())
        with self.db.transaction() as conn:
            file_row = conn.execute("SELECT * FROM stored_files WHERE id = ?", (file_id,)).fetchone()
            if file_row is None:
                raise StoredObjectNotFoundError()
            if str(file_row["owner_id"]) != owner_id:
                raise OwnershipError()

            inv_row = conn.execute(
                "SELECT * FROM share_invitations WHERE id = ? AND file_id = ?",
                (invitation_id, file_id),
            ).fetchone()
            if inv_row is None:
                raise InvitationUnavailableError("Invitation record not found.")
            if str(inv_row["owner_id"]) != owner_id:
                raise OwnershipError()

            conn.execute(
                """
                UPDATE share_invitations
                SET revoked_at = COALESCE(revoked_at, ?),
                    invitation_status = 'revoked',
                    updated_at = ?
                WHERE id = ? AND file_id = ?
                """,
                (now_iso, now_iso, invitation_id, file_id),
            )
            conn.execute(
                """
                UPDATE recipient_access_grants
                SET revoked_at = COALESCE(revoked_at, ?)
                WHERE share_id = ? AND revoked_at IS NULL
                """,
                (now_iso, invitation_id),
            )
            conn.execute(
                """
                UPDATE email_verification_challenges
                SET invalidated_reason = 'invitation_revoked'
                WHERE share_id = ?
                  AND consumed_at IS NULL
                  AND invalidated_reason IS NULL
                """,
                (invitation_id,),
            )
            conn.execute(
                """
                UPDATE email_outbox
                SET status = 'cancelled',
                    last_error = 'Invitation revoked',
                    next_retry_at = NULL,
                    updated_at = ?
                WHERE share_id = ? AND status IN ('pending', 'failed')
                """,
                (now_iso, invitation_id),
            )
            conn.execute(
                """
                INSERT INTO access_events (
                    share_id, file_id, actor_email, event_type, outcome, reason_code, created_at
                ) VALUES (?, ?, ?, 'INVITATION_REVOKED', 'success', NULL, ?)
                """,
                (invitation_id, file_id, str(inv_row["recipient_email"]), now_iso),
            )
            updated = conn.execute(
                "SELECT * FROM share_invitations WHERE id = ?",
                (invitation_id,),
            ).fetchone()
        return _row_to_invitation(updated)

    def get_invitation_by_token(self, raw_token: str) -> ShareInvitation | None:
        """Resolve an invitation strictly by hashing raw_token."""
        self.db.ensure_initialized()
        token_hash = hash_opaque_token(raw_token)
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM share_invitations WHERE share_token_hash = ?",
                (token_hash,),
            ).fetchone()
        return _row_to_invitation(row) if row is not None else None

    def get_invitation_bundle(
        self,
        share_id: str,
    ) -> tuple[ShareInvitation, StoredFile, User] | None:
        """Load invitation alongside its stored_file and owner summary."""
        self.db.ensure_initialized()
        now_ts = self.clock()
        now_iso = epoch_to_utc_iso(now_ts)

        with self.db.transaction() as conn:
            inv_row = conn.execute(
                "SELECT * FROM share_invitations WHERE id = ?",
                (share_id,),
            ).fetchone()
            if inv_row is None:
                return None

            if (
                inv_row["revoked_at"] is None
                and str(inv_row["invitation_status"]) in {"pending", "verified"}
                and now_ts >= utc_iso_to_epoch(str(inv_row["expires_at"]))
            ):
                conn.execute(
                    """
                    UPDATE share_invitations
                    SET invitation_status = 'expired', updated_at = ?
                    WHERE id = ?
                    """,
                    (now_iso, share_id),
                )
                inv_row = conn.execute(
                    "SELECT * FROM share_invitations WHERE id = ?",
                    (share_id,),
                ).fetchone()

            file_row = conn.execute(
                "SELECT * FROM stored_files WHERE id = ?",
                (inv_row["file_id"],),
            ).fetchone()
            owner_row = conn.execute(
                "SELECT * FROM users WHERE id = ?",
                (inv_row["owner_id"],),
            ).fetchone()
            if file_row is None or owner_row is None:
                return None

        return (
            _row_to_invitation(inv_row),
            _row_to_stored_file(file_row),
            _row_to_user(owner_row),
        )

    def mark_verified_and_create_grant(
        self,
        *,
        share_id: str,
        file_id: str,
        recipient_email: str,
        auth_session_id: str | None,
        grant_ttl_seconds: int,
    ) -> tuple[ShareInvitation, RecipientAccessGrant, str]:
        """Mark invitation verified and mint a scoped, expiring recipient_access_grants token."""
        self.db.ensure_initialized()
        now_ts = self.clock()
        now_iso = epoch_to_utc_iso(now_ts)
        raw_grant_token = generate_opaque_token()
        grant_hash = hash_opaque_token(raw_grant_token)
        grant_id = uuid.uuid4().hex

        with self.db.transaction() as conn:
            inv_row = conn.execute(
                "SELECT * FROM share_invitations WHERE id = ? AND file_id = ?",
                (share_id, file_id),
            ).fetchone()
            file_row = conn.execute(
                "SELECT * FROM stored_files WHERE id = ?",
                (file_id,),
            ).fetchone()
            if (
                inv_row is None
                or file_row is None
                or inv_row["revoked_at"] is not None
                or str(inv_row["invitation_status"]) in {"revoked", "expired", "delivery_failed"}
                or str(inv_row["recipient_email"]) != recipient_email
                or str(file_row["storage_status"]) != "active"
                or file_row["deleted_at"] is not None
                or now_ts >= utc_iso_to_epoch(str(inv_row["expires_at"]))
            ):
                raise InvitationUnavailableError()

            inv_exp_ts = utc_iso_to_epoch(str(inv_row["expires_at"]))
            grant_exp_iso = epoch_to_utc_iso(min(now_ts + float(grant_ttl_seconds), inv_exp_ts))

            conn.execute(
                """
                UPDATE share_invitations
                SET invitation_status = 'verified',
                    verified_at = COALESCE(verified_at, ?),
                    updated_at = ?
                WHERE id = ?
                """,
                (now_iso, now_iso, share_id),
            )
            conn.execute(
                """
                INSERT INTO recipient_access_grants (
                    id, share_id, file_id, recipient_email, grant_token_hash,
                    auth_session_id, email_verified_at,
                    password_verified_at, password_unlock_expires_at,
                    created_at, expires_at, revoked_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, NULL)
                """,
                (
                    grant_id,
                    share_id,
                    file_id,
                    recipient_email,
                    grant_hash,
                    auth_session_id,
                    now_iso,
                    now_iso,
                    grant_exp_iso,
                ),
            )
            conn.execute(
                """
                INSERT INTO access_events (
                    share_id, file_id, actor_email, event_type, outcome, reason_code, created_at
                ) VALUES (?, ?, ?, 'RECIPIENT_EMAIL_VERIFIED', 'success', NULL, ?)
                """,
                (share_id, file_id, recipient_email, now_iso),
            )
            updated_inv = conn.execute(
                "SELECT * FROM share_invitations WHERE id = ?",
                (share_id,),
            ).fetchone()
            new_grant = conn.execute(
                "SELECT * FROM recipient_access_grants WHERE id = ?",
                (grant_id,),
            ).fetchone()

        return _row_to_invitation(updated_inv), _row_to_grant(new_grant), raw_grant_token

    def resolve_recipient_grant(
        self,
        raw_grant_token: str,
        *,
        expected_share_id: str,
    ) -> RecipientAccessGrant | None:
        """Resolve an active recipient access grant scoped strictly to expected_share_id."""
        self.db.ensure_initialized()
        if not raw_grant_token:
            return None

        grant_hash = hash_opaque_token(raw_grant_token)
        now_ts = self.clock()
        now_iso = epoch_to_utc_iso(now_ts)

        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM recipient_access_grants WHERE grant_token_hash = ?",
                (grant_hash,),
            ).fetchone()
            if row is None or str(row["share_id"]) != expected_share_id:
                return None
            if row["revoked_at"] is not None:
                return None
            if now_ts >= utc_iso_to_epoch(str(row["expires_at"])):
                conn.execute(
                    "UPDATE recipient_access_grants SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                    (now_iso, row["id"]),
                )
                return None
        return _row_to_grant(row)

    def mark_grant_password_verified(
        self,
        *,
        grant_id: str,
        share_id: str,
        file_id: str,
        recipient_email: str,
        unlock_ttl_seconds: int,
    ) -> RecipientAccessGrant:
        """Record successful file-password verification with bounded short-lived unlock TTL."""
        self.db.ensure_initialized()
        now_ts = self.clock()
        now_iso = epoch_to_utc_iso(now_ts)

        with self.db.transaction() as conn:
            grant_row = conn.execute(
                "SELECT * FROM recipient_access_grants WHERE id = ? AND share_id = ?",
                (grant_id, share_id),
            ).fetchone()
            inv_row = conn.execute(
                "SELECT expires_at, revoked_at FROM share_invitations WHERE id = ?",
                (share_id,),
            ).fetchone()
            if (
                grant_row is None
                or inv_row is None
                or grant_row["revoked_at"] is not None
                or inv_row["revoked_at"] is not None
            ):
                raise InvitationUnavailableError()

            inv_exp = utc_iso_to_epoch(str(inv_row["expires_at"]))
            grant_exp = utc_iso_to_epoch(str(grant_row["expires_at"]))
            unlock_exp_ts = min(now_ts + float(unlock_ttl_seconds), inv_exp, grant_exp)
            if unlock_exp_ts <= now_ts:
                raise InvitationUnavailableError()

            unlock_exp_iso = epoch_to_utc_iso(unlock_exp_ts)
            conn.execute(
                """
                UPDATE recipient_access_grants
                SET password_verified_at = ?,
                    password_unlock_expires_at = ?
                WHERE id = ?
                """,
                (now_iso, unlock_exp_iso, grant_id),
            )
            conn.execute(
                """
                INSERT INTO access_events (
                    share_id, file_id, actor_email, event_type, outcome, reason_code, created_at
                ) VALUES (?, ?, ?, 'RECIPIENT_PASSWORD_VERIFIED', 'success', NULL, ?)
                """,
                (share_id, file_id, recipient_email, now_iso),
            )
            updated = conn.execute(
                "SELECT * FROM recipient_access_grants WHERE id = ?",
                (grant_id,),
            ).fetchone()
        return _row_to_grant(updated)

    def list_file_invitations(self, file_id: str, owner_id: str) -> list[ShareInvitation]:
        """List recipient invitations for a stored file strictly owned by owner_id."""
        self.db.ensure_initialized()
        with self.db.connection() as conn:
            file_row = conn.execute("SELECT owner_id FROM stored_files WHERE id = ?", (file_id,)).fetchone()
            if file_row is None:
                raise StoredObjectNotFoundError()
            if str(file_row["owner_id"]) != owner_id:
                raise OwnershipError()
            rows = conn.execute(
                """
                SELECT * FROM share_invitations
                WHERE file_id = ? AND owner_id = ?
                ORDER BY created_at DESC
                """,
                (file_id, owner_id),
            ).fetchall()
        return [_row_to_invitation(r) for r in rows]

    def list_access_events(self, share_id: str) -> list[AccessEvent]:
        """Fetch chronological sanitized audit events for a share invitation."""
        self.db.ensure_initialized()
        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM access_events WHERE share_id = ? ORDER BY id ASC",
                (share_id,),
            ).fetchall()
        return [_row_to_access_event(r) for r in rows]

    def _summarize_owner_file(
        self,
        conn: sqlite3.Connection,
        file_obj: StoredFile,
        now_ts: float,
    ) -> OwnerFileSummary:
        inv_rows = conn.execute(
            "SELECT * FROM share_invitations WHERE file_id = ? AND owner_id = ?",
            (file_obj.id, file_obj.owner_id),
        ).fetchall()
        invs = [_row_to_invitation(r) for r in inv_rows]

        active_count = 0
        verified_count = 0
        expired_count = 0
        revoked_count = 0
        failed_count = 0
        any_view = False
        any_download = False
        expiries: list[str] = []
        active_expiries: list[str] = []

        for inv in invs:
            eff = _effective_invitation_status(inv, file_obj.storage_status, now_ts)
            expiries.append(inv.expires_at)
            if inv.allow_view:
                any_view = True
            if inv.allow_download:
                any_download = True
            if eff == "revoked":
                revoked_count += 1
            elif eff == "expired":
                expired_count += 1
            elif eff == "delivery_failed":
                failed_count += 1
                active_expiries.append(inv.expires_at)
            else:
                active_count += 1
                active_expiries.append(inv.expires_at)
                if eff == "verified":
                    verified_count += 1

        outbox_rows = conn.execute(
            """
            SELECT o.share_id, o.status, o.transport_name
            FROM email_outbox o
            INNER JOIN (
                SELECT share_id, MAX(created_at) AS max_created
                FROM email_outbox
                WHERE share_id IN (SELECT id FROM share_invitations WHERE file_id = ?)
                GROUP BY share_id
            ) latest ON o.share_id = latest.share_id AND o.created_at = latest.max_created
            """,
            (file_obj.id,),
        ).fetchall()
        deliv_counts = {"delivered": 0, "dev_outbox": 0, "pending": 0, "failed": 0, "cancelled": 0}
        for row in outbox_rows:
            st = str(row["status"])
            tr = str(row["transport_name"] or "")
            if st == "delivered" and tr == "dev_outbox":
                deliv_counts["dev_outbox"] += 1
            elif st in deliv_counts:
                deliv_counts[st] += 1

        summary_parts = []
        if deliv_counts["delivered"]:
            summary_parts.append(f"{deliv_counts['delivered']} delivered")
        if deliv_counts["dev_outbox"]:
            summary_parts.append(f"{deliv_counts['dev_outbox']} dev-outbox")
        if deliv_counts["failed"]:
            summary_parts.append(f"{deliv_counts['failed']} failed")
        if deliv_counts["pending"]:
            summary_parts.append(f"{deliv_counts['pending']} pending")
        if deliv_counts["cancelled"] and not summary_parts:
            summary_parts.append(f"{deliv_counts['cancelled']} cancelled")
        delivery_summary = ", ".join(summary_parts) if summary_parts else "none"

        last_ev = conn.execute(
            """
            SELECT event_type, created_at FROM access_events
            WHERE file_id = ?
            ORDER BY id DESC LIMIT 1
            """,
            (file_obj.id,),
        ).fetchone()

        if file_obj.storage_status == "deleted":
            eff_state = "deleted"
        elif file_obj.storage_status == "deleting":
            eff_state = "deleting"
        elif active_count > 0:
            eff_state = "active"
        elif failed_count > 0:
            eff_state = "delivery_failed"
        elif invs and expired_count > 0 and revoked_count == 0:
            eff_state = "expired"
        elif invs and revoked_count == len(invs):
            eff_state = "revoked"
        elif invs and (expired_count + revoked_count) == len(invs):
            eff_state = "expired"
        else:
            eff_state = "active"

        target_expiries = active_expiries if active_expiries else expiries
        return OwnerFileSummary(
            file=file_obj,
            recipient_count=len(invs),
            active_recipient_count=active_count,
            verified_recipient_count=verified_count,
            expired_recipient_count=expired_count,
            revoked_recipient_count=revoked_count,
            delivery_failed_count=failed_count,
            delivery_summary=delivery_summary,
            any_view=any_view,
            any_download=any_download,
            earliest_expiry_at=min(target_expiries) if target_expiries else None,
            latest_expiry_at=max(target_expiries) if target_expiries else None,
            effective_state=eff_state,
            last_activity_at=str(last_ev["created_at"]) if last_ev is not None else None,
            last_event_type=str(last_ev["event_type"]) if last_ev is not None else None,
        )

    def list_owner_shared_files(
        self,
        *,
        owner_id: str,
        page: int,
        per_page: int,
    ) -> PaginatedResult:
        """Return strictly paginated owner files scoped strictly by owner_id."""
        self.db.ensure_initialized()
        now_ts = self.clock()
        offset = (page - 1) * per_page

        with self.db.connection() as conn:
            total = int(
                conn.execute(
                    "SELECT COUNT(*) FROM stored_files WHERE owner_id = ?",
                    (owner_id,),
                ).fetchone()[0]
            )
            rows = conn.execute(
                """
                SELECT * FROM stored_files
                WHERE owner_id = ?
                ORDER BY created_at DESC
                LIMIT ? OFFSET ?
                """,
                (owner_id, per_page, offset),
            ).fetchall()
            summaries = [
                self._summarize_owner_file(conn, _row_to_stored_file(r), now_ts)
                for r in rows
            ]

        total_pages = max(1, (total + per_page - 1) // per_page) if total > 0 else 1
        return PaginatedResult(
            items=summaries,
            page=page,
            per_page=per_page,
            total=total,
            total_pages=total_pages,
        )

    def list_owner_file_events(
        self,
        *,
        file_id: str,
        owner_id: str,
        page: int,
        per_page: int,
    ) -> PaginatedResult:
        """Return paginated sanitized audit events strictly verified against file ownership."""
        self.db.ensure_initialized()
        offset = (page - 1) * per_page
        with self.db.connection() as conn:
            file_row = conn.execute("SELECT owner_id FROM stored_files WHERE id = ?", (file_id,)).fetchone()
            if file_row is None:
                raise StoredObjectNotFoundError()
            if str(file_row["owner_id"]) != owner_id:
                raise OwnershipError()

            total = int(
                conn.execute(
                    "SELECT COUNT(*) FROM access_events WHERE file_id = ?",
                    (file_id,),
                ).fetchone()[0]
            )
            rows = conn.execute(
                """
                SELECT * FROM access_events
                WHERE file_id = ?
                ORDER BY id DESC
                LIMIT ? OFFSET ?
                """,
                (file_id, per_page, offset),
            ).fetchall()

        total_pages = max(1, (total + per_page - 1) // per_page) if total > 0 else 1
        return PaginatedResult(
            items=[_row_to_access_event(r) for r in rows],
            page=page,
            per_page=per_page,
            total=total,
            total_pages=total_pages,
        )

    def get_owner_file_detail(
        self,
        *,
        file_id: str,
        owner_id: str,
        recipients_page: int = 1,
        recipients_per_page: int = 20,
        events_page: int = 1,
        events_per_page: int = 20,
    ) -> tuple[OwnerFileSummary, PaginatedResult, PaginatedResult]:
        """Load complete owner-only summary, paginated recipient details, and paginated audit events."""
        self.db.ensure_initialized()
        now_ts = self.clock()
        now_iso = epoch_to_utc_iso(now_ts)
        r_offset = (recipients_page - 1) * recipients_per_page

        with self.db.connection() as conn:
            file_row = conn.execute("SELECT * FROM stored_files WHERE id = ?", (file_id,)).fetchone()
            if file_row is None:
                raise StoredObjectNotFoundError()
            if str(file_row["owner_id"]) != owner_id:
                raise OwnershipError()

            file_obj = _row_to_stored_file(file_row)
            summary = self._summarize_owner_file(conn, file_obj, now_ts)

            r_total = int(
                conn.execute(
                    "SELECT COUNT(*) FROM share_invitations WHERE file_id = ? AND owner_id = ?",
                    (file_id, owner_id),
                ).fetchone()[0]
            )
            inv_rows = conn.execute(
                """
                SELECT * FROM share_invitations
                WHERE file_id = ? AND owner_id = ?
                ORDER BY created_at DESC
                LIMIT ? OFFSET ?
                """,
                (file_id, owner_id, recipients_per_page, r_offset),
            ).fetchall()

            recipient_details: list[OwnerRecipientDetail] = []
            for row in inv_rows:
                inv = _row_to_invitation(row)
                eff_status = _effective_invitation_status(inv, file_obj.storage_status, now_ts)
                outbox_row = conn.execute(
                    """
                    SELECT status, transport_name, attempts, last_error
                    FROM email_outbox
                    WHERE share_id = ?
                    ORDER BY created_at DESC LIMIT 1
                    """,
                    (inv.id,),
                ).fetchone()
                grant_row = conn.execute(
                    """
                    SELECT password_unlock_expires_at
                    FROM recipient_access_grants
                    WHERE share_id = ? AND revoked_at IS NULL AND expires_at > ?
                    ORDER BY created_at DESC LIMIT 1
                    """,
                    (inv.id, now_iso),
                ).fetchone()
                last_access_row = conn.execute(
                    """
                    SELECT created_at FROM access_events
                    WHERE share_id = ? AND outcome = 'success'
                      AND event_type IN ('VIEW_GRANTED', 'DOWNLOAD_INITIATED', 'RECIPIENT_PASSWORD_VERIFIED', 'RECIPIENT_EMAIL_VERIFIED')
                    ORDER BY id DESC LIMIT 1
                    """,
                    (inv.id,),
                ).fetchone()

                has_grant = grant_row is not None and eff_status not in {"revoked", "expired"}
                has_unlock = (
                    has_grant
                    and grant_row["password_unlock_expires_at"] is not None
                    and now_ts < utc_iso_to_epoch(str(grant_row["password_unlock_expires_at"]))
                )
                deliv_status = str(outbox_row["status"]) if outbox_row is not None else "unknown"
                deliv_transport = (
                    str(outbox_row["transport_name"])
                    if outbox_row is not None and outbox_row["transport_name"] is not None
                    else None
                )
                if deliv_status == "delivered" and deliv_transport == "dev_outbox":
                    deliv_status = "dev_outbox"

                recipient_details.append(
                    OwnerRecipientDetail(
                        invitation=inv,
                        effective_status=eff_status,
                        delivery_status=deliv_status,
                        delivery_transport=deliv_transport,
                        delivery_attempts=int(outbox_row["attempts"]) if outbox_row is not None else 0,
                        delivery_error=(
                            str(outbox_row["last_error"])
                            if outbox_row is not None and outbox_row["last_error"] is not None
                            else None
                        ),
                        has_active_grant=has_grant,
                        has_password_unlock=has_unlock,
                        last_access_at=(
                            str(last_access_row["created_at"]) if last_access_row is not None else None
                        ),
                    )
                )

        r_pages = max(1, (r_total + recipients_per_page - 1) // recipients_per_page) if r_total > 0 else 1
        recipients_page_obj = PaginatedResult(
            items=recipient_details,
            page=recipients_page,
            per_page=recipients_per_page,
            total=r_total,
            total_pages=r_pages,
        )
        events_page_obj = self.list_owner_file_events(
            file_id=file_id,
            owner_id=owner_id,
            page=events_page,
            per_page=events_per_page,
        )
        return summary, recipients_page_obj, events_page_obj

    def extend_invitation_expiry(
        self,
        *,
        file_id: str,
        invitation_id: str,
        owner_id: str,
        owner_email: str,
        new_expires_at: str,
        max_expiry_days: int,
    ) -> ShareInvitation:
        """Extend an active non-revoked, non-expired invitation within the max expiry limit."""
        self.db.ensure_initialized()
        now_ts = self.clock()
        now_iso = epoch_to_utc_iso(now_ts)
        new_exp_ts = utc_iso_to_epoch(new_expires_at)
        max_allowed_ts = now_ts + float(max_expiry_days) * 86400.0
        if new_exp_ts > max_allowed_ts + 1.0:
            raise SharingValidationError(f"Expiration cannot exceed {max_expiry_days} days from now.")

        with self.db.transaction() as conn:
            file_row = conn.execute("SELECT * FROM stored_files WHERE id = ?", (file_id,)).fetchone()
            if file_row is None:
                raise StoredObjectNotFoundError()
            if str(file_row["owner_id"]) != owner_id:
                raise OwnershipError()
            if str(file_row["storage_status"]) != "active" or file_row["deleted_at"] is not None:
                raise InvalidShareStateError(
                    "Cannot extend invitation expiry because the shared file is no longer active."
                )

            inv_row = conn.execute(
                "SELECT * FROM share_invitations WHERE id = ? AND file_id = ?",
                (invitation_id, file_id),
            ).fetchone()
            if inv_row is None:
                raise InvitationUnavailableError("Invitation record not found.")
            if str(inv_row["owner_id"]) != owner_id:
                raise OwnershipError()

            if inv_row["revoked_at"] is not None or str(inv_row["invitation_status"]) == "revoked":
                raise InvalidShareStateError("Revoked invitations cannot be extended.")

            current_exp_ts = utc_iso_to_epoch(str(inv_row["expires_at"]))
            if str(inv_row["invitation_status"]) == "expired" or now_ts >= current_exp_ts:
                raise InvalidShareStateError(
                    "Expired invitations cannot be revived; invite the recipient again."
                )
            if new_exp_ts <= current_exp_ts:
                raise SharingValidationError(
                    "New expiration must be later than the current invitation expiration."
                )

            conn.execute(
                """
                UPDATE share_invitations
                SET expires_at = ?, updated_at = ?
                WHERE id = ?
                """,
                (new_expires_at, now_iso, invitation_id),
            )
            conn.execute(
                """
                INSERT INTO access_events (
                    share_id, file_id, actor_email, event_type, outcome, reason_code, created_at
                ) VALUES (?, ?, ?, 'EXPIRY_EXTENDED', 'success', ?, ?)
                """,
                (invitation_id, file_id, owner_email, f"UNTIL_{new_expires_at[:10]}", now_iso),
            )
            updated = conn.execute(
                "SELECT * FROM share_invitations WHERE id = ?",
                (invitation_id,),
            ).fetchone()
        return _row_to_invitation(updated)

    def prepare_shared_file_deletion(
        self,
        *,
        file_id: str,
        owner_id: str,
    ) -> tuple[StoredFile, bool]:
        """
        Phase 1 of safe deletion: verify ownership, mark file 'deleting' (unless already deleted),
        and immediately revoke all associated invitations, grants, unlock windows, challenges, and outbox rows.
        """
        self.db.ensure_initialized()
        now_iso = epoch_to_utc_iso(self.clock())

        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM stored_files WHERE id = ?", (file_id,)).fetchone()
            if row is None:
                raise StoredObjectNotFoundError()
            if str(row["owner_id"]) != owner_id:
                raise OwnershipError()

            # Always invalidate any lingering invitations/grants/unlocks regardless of prior status.
            conn.execute(
                """
                UPDATE share_invitations
                SET revoked_at = COALESCE(revoked_at, ?),
                    invitation_status = 'revoked',
                    updated_at = ?
                WHERE file_id = ? AND (revoked_at IS NULL OR invitation_status != 'revoked')
                """,
                (now_iso, now_iso, file_id),
            )
            conn.execute(
                """
                UPDATE recipient_access_grants
                SET revoked_at = COALESCE(revoked_at, ?),
                    password_unlock_expires_at = NULL
                WHERE file_id = ? AND (revoked_at IS NULL OR password_unlock_expires_at IS NOT NULL)
                """,
                (now_iso, file_id),
            )
            conn.execute(
                """
                UPDATE email_verification_challenges
                SET invalidated_reason = 'file_deleted'
                WHERE share_id IN (SELECT id FROM share_invitations WHERE file_id = ?)
                  AND consumed_at IS NULL
                  AND invalidated_reason IS NULL
                """,
                (file_id,),
            )
            conn.execute(
                """
                UPDATE email_outbox
                SET status = 'cancelled',
                    last_error = COALESCE(last_error, 'Shared file deleted'),
                    next_retry_at = NULL,
                    updated_at = ?
                WHERE share_id IN (SELECT id FROM share_invitations WHERE file_id = ?)
                  AND status IN ('pending', 'failed')
                """,
                (now_iso, file_id),
            )

            was_deleted = str(row["storage_status"]) == "deleted"
            if was_deleted:
                return _row_to_stored_file(row), True

            conn.execute(
                """
                UPDATE stored_files
                SET storage_status = 'deleting', updated_at = ?
                WHERE id = ? AND owner_id = ?
                """,
                (now_iso, file_id, owner_id),
            )
            updated = conn.execute("SELECT * FROM stored_files WHERE id = ?", (file_id,)).fetchone()
            return _row_to_stored_file(updated), False

    def finalize_shared_file_deletion(
        self,
        *,
        file_id: str,
        owner_id: str,
        actor_email: str,
    ) -> StoredFile:
        """Phase 2 of safe deletion: finalize 'deleted' state and log SHARED_FILE_DELETED audit event."""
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
            conn.execute(
                """
                INSERT INTO access_events (
                    share_id, file_id, actor_email, event_type, outcome, reason_code, created_at
                ) VALUES (NULL, ?, ?, 'SHARED_FILE_DELETED', 'success', NULL, ?)
                """,
                (file_id, actor_email, now_iso),
            )
            updated = conn.execute("SELECT * FROM stored_files WHERE id = ?", (file_id,)).fetchone()
        return _row_to_stored_file(updated)

    def list_recipient_invitations(
        self,
        *,
        recipient_email: str,
        page: int,
        per_page: int,
    ) -> PaginatedResult:
        """
        Return strictly recipient-isolated paginated invitations matching recipient_email.
        Suppresses sender identity and file size until the invitation is verified and active.
        """
        self.db.ensure_initialized()
        now_ts = self.clock()
        now_iso = epoch_to_utc_iso(now_ts)
        offset = (page - 1) * per_page

        with self.db.connection() as conn:
            total = int(
                conn.execute(
                    "SELECT COUNT(*) FROM share_invitations WHERE recipient_email = ?",
                    (recipient_email,),
                ).fetchone()[0]
            )
            rows = conn.execute(
                """
                SELECT si.*, sf.original_filename, sf.original_file_size, sf.storage_status,
                       u.email AS owner_email
                FROM share_invitations si
                INNER JOIN stored_files sf ON sf.id = si.file_id
                INNER JOIN users u ON u.id = si.owner_id
                WHERE si.recipient_email = ?
                ORDER BY si.created_at DESC
                LIMIT ? OFFSET ?
                """,
                (recipient_email, per_page, offset),
            ).fetchall()

            items: list[RecipientInvitationItem] = []
            for row in rows:
                inv = _row_to_invitation(row)
                file_status = str(row["storage_status"])
                eff_status = _effective_invitation_status(inv, file_status, now_ts)
                grant_row = conn.execute(
                    """
                    SELECT password_unlock_expires_at
                    FROM recipient_access_grants
                    WHERE share_id = ? AND recipient_email = ? AND revoked_at IS NULL AND expires_at > ?
                    ORDER BY created_at DESC LIMIT 1
                    """,
                    (inv.id, recipient_email, now_iso),
                ).fetchone()
                last_access = conn.execute(
                    """
                    SELECT created_at FROM access_events
                    WHERE share_id = ? AND outcome = 'success'
                      AND event_type IN ('VIEW_GRANTED', 'DOWNLOAD_INITIATED', 'RECIPIENT_EMAIL_VERIFIED')
                    ORDER BY id DESC LIMIT 1
                    """,
                    (inv.id,),
                ).fetchone()

                is_active_inv = eff_status in {"pending", "verified"} and file_status == "active"
                can_disclose = (
                    is_active_inv
                    and inv.verified_at is not None
                    and eff_status == "verified"
                )
                unlocked = (
                    can_disclose
                    and grant_row is not None
                    and grant_row["password_unlock_expires_at"] is not None
                    and now_ts < utc_iso_to_epoch(str(grant_row["password_unlock_expires_at"]))
                )

                if not is_active_inv:
                    ver_status = "unavailable" if file_status != "active" else eff_status
                elif unlocked:
                    ver_status = "password_unlocked"
                elif can_disclose:
                    ver_status = "verified"
                else:
                    ver_status = "pending_confirmation"

                items.append(
                    RecipientInvitationItem(
                        invitation=inv,
                        effective_status=eff_status,
                        original_filename=str(row["original_filename"]),
                        file_storage_status=file_status,
                        original_file_size=int(row["original_file_size"]) if can_disclose else None,
                        sender_email=str(row["owner_email"]) if can_disclose else None,
                        verification_status=ver_status,
                        last_access_at=str(last_access["created_at"]) if last_access is not None else None,
                    )
                )

        total_pages = max(1, (total + per_page - 1) // per_page) if total > 0 else 1
        return PaginatedResult(
            items=items,
            page=page,
            per_page=per_page,
            total=total,
            total_pages=total_pages,
        )

