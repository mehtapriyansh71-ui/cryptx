"""Validation helpers, UTC time formatting, and typed errors for CryptX Secure Share."""

from __future__ import annotations

from datetime import datetime, timezone
import re
import time
import unicodedata
from typing import Iterable
from urllib.parse import urlparse

from crypto.validators import CryptXError, sanitize_filename


EMAIL_LOCAL_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$")
EMAIL_DOMAIN_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
EMAIL_TLD_RE = re.compile(r"^[A-Za-z]{2,63}$")
MAX_EMAIL_CHARS = 254
MAX_LOCAL_PART_CHARS = 64
MAX_TOKEN_INPUT_CHARS = 256
MAX_CODE_INPUT_CHARS = 32


class SharingValidationError(CryptXError):
    """Raised when identity or sharing input fails validation."""

    code = "VALIDATION_ERROR"
    status_code = 400
    default_message = "Invalid request input."


class AuthenticationRequiredError(CryptXError):
    """Raised when an operation requires a verified authenticated session."""

    code = "AUTHENTICATION_REQUIRED"
    status_code = 401
    default_message = "Authentication is required to perform this action."


class CsrfValidationError(CryptXError):
    """Raised when a state-changing request lacks a valid CSRF token."""

    code = "CSRF_INVALID"
    status_code = 403
    default_message = "Security validation failed. Refresh the page and try again."


class RateLimitExceededError(CryptXError):
    """Raised when persistent rate limits are exceeded."""

    code = "RATE_LIMIT_EXCEEDED"
    status_code = 429
    default_message = "Too many verification requests. Please wait before trying again."


class ChallengeError(CryptXError):
    """Raised when an email verification challenge fails or expires."""

    code = "VERIFICATION_FAILED"
    status_code = 400
    default_message = "Invalid or expired verification credentials."


class MailConfigurationError(CryptXError):
    """Raised when email delivery is required but SMTP is not configured."""

    code = "MAIL_NOT_CONFIGURED"
    status_code = 503
    default_message = (
        "Email delivery is not configured on this server. "
        "Configure SMTP settings before sending verification emails."
    )


class MailDeliveryError(CryptXError):
    """Raised when the configured email transport fails to deliver a message."""

    code = "EMAIL_DELIVERY_FAILED"
    status_code = 503
    default_message = "Unable to deliver verification email at this time. Please try again later."


class StorageError(CryptXError):
    """Raised when private encrypted storage encounters a filesystem or integrity failure."""

    code = "STORAGE_ERROR"
    status_code = 500
    default_message = "Unable to process encrypted storage operation safely."


class StorageConfigurationError(CryptXError):
    """Raised when private encrypted storage root configuration is unsafe or invalid."""

    code = "STORAGE_CONFIGURATION_ERROR"
    status_code = 500
    default_message = "Private encrypted storage path configuration is invalid."


class InvalidStorageKeyError(CryptXError):
    """Raised when a storage object identifier fails strict opaque key validation."""

    code = "INVALID_STORAGE_KEY"
    status_code = 400
    default_message = "Invalid storage object identifier."


class StoredObjectNotFoundError(CryptXError):
    """Raised when a requested encrypted storage object or metadata record does not exist."""

    code = "STORED_FILE_NOT_FOUND"
    status_code = 404
    default_message = "Requested encrypted file record was not found."


class OwnershipError(CryptXError):
    """Raised when a user attempts to access or modify a stored file they do not own."""

    code = "FORBIDDEN"
    status_code = 403
    default_message = "You do not have permission to access this stored file."


class DuplicateInvitationError(CryptXError):
    """Raised when duplicate or conflicting recipient invitations are submitted."""

    code = "DUPLICATE_INVITATION"
    status_code = 409
    default_message = "An active invitation already exists for one or more recipients."


class InvitationUnavailableError(CryptXError):
    """Raised when an invitation token/link is unknown, expired, revoked, or inactive."""

    code = "INVITATION_UNAVAILABLE"
    status_code = 404
    default_message = "This invitation link is unavailable, expired, or has been revoked."


class AccessDeniedError(CryptXError):
    """Raised when recipient authorization, permission, or email match checks fail."""

    code = "ACCESS_DENIED"
    status_code = 403
    default_message = "Access denied for this invitation."


class PasswordVerificationRequiredError(CryptXError):
    """Raised when password verification is required or expired for this share grant."""

    code = "PASSWORD_VERIFICATION_REQUIRED"
    status_code = 403
    default_message = "Verify the original file password to unlock access."


class InlinePreviewUnsupportedError(CryptXError):
    """Raised when inline rendering is requested for a non-PDF or invalid-signature file."""

    code = "INLINE_PREVIEW_UNSUPPORTED"
    status_code = 415
    default_message = "Inline browser viewing is supported only for verified PDF documents."


class InvalidShareStateError(CryptXError):
    """Raised when a mutation targets a revoked, expired, or deleted share/file state."""

    code = "INVALID_INVITATION_STATE"
    status_code = 409
    default_message = "This invitation or shared file is in a state that no longer permits that action."


def contains_control_chars(value: str) -> bool:
    """Return True if value contains ASCII/Unicode control or formatting chars or line breaks."""
    for ch in value:
        if ch in {"\r", "\n", "\x00"} or unicodedata.category(ch) in {"Cc", "Cf"}:
            return True
    return False


def assert_no_header_injection(value: str, field_name: str = "header value") -> str:
    """Reject CR, LF, NUL, and control characters to block email/HTTP header injection."""
    if not isinstance(value, str) or contains_control_chars(value):
        raise SharingValidationError(f"Invalid characters detected in {field_name}.")
    return value


def normalize_email(raw_email: str | None) -> str:
    """Validate and canonically normalize an email address to lowercase ASCII domain/local."""
    if not isinstance(raw_email, str):
        raise SharingValidationError("Please enter a valid email address.")
    if contains_control_chars(raw_email):
        raise SharingValidationError("Email address contains invalid control characters.")

    candidate = raw_email.strip()
    if not candidate or len(candidate) > MAX_EMAIL_CHARS:
        raise SharingValidationError("Please enter a valid email address.")
    if any(ch.isspace() for ch in candidate):
        raise SharingValidationError("Email address must not contain spaces.")
    if candidate.count("@") != 1:
        raise SharingValidationError("Please enter a valid email address.")

    local_part, domain_part = candidate.split("@", 1)
    if not local_part or len(local_part) > MAX_LOCAL_PART_CHARS or not domain_part:
        raise SharingValidationError("Please enter a valid email address.")
    if not EMAIL_LOCAL_RE.match(local_part):
        raise SharingValidationError("Please enter a valid email address.")

    labels = domain_part.split(".")
    if len(labels) < 2:
        raise SharingValidationError("Please enter a valid email address.")
    if not all(EMAIL_DOMAIN_LABEL_RE.match(label) for label in labels):
        raise SharingValidationError("Please enter a valid email address.")
    if not EMAIL_TLD_RE.match(labels[-1]):
        raise SharingValidationError("Please enter a valid email address.")

    return f"{local_part.lower()}@{domain_part.lower()}"


def validate_opaque_token_input(raw_token: str | None) -> str:
    """Validate bounded shape of an incoming verification or session token."""
    if not isinstance(raw_token, str):
        raise ChallengeError()
    token = raw_token.strip()
    if not token or len(token) > MAX_TOKEN_INPUT_CHARS or contains_control_chars(token):
        raise ChallengeError()
    return token


def normalize_verification_code(raw_code: str | None) -> str:
    """Normalize and bound-check an incoming one-time verification code."""
    if not isinstance(raw_code, str):
        raise ChallengeError()
    cleaned = raw_code.strip().replace("-", "").replace(" ", "").upper()
    if (
        not cleaned
        or len(cleaned) > MAX_CODE_INPUT_CHARS
        or contains_control_chars(cleaned)
        or not cleaned.isalnum()
    ):
        raise ChallengeError()
    return cleaned


def validate_public_base_url(url: str) -> str:
    """Validate and normalize the configured public base URL."""
    if not isinstance(url, str) or contains_control_chars(url):
        raise SharingValidationError("Invalid CRYPTX_PUBLIC_BASE_URL configuration.")
    cleaned = url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise SharingValidationError("CRYPTX_PUBLIC_BASE_URL must be an http or https URL.")
    return cleaned


def now_epoch() -> float:
    """Return the current UTC Unix epoch in seconds."""
    return time.time()


def epoch_to_utc_iso(epoch: float) -> str:
    """Convert a UTC epoch timestamp to fixed-width lexicographically sortable UTC ISO-8601."""
    dt = datetime.fromtimestamp(epoch, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def utc_iso_to_epoch(timestamp_str: str) -> float:
    """Parse a fixed-width UTC ISO-8601 string back to UTC Unix epoch seconds."""
    dt = datetime.strptime(timestamp_str, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    return dt.timestamp()


def utc_now_iso(clock=now_epoch) -> str:
    """Return current UTC time formatted cleanly using the provided clock."""
    return epoch_to_utc_iso(clock())


def normalize_boolean_flag(value: object, *, field_name: str, default: bool = False) -> bool:
    """Strictly parse boolean inputs from JSON or HTML form payloads."""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in {0, 1}:
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"1", "true", "yes", "on"}:
            return True
        if lowered in {"0", "false", "no", "off", ""}:
            return False
    raise SharingValidationError(f"Invalid boolean value for {field_name}.")


def parse_recipient_emails(
    raw_recipients: str | Iterable[str] | None,
    *,
    max_recipients: int = 20,
) -> list[str]:
    """Parse, normalize, validate, and reject duplicate recipient addresses."""
    if raw_recipients is None:
        raise SharingValidationError("Enter at least one recipient email address.")

    raw_items: list[str] = []
    if isinstance(raw_recipients, str):
        if contains_control_chars(raw_recipients.replace("\r\n", "\n").replace("\n", ",")):
            raise SharingValidationError("Recipient input contains invalid control characters.")
        normalized_sep = raw_recipients.replace("\r\n", "\n").replace(";", ",").replace("\n", ",")
        for part in normalized_sep.split(","):
            trimmed = part.strip()
            if trimmed:
                raw_items.append(trimmed)
    else:
        for entry in raw_recipients:
            if not isinstance(entry, str):
                raise SharingValidationError("Recipient email list must contain text addresses.")
            trimmed = entry.strip()
            if trimmed:
                raw_items.append(trimmed)

    if not raw_items:
        raise SharingValidationError("Enter at least one recipient email address.")
    if len(raw_items) > max_recipients:
        raise SharingValidationError(f"A maximum of {max_recipients} recipients can be invited per request.")

    normalized_list: list[str] = []
    seen: set[str] = set()
    for candidate in raw_items:
        norm = normalize_email(candidate)
        if norm in seen:
            raise DuplicateInvitationError(
                f"Duplicate recipient email detected: {norm}. Provide each address only once."
            )
        seen.add(norm)
        normalized_list.append(norm)
    return normalized_list


def resolve_expiry_timestamp(
    expiry_option: str | None,
    *,
    custom_expires_at: str | None = None,
    max_expiry_days: int = 90,
    clock=now_epoch,
) -> str:
    """Resolve and validate invitation expiration timestamp bounded by max_expiry_days."""
    now_ts = float(clock())
    max_ts = now_ts + float(max_expiry_days) * 86400.0
    preset_days = {"1d": 1, "7d": 7, "30d": 30}

    opt = (expiry_option or "7d").strip().lower()
    if opt in preset_days:
        days = preset_days[opt]
        if days > max_expiry_days:
            raise SharingValidationError(f"Expiration exceeds maximum allowed {max_expiry_days} days.")
        return epoch_to_utc_iso(now_ts + float(days) * 86400.0)

    if opt == "custom":
        if not isinstance(custom_expires_at, str) or not custom_expires_at.strip() or contains_control_chars(custom_expires_at):
            raise SharingValidationError("Provide a valid UTC or timezone-aware custom expiration date.")
        raw_dt = custom_expires_at.strip()
        try:
            if raw_dt.endswith("Z"):
                raw_dt = raw_dt[:-1] + "+00:00"
            parsed = datetime.fromisoformat(raw_dt)
        except ValueError as exc:
            raise SharingValidationError("Invalid custom expiration date format.") from exc
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        target_ts = parsed.astimezone(timezone.utc).timestamp()
        if target_ts <= now_ts + 60.0:
            raise SharingValidationError("Expiration must be at least 1 minute in the future.")
        if target_ts > max_ts:
            raise SharingValidationError(f"Custom expiration cannot exceed {max_expiry_days} days from now.")
        return epoch_to_utc_iso(target_ts)

    raise SharingValidationError("Unsupported expiration option. Choose 1d, 7d, 30d, or custom.")


def is_pdf_filename(filename: str | None) -> bool:
    """Return True only when the sanitized filename carries a .pdf extension."""
    if not isinstance(filename, str) or not filename.strip():
        return False
    safe_name = sanitize_filename(filename)
    return safe_name.lower().endswith(".pdf")


def has_pdf_signature(content: bytes) -> bool:
    """Return True only when decrypted content begins with the %PDF- header signature."""
    return isinstance(content, (bytes, bytearray)) and bytes(content).startswith(b"%PDF-")


def parse_pagination_params(
    raw_page: str | int | None,
    raw_per_page: str | int | None,
    *,
    default_per_page: int = 10,
    max_per_page: int = 50,
) -> tuple[int, int]:
    """Validate and bound pagination parameters strictly to prevent unbounded queries."""
    if raw_page is None or (isinstance(raw_page, str) and not raw_page.strip()):
        page = 1
    else:
        try:
            page = int(raw_page)
        except (TypeError, ValueError) as exc:
            raise SharingValidationError("Page number must be a positive integer.") from exc
    if page < 1:
        raise SharingValidationError("Page number must be at least 1.")

    if raw_per_page is None or (isinstance(raw_per_page, str) and not raw_per_page.strip()):
        per_page = default_per_page
    else:
        try:
            per_page = int(raw_per_page)
        except (TypeError, ValueError) as exc:
            raise SharingValidationError("Items per page must be a positive integer.") from exc
    if per_page < 1:
        raise SharingValidationError("Items per page must be at least 1.")
    per_page = min(per_page, max_per_page)
    return page, per_page
