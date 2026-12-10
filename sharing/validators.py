"""Validation helpers, UTC time formatting, and typed errors for CryptX Secure Share."""

from __future__ import annotations

from datetime import datetime, timezone
import re
import time
import unicodedata
from urllib.parse import urlparse

from crypto.validators import CryptXError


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
