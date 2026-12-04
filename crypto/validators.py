"""Input validation, filename sanitization, and safe error types for CryptX."""

from __future__ import annotations

import re
import unicodedata

MAX_PLAINTEXT_BYTES = 20 * 1024 * 1024  # 20 MiB
MAX_HEADER_BYTES = 16 * 1024  # 16 KiB
MIN_ENCRYPT_PASSWORD_CHARS = 12
MAX_PASSWORD_BYTES = 1024
MAX_FILENAME_BYTES = 150

DECRYPTION_FAILED_MESSAGE = (
    "Unable to decrypt this file. The password may be incorrect or the file may have been modified."
)

_WINDOWS_RESERVED_STEMS = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

_UNSAFE_FILENAME_CHARS_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f\x7f;\']')
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_MEDIA_TYPE_RE = re.compile(r"^[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+$")


class CryptXError(Exception):
    """Base error for safe, structured CryptX failure responses."""

    code = "INTERNAL_ERROR"
    status_code = 500
    default_message = "An internal error occurred while processing the request."

    def __init__(self, message: str | None = None) -> None:
        self.user_message = message or self.default_message
        super().__init__(self.user_message)


class InvalidPasswordError(CryptXError):
    """Raised when a supplied password fails validation rules."""

    code = "INVALID_PASSWORD"
    status_code = 400
    default_message = "Invalid password."


class FileTooLargeError(CryptXError):
    """Raised when plaintext or package data exceeds the 20 MiB limit."""

    code = "FILE_TOO_LARGE"
    status_code = 413
    default_message = "File exceeds the maximum allowed size of 20 MiB."


class InvalidPackageError(CryptXError):
    """Raised when a .cryptx package fails structural or metadata checks."""

    code = "INVALID_PACKAGE"
    status_code = 400
    default_message = "Invalid or malformed .cryptx package."


class UnsupportedVersionError(CryptXError):
    """Raised when a .cryptx package declares an unsupported format version."""

    code = "UNSUPPORTED_VERSION"
    status_code = 400
    default_message = "Unsupported .cryptx format version."


class UnsupportedParametersError(CryptXError):
    """Raised when a .cryptx package uses unsupported cipher or KDF settings."""

    code = "UNSUPPORTED_PARAMETERS"
    status_code = 400
    default_message = "Unsupported cryptographic parameters in .cryptx package."


class DecryptionFailedError(CryptXError):
    """Raised on authentication tag failure without distinguishing failure cause."""

    code = "DECRYPTION_FAILED"
    status_code = 400
    default_message = DECRYPTION_FAILED_MESSAGE


def _decode_and_check_password(
    password: str | bytes,
    *,
    min_chars: int,
    max_bytes: int = MAX_PASSWORD_BYTES,
) -> bytes:
    """Validate password encoding and bounds without modifying or normalizing it."""
    if isinstance(password, str):
        text = password
        try:
            raw = password.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise InvalidPasswordError("Password contains invalid Unicode characters.") from exc
    elif isinstance(password, (bytes, bytearray)):
        raw = bytes(password)
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise InvalidPasswordError("Password must be valid UTF-8.") from exc
    else:
        raise InvalidPasswordError("Password must be provided as text or UTF-8 bytes.")

    if len(raw) == 0:
        raise InvalidPasswordError("Password must not be empty.")
    if len(raw) > max_bytes:
        raise InvalidPasswordError(
            f"Password must not exceed {max_bytes} UTF-8 bytes."
        )
    if min_chars > 0 and len(text) < min_chars:
        raise InvalidPasswordError(
            f"Password must be at least {min_chars} characters long."
        )
    return raw


def validate_encryption_password(
    password: str | bytes,
    *,
    min_chars: int = MIN_ENCRYPT_PASSWORD_CHARS,
    max_bytes: int = MAX_PASSWORD_BYTES,
) -> bytes:
    """Validate and encode a password for encryption per PRD FR-03."""
    return _decode_and_check_password(password, min_chars=min_chars, max_bytes=max_bytes)


def validate_decryption_password(
    password: str | bytes,
    *,
    max_bytes: int = MAX_PASSWORD_BYTES,
) -> bytes:
    """Validate and encode a password for decryption without modifying it."""
    return _decode_and_check_password(password, min_chars=0, max_bytes=max_bytes)


def validate_plaintext_bytes(plaintext: bytes | bytearray) -> bytes:
    """Validate plaintext buffer type and 20 MiB upper size limit."""
    if not isinstance(plaintext, (bytes, bytearray)):
        raise InvalidPackageError("Plaintext data must be bytes.")
    raw = bytes(plaintext)
    if len(raw) > MAX_PLAINTEXT_BYTES:
        raise FileTooLargeError("Input file exceeds the maximum allowed size of 20 MiB.")
    return raw


def sanitize_filename(filename: str | None, fallback: str = "file") -> str:
    """Extract a safe basename free of traversal, control chars, and reserved names."""
    if not isinstance(filename, str):
        return fallback

    # Split across both POSIX and Windows separators regardless of host platform.
    candidate = filename.replace("\\", "/").split("/")[-1]
    candidate = _DRIVE_PREFIX_RE.sub("", candidate)

    # Remove Unicode control/format characters (including bidirectional overrides and NUL).
    cleaned_chars = [
        ch
        for ch in candidate
        if unicodedata.category(ch) not in {"Cc", "Cf"}
    ]
    candidate = "".join(cleaned_chars)
    candidate = _UNSAFE_FILENAME_CHARS_RE.sub("_", candidate)
    candidate = candidate.strip(" .")

    if not candidate or candidate in {".", ".."}:
        return fallback

    stem, dot, ext = candidate.partition(".")
    if stem.upper() in _WINDOWS_RESERVED_STEMS:
        candidate = f"_{stem}{dot}{ext}" if dot else f"_{stem}"

    # Truncate cleanly on UTF-8 byte boundary while preserving extension when possible.
    encoded = candidate.encode("utf-8")
    if len(encoded) > MAX_FILENAME_BYTES:
        if "." in candidate:
            base, ext_part = candidate.rsplit(".", 1)
            ext_suffix = f".{ext_part}"
            ext_bytes = ext_suffix.encode("utf-8")
            if len(ext_bytes) < MAX_FILENAME_BYTES - 1:
                budget = MAX_FILENAME_BYTES - len(ext_bytes)
                trimmed_base = base.encode("utf-8")[:budget].decode("utf-8", errors="ignore").rstrip(" .")
                candidate = f"{trimmed_base or fallback}{ext_suffix}"
            else:
                candidate = encoded[:MAX_FILENAME_BYTES].decode("utf-8", errors="ignore").rstrip(" .")
        else:
            candidate = encoded[:MAX_FILENAME_BYTES].decode("utf-8", errors="ignore").rstrip(" .")

    return candidate or fallback


def encrypted_download_filename(original_filename: str | None) -> str:
    """Return the safe .cryptx attachment filename for an uploaded input filename."""
    return f"{sanitize_filename(original_filename)}.cryptx"


def sanitize_media_type(media_type: str | None) -> str | None:
    """Sanitize optional untrusted MIME type metadata for informational storage."""
    if media_type is None:
        return None
    if not isinstance(media_type, str):
        raise InvalidPackageError("Media type metadata must be a string.")
    cleaned = media_type.split(";", 1)[0].strip()
    if not cleaned or len(cleaned) > 128 or not _MEDIA_TYPE_RE.fullmatch(cleaned):
        return None
    return cleaned
