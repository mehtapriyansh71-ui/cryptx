"""Authenticated decryption service for .cryptx v1 packages."""

from __future__ import annotations

from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto.file_format import parse_package
from crypto.key_derivation import APPROVED_KDF_PROFILE, derive_key
from crypto.validators import (
    DecryptionFailedError,
    InvalidPackageError,
    sanitize_filename,
    validate_decryption_password,
)


@dataclass(frozen=True, slots=True)
class DecryptionResult:
    """Authenticated decrypted output and sanitized file metadata."""

    plaintext: bytes
    filename: str
    original_size: int
    media_type: str | None


def decrypt_package(
    package_bytes: bytes | bytearray,
    password_bytes: bytes | str,
) -> DecryptionResult:
    """Verify structure, authenticate AAD + ciphertext, and return plaintext."""
    secret = validate_decryption_password(password_bytes)
    parsed = parse_package(package_bytes)
    key = derive_key(secret, parsed.salt, APPROVED_KDF_PROFILE)

    try:
        plaintext = AESGCM(key).decrypt(
            parsed.nonce,
            parsed.ciphertext_and_tag,
            parsed.aad,
        )
    except InvalidTag as exc:
        raise DecryptionFailedError() from exc

    if len(plaintext) != parsed.original_size:
        raise InvalidPackageError("Decrypted data size does not match package metadata.")

    safe_filename = sanitize_filename(parsed.original_filename)
    return DecryptionResult(
        plaintext=plaintext,
        filename=safe_filename,
        original_size=len(plaintext),
        media_type=parsed.original_media_type,
    )
