"""AES-256-GCM authenticated encryption service for CryptX."""

from __future__ import annotations

import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto.file_format import NONCE_LENGTH, build_header, serialize_aad
from crypto.key_derivation import APPROVED_KDF_PROFILE, derive_key, generate_salt
from crypto.validators import (
    UnsupportedParametersError,
    sanitize_filename,
    sanitize_media_type,
    validate_encryption_password,
    validate_plaintext_bytes,
)


def generate_nonce(length: int = NONCE_LENGTH) -> bytes:
    """Generate a fresh cryptographically secure random 12-byte AES-GCM nonce."""
    if length != NONCE_LENGTH:
        raise UnsupportedParametersError("Unsupported nonce length.")
    return secrets.token_bytes(length)


def encrypt_bytes(
    plaintext: bytes | bytearray,
    password_bytes: bytes | str,
    filename: str,
    media_type: str | None = None,
) -> bytes:
    """Encrypt plaintext bytes and package them into the .cryptx v1 format."""
    raw_plaintext = validate_plaintext_bytes(plaintext)
    secret = validate_encryption_password(password_bytes)
    safe_filename = sanitize_filename(filename)
    safe_media_type = sanitize_media_type(media_type)

    salt = generate_salt(APPROVED_KDF_PROFILE.salt_length)
    nonce = generate_nonce(NONCE_LENGTH)
    key = derive_key(secret, salt, APPROVED_KDF_PROFILE)

    header = build_header(
        salt=salt,
        nonce=nonce,
        original_filename=safe_filename,
        original_size=len(raw_plaintext),
        original_media_type=safe_media_type,
        profile=APPROVED_KDF_PROFILE,
    )
    aad = serialize_aad(header)
    ciphertext_and_tag = AESGCM(key).encrypt(nonce, raw_plaintext, aad)
    return aad + ciphertext_and_tag
