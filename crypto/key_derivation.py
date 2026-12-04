"""Argon2id key derivation module for CryptX."""

from __future__ import annotations

from dataclasses import dataclass
import secrets

from argon2 import Type
from argon2.exceptions import HashingError
from argon2.low_level import ARGON2_VERSION, hash_secret_raw

from crypto.validators import (
    InvalidPackageError,
    InvalidPasswordError,
    UnsupportedParametersError,
    validate_decryption_password,
)


@dataclass(frozen=True, slots=True)
class Argon2idProfile:
    """Approved Argon2id v1 parameter profile (OWASP minimum)."""

    name: str = "Argon2id"
    version: int = 19
    memory_cost_kib: int = 19456
    time_cost: int = 2
    parallelism: int = 1
    salt_length: int = 16
    output_length: int = 32

    def to_metadata(self) -> dict[str, str | int]:
        """Serialize profile fields for the .cryptx v1 header JSON."""
        return {
            "name": self.name,
            "version": self.version,
            "memory_cost_kib": self.memory_cost_kib,
            "time_cost": self.time_cost,
            "parallelism": self.parallelism,
            "output_length": self.output_length,
        }


APPROVED_KDF_PROFILE = Argon2idProfile()

if ARGON2_VERSION != APPROVED_KDF_PROFILE.version:
    raise RuntimeError(
        f"Expected Argon2 version {APPROVED_KDF_PROFILE.version}, found {ARGON2_VERSION}."
    )


def generate_salt(length: int = APPROVED_KDF_PROFILE.salt_length) -> bytes:
    """Generate a cryptographically secure random salt."""
    if length != APPROVED_KDF_PROFILE.salt_length:
        raise UnsupportedParametersError("Unsupported salt length.")
    return secrets.token_bytes(length)


def derive_key(
    password_bytes: bytes | str,
    salt: bytes,
    profile: Argon2idProfile = APPROVED_KDF_PROFILE,
) -> bytes:
    """Derive a raw 32-byte encryption key using the approved Argon2id profile."""
    if profile != APPROVED_KDF_PROFILE:
        raise UnsupportedParametersError("Unsupported KDF parameter profile.")

    secret = validate_decryption_password(password_bytes)

    if not isinstance(salt, (bytes, bytearray)):
        raise InvalidPackageError("Salt must be bytes.")
    salt_bytes = bytes(salt)
    if len(salt_bytes) != profile.salt_length:
        raise InvalidPackageError("Invalid salt length.")

    try:
        derived = hash_secret_raw(
            secret=secret,
            salt=salt_bytes,
            time_cost=profile.time_cost,
            memory_cost=profile.memory_cost_kib,
            parallelism=profile.parallelism,
            hash_len=profile.output_length,
            type=Type.ID,
            version=profile.version,
        )
    except HashingError as exc:
        raise InvalidPasswordError("Key derivation failed for provided input.") from exc

    if len(derived) != profile.output_length:
        raise RuntimeError("Argon2id returned unexpected key length.")
    return derived
