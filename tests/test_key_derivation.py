"""Unit tests for Argon2id key derivation."""

from __future__ import annotations

import pytest

from crypto.key_derivation import (
    APPROVED_KDF_PROFILE,
    Argon2idProfile,
    derive_key,
    generate_salt,
)
from crypto.validators import (
    InvalidPackageError,
    InvalidPasswordError,
    UnsupportedParametersError,
)


def test_approved_kdf_profile_matches_prd_spec():
    assert APPROVED_KDF_PROFILE.name == "Argon2id"
    assert APPROVED_KDF_PROFILE.version == 19
    assert APPROVED_KDF_PROFILE.memory_cost_kib == 19456
    assert APPROVED_KDF_PROFILE.time_cost == 2
    assert APPROVED_KDF_PROFILE.parallelism == 1
    assert APPROVED_KDF_PROFILE.salt_length == 16
    assert APPROVED_KDF_PROFILE.output_length == 32


def test_generate_salt_returns_16_random_bytes():
    salt_a = generate_salt()
    salt_b = generate_salt()

    assert isinstance(salt_a, bytes)
    assert len(salt_a) == 16
    assert len(salt_b) == 16
    assert salt_a != salt_b


def test_derive_key_returns_32_bytes_and_is_deterministic_for_same_salt():
    salt = generate_salt()
    password = b"correct-horse-battery-staple"

    key_1 = derive_key(password, salt, APPROVED_KDF_PROFILE)
    key_2 = derive_key(password, salt, APPROVED_KDF_PROFILE)

    assert isinstance(key_1, bytes)
    assert len(key_1) == 32
    assert key_1 == key_2


def test_derive_key_changes_with_different_salts_and_passwords():
    salt_1 = generate_salt()
    salt_2 = generate_salt()

    key_s1 = derive_key(b"correct-horse-battery-staple", salt_1)
    key_s2 = derive_key(b"correct-horse-battery-staple", salt_2)
    key_p2 = derive_key(b"correct-horse-battery-stapl3", salt_1)

    assert key_s1 != key_s2
    assert key_s1 != key_p2


def test_derive_key_preserves_whitespace_and_unicode_without_normalization():
    salt = generate_salt()

    key_plain = derive_key("password-1234", salt)
    key_spaced = derive_key(" password-1234", salt)
    key_nfc = derive_key("caf\u00e9-password-1", salt)
    key_nfd = derive_key("cafe\u0301-password-1", salt)

    assert key_plain != key_spaced
    assert key_nfc != key_nfd


def test_derive_key_rejects_invalid_inputs_and_unapproved_profiles():
    valid_salt = generate_salt()

    with pytest.raises(InvalidPasswordError):
        derive_key(b"", valid_salt)

    with pytest.raises(InvalidPasswordError):
        derive_key("a" * 1025, valid_salt)

    with pytest.raises(InvalidPasswordError):
        derive_key(b"\xff\xfe\xfd", valid_salt)

    with pytest.raises(InvalidPackageError):
        derive_key(b"valid-password-123", b"short-salt")

    weak_profile = Argon2idProfile(memory_cost_kib=1024, time_cost=1)
    with pytest.raises(UnsupportedParametersError):
        derive_key(b"valid-password-123", valid_salt, profile=weak_profile)
