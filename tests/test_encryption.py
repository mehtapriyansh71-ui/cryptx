"""Unit tests for CryptX AES-256-GCM encryption."""

from __future__ import annotations

import pytest

from crypto.encryption import encrypt_bytes, generate_nonce
from crypto.file_format import parse_package
from crypto.validators import (
    MAX_PLAINTEXT_BYTES,
    FileTooLargeError,
    InvalidPasswordError,
)


def test_generate_nonce_returns_12_unique_bytes():
    nonce_a = generate_nonce()
    nonce_b = generate_nonce()

    assert isinstance(nonce_a, bytes)
    assert len(nonce_a) == 12
    assert len(nonce_b) == 12
    assert nonce_a != nonce_b


def test_encrypting_same_file_twice_produces_distinct_salt_nonce_and_ciphertext():
    plaintext = b"Repeated academic document bytes"
    password = "unique-password-1234"

    pkg_1 = encrypt_bytes(plaintext, password, "doc.txt", "text/plain")
    pkg_2 = encrypt_bytes(plaintext, password, "doc.txt", "text/plain")

    assert pkg_1 != pkg_2

    parsed_1 = parse_package(pkg_1)
    parsed_2 = parse_package(pkg_2)

    assert parsed_1.salt != parsed_2.salt
    assert parsed_1.nonce != parsed_2.nonce
    assert parsed_1.ciphertext_and_tag != parsed_2.ciphertext_and_tag


def test_encrypt_rejects_invalid_passwords():
    with pytest.raises(InvalidPasswordError):
        encrypt_bytes(b"data", "", "doc.txt")

    with pytest.raises(InvalidPasswordError):
        encrypt_bytes(b"data", "too-short", "doc.txt")

    with pytest.raises(InvalidPasswordError):
        encrypt_bytes(b"data", "x" * 1025, "doc.txt")

    with pytest.raises(InvalidPasswordError):
        encrypt_bytes(b"data", b"\xff\xfe" * 10, "doc.txt")


def test_encrypt_rejects_plaintext_exceeding_20_mib():
    oversized = b"A" * (MAX_PLAINTEXT_BYTES + 1)
    with pytest.raises(FileTooLargeError):
        encrypt_bytes(oversized, "valid-password-1234", "huge.bin")
