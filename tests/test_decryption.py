"""Unit tests for CryptX authenticated decryption."""

from __future__ import annotations

import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import pytest

from crypto.decryption import DecryptionResult, decrypt_package
from crypto.encryption import encrypt_bytes
from crypto.file_format import build_header, serialize_aad
from crypto.key_derivation import derive_key, generate_salt
from crypto.validators import (
    DECRYPTION_FAILED_MESSAGE,
    DecryptionFailedError,
    InvalidPackageError,
    InvalidPasswordError,
)


def test_round_trip_text_file():
    original = "CS35 Discrete Mathematics — CryptX test payload.\nLine 2.\n".encode("utf-8")
    password = "Strong#Password!2026"

    package = encrypt_bytes(original, password, "notes.txt", "text/plain")
    result = decrypt_package(package, password)

    assert isinstance(result, DecryptionResult)
    assert result.plaintext == original
    assert result.filename == "notes.txt"
    assert result.original_size == len(original)
    assert result.media_type == "text/plain"


def test_round_trip_empty_file():
    password = "Strong#Password!2026"
    package = encrypt_bytes(b"", password, "empty.txt")
    result = decrypt_package(package, password)

    assert result.plaintext == b""
    assert result.filename == "empty.txt"
    assert result.original_size == 0


def test_round_trip_binary_data_and_larger_payload():
    binary_bytes = b"%PDF-1.7\r\n%\xe2\xe3\xcf\xd3\r\n" + os.urandom(256 * 1024)
    password = "Binary#File$Key#2026"

    package = encrypt_bytes(binary_bytes, password, "assignment.pdf", "application/pdf")
    result = decrypt_package(package, password)

    assert result.plaintext == binary_bytes
    assert result.filename == "assignment.pdf"
    assert result.original_size == len(binary_bytes)


def test_decrypt_rejects_wrong_password_with_generic_message():
    package = encrypt_bytes(b"Confidential content", "RightPassword-2026", "secret.txt")

    with pytest.raises(DecryptionFailedError) as exc_info:
        decrypt_package(package, "WrongPassword-2026")

    assert exc_info.value.code == "DECRYPTION_FAILED"
    assert exc_info.value.user_message == DECRYPTION_FAILED_MESSAGE


def test_decrypt_rejects_empty_and_oversized_passwords_before_kdf(monkeypatch):
    package = encrypt_bytes(b"abc", "RightPassword-2026", "secret.txt")

    def fail_if_called(*args, **kwargs):
        raise AssertionError("derive_key must not run on invalid password bounds")

    monkeypatch.setattr("crypto.decryption.derive_key", fail_if_called)

    with pytest.raises(InvalidPasswordError):
        decrypt_package(package, "")

    with pytest.raises(InvalidPasswordError):
        decrypt_package(package, "z" * 1025)


def test_decrypt_verifies_original_size_matches_authenticated_plaintext():
    password = "ValidPassword-2026"
    salt = generate_salt()
    nonce = b"\x09" * 12
    key = derive_key(password, salt)

    mismatched_header = build_header(
        salt=salt,
        nonce=nonce,
        original_filename="tampered-meta.txt",
        original_size=999,
    )
    aad = serialize_aad(mismatched_header)
    ct_and_tag = AESGCM(key).encrypt(nonce, b"actual-11-b", aad)

    with pytest.raises(InvalidPackageError):
        decrypt_package(aad + ct_and_tag, password)


def test_decrypt_resanitizes_embedded_header_filename():
    password = "ValidPassword-2026"
    salt = generate_salt()
    nonce = b"\x0a" * 12
    key = derive_key(password, salt)

    header = build_header(
        salt=salt,
        nonce=nonce,
        original_filename="placeholder.txt",
        original_size=4,
    )
    header["original_filename"] = "../../evil\r\n.txt"
    aad = serialize_aad(header)
    ct_and_tag = AESGCM(key).encrypt(nonce, b"test", aad)

    result = decrypt_package(aad + ct_and_tag, password)
    assert result.plaintext == b"test"
    assert result.filename == "evil.txt"


def test_round_trip_exact_20_mib_boundary():
    boundary_data = b"B" * (20 * 1024 * 1024)
    password = "Boundary#Password#2026"

    package = encrypt_bytes(boundary_data, password, "boundary.bin", "application/octet-stream")
    result = decrypt_package(package, password)

    assert result.original_size == 20 * 1024 * 1024
    assert result.plaintext == boundary_data

