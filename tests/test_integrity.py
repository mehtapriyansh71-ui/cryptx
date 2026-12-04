"""Integrity, tampering, and pre-KDF safety unit tests for CryptX."""

from __future__ import annotations

import json
import struct

import pytest

from crypto.decryption import decrypt_package
from crypto.encryption import encrypt_bytes
from crypto.file_format import MAGIC, PREFIX_SIZE, parse_package
from crypto.validators import (
    DECRYPTION_FAILED_MESSAGE,
    DecryptionFailedError,
    UnsupportedParametersError,
)


def _flip_byte(data: bytes, index: int) -> bytes:
    mutable = bytearray(data)
    mutable[index] ^= 0x01
    return bytes(mutable)


def test_modified_ciphertext_fails_authentication():
    password = "Integrity-Password-2026"
    package = encrypt_bytes(b"Sensitive bytes for integrity check", password, "data.bin")
    parsed = parse_package(package)

    ciphertext_start = len(parsed.aad)
    tampered = _flip_byte(package, ciphertext_start)

    with pytest.raises(DecryptionFailedError) as exc_info:
        decrypt_package(tampered, password)
    assert exc_info.value.user_message == DECRYPTION_FAILED_MESSAGE


def test_modified_gcm_tag_fails_authentication():
    password = "Integrity-Password-2026"
    package = encrypt_bytes(b"Sensitive bytes for tag check", password, "data.bin")
    tampered = _flip_byte(package, len(package) - 1)

    with pytest.raises(DecryptionFailedError) as exc_info:
        decrypt_package(tampered, password)
    assert exc_info.value.user_message == DECRYPTION_FAILED_MESSAGE


def test_modified_authenticated_metadata_fails_aad_verification():
    password = "Integrity-Password-2026"
    package = encrypt_bytes(b"Authenticated header test", password, "notes.txt")
    parsed = parse_package(package)

    # Modify original_filename with equal length so JSON structure stays valid
    modified_header = dict(parsed.header)
    modified_header["original_filename"] = "notex.txt"
    modified_header_bytes = json.dumps(modified_header, separators=(",", ":")).encode("utf-8")
    tampered_meta = (
        MAGIC
        + struct.pack(">I", len(modified_header_bytes))
        + modified_header_bytes
        + parsed.ciphertext_and_tag
    )

    with pytest.raises(DecryptionFailedError) as exc_info:
        decrypt_package(tampered_meta, password)
    assert exc_info.value.user_message == DECRYPTION_FAILED_MESSAGE


def test_reformatted_header_json_whitespace_fails_raw_aad_verification():
    password = "Integrity-Password-2026"
    package = encrypt_bytes(b"Raw AAD check", password, "notes.txt")
    parsed = parse_package(package)

    # Pretty-printing keeps exact same parsed JSON values, but alters raw AAD bytes
    reformatted_bytes = json.dumps(parsed.header, indent=2).encode("utf-8")
    tampered_aad = (
        MAGIC
        + struct.pack(">I", len(reformatted_bytes))
        + reformatted_bytes
        + parsed.ciphertext_and_tag
    )

    with pytest.raises(DecryptionFailedError):
        decrypt_package(tampered_aad, password)


def test_modified_nonce_fails_authentication():
    password = "Integrity-Password-2026"
    package = encrypt_bytes(b"Nonce AAD check", password, "notes.txt")
    parsed = parse_package(package)

    modified_header = dict(parsed.header)
    nonce_chars = list(modified_header["nonce"])
    nonce_chars[0] = "A" if nonce_chars[0] != "A" else "B"
    modified_header["nonce"] = "".join(nonce_chars)
    header_bytes = json.dumps(modified_header, separators=(",", ":")).encode("utf-8")

    tampered = (
        MAGIC
        + struct.pack(">I", len(header_bytes))
        + header_bytes
        + parsed.ciphertext_and_tag
    )

    with pytest.raises(DecryptionFailedError):
        decrypt_package(tampered, password)


def test_malformed_or_unsupported_kdf_package_rejected_before_key_derivation(monkeypatch):
    password = "Integrity-Password-2026"
    package = encrypt_bytes(b"Pre-KDF validation", password, "notes.txt")
    parsed = parse_package(package)

    tampered_header = dict(parsed.header)
    tampered_header["kdf"] = {**parsed.header["kdf"], "memory_cost_kib": 65536}
    tampered_bytes = json.dumps(tampered_header, separators=(",", ":")).encode("utf-8")
    malicious_pkg = (
        MAGIC
        + struct.pack(">I", len(tampered_bytes))
        + tampered_bytes
        + parsed.ciphertext_and_tag
    )

    def fail_if_kdf_invoked(*args, **kwargs):
        raise AssertionError("Argon2id must never run on unapproved KDF parameters")

    monkeypatch.setattr("crypto.key_derivation.hash_secret_raw", fail_if_kdf_invoked)

    with pytest.raises(UnsupportedParametersError):
        decrypt_package(malicious_pkg, password)


def test_appended_ciphertext_byte_fails_authentication():
    password = "Integrity-Password-2026"
    package = encrypt_bytes(b"Original", password, "notes.txt")
    with pytest.raises(DecryptionFailedError):
        decrypt_package(package + b"\x00", password)
