"""Unit tests for .cryptx v1 container building, strict parsing, and sanitization."""

from __future__ import annotations

import base64
import json
import struct

import pytest

from crypto.encryption import encrypt_bytes
from crypto.file_format import (
    GCM_TAG_LENGTH,
    MAGIC,
    MAX_HEADER_BYTES,
    MAX_PACKAGE_BYTES,
    PREFIX_SIZE,
    build_header,
    parse_package,
    serialize_aad,
)
from crypto.validators import (
    MAX_PLAINTEXT_BYTES,
    FileTooLargeError,
    InvalidPackageError,
    UnsupportedParametersError,
    UnsupportedVersionError,
    encrypted_download_filename,
    sanitize_filename,
)


def _pack_custom(header_obj: object, payload: bytes = b"x" * 16) -> bytes:
    header_bytes = json.dumps(header_obj, separators=(",", ":")).encode("utf-8")
    return MAGIC + struct.pack(">I", len(header_bytes)) + header_bytes + payload


def _valid_header_dict() -> dict[str, object]:
    return build_header(
        salt=b"\x01" * 16,
        nonce=b"\x02" * 12,
        original_filename="notes.txt",
        original_size=5,
        original_media_type="text/plain",
    )


def test_package_binary_layout_and_raw_aad_slice():
    package = encrypt_bytes(b"hello world", "correct-horse-123", "sample.txt", "text/plain")
    parsed = parse_package(package)

    header_len = struct.unpack(">I", package[8:12])[0]
    assert package[:8] == b"CRYPTX\r\n"
    assert 0 < header_len <= MAX_HEADER_BYTES
    assert parsed.aad == package[: PREFIX_SIZE + header_len]
    assert parsed.header["format_version"] == 1
    assert parsed.header["cipher"] == "AES-256-GCM"
    assert parsed.original_filename == "sample.txt"
    assert parsed.original_size == 11
    assert len(parsed.salt) == 16
    assert len(parsed.nonce) == 12
    assert len(parsed.ciphertext_and_tag) == 11 + GCM_TAG_LENGTH


def test_parse_rejects_bad_magic_and_truncated_packages():
    package = encrypt_bytes(b"abc", "correct-horse-123", "a.txt")

    with pytest.raises(InvalidPackageError):
        parse_package(b"BADMAGIC" + package[8:])

    with pytest.raises(InvalidPackageError):
        parse_package(package[:15])

    header_len = struct.unpack(">I", package[8:12])[0]
    with pytest.raises(InvalidPackageError):
        parse_package(package[: PREFIX_SIZE + header_len + 15])


def test_parse_rejects_invalid_header_lengths():
    payload = b"\x00" * 16

    zero_len = MAGIC + struct.pack(">I", 0) + payload
    with pytest.raises(InvalidPackageError):
        parse_package(zero_len)

    oversized_header = MAGIC + struct.pack(">I", MAX_HEADER_BYTES + 1) + (b"{}" * 9000)
    with pytest.raises(InvalidPackageError):
        parse_package(oversized_header)

    past_boundary = MAGIC + struct.pack(">I", 500) + b"{}" + payload
    with pytest.raises(InvalidPackageError):
        parse_package(past_boundary)


def test_parse_rejects_malformed_or_nonstandard_json():
    payload = b"\x00" * 16

    bad_utf8 = MAGIC + struct.pack(">I", 4) + b"\xff\xfe\xfd\xfc" + payload
    with pytest.raises(InvalidPackageError):
        parse_package(bad_utf8)

    bom_json = b"\xef\xbb\xbf{}"
    with pytest.raises(InvalidPackageError):
        parse_package(MAGIC + struct.pack(">I", len(bom_json)) + bom_json + payload)

    dup_keys = b'{"format_version":1,"format_version":2}'
    with pytest.raises(InvalidPackageError):
        parse_package(MAGIC + struct.pack(">I", len(dup_keys)) + dup_keys + payload)

    nan_json = b'{"format_version":1,"original_size":NaN}'
    with pytest.raises(InvalidPackageError):
        parse_package(MAGIC + struct.pack(">I", len(nan_json)) + nan_json + payload)

    with pytest.raises(InvalidPackageError):
        parse_package(_pack_custom([1, 2, 3]))


def test_parse_rejects_unsupported_version_and_parameters():
    hdr_v2 = _valid_header_dict()
    hdr_v2["format_version"] = 2
    with pytest.raises(UnsupportedVersionError):
        parse_package(_pack_custom(hdr_v2))

    hdr_bool_ver = _valid_header_dict()
    hdr_bool_ver["format_version"] = True
    with pytest.raises(InvalidPackageError):
        parse_package(_pack_custom(hdr_bool_ver))

    hdr_cipher = _valid_header_dict()
    hdr_cipher["cipher"] = "ChaCha20-Poly1305"
    with pytest.raises(UnsupportedParametersError):
        parse_package(_pack_custom(hdr_cipher))

    hdr_kdf_mem = _valid_header_dict()
    hdr_kdf_mem["kdf"] = {**hdr_kdf_mem["kdf"], "memory_cost_kib": 99999999}
    with pytest.raises(UnsupportedParametersError):
        parse_package(_pack_custom(hdr_kdf_mem))

    hdr_kdf_time = _valid_header_dict()
    hdr_kdf_time["kdf"] = {**hdr_kdf_time["kdf"], "time_cost": 1}
    with pytest.raises(UnsupportedParametersError):
        parse_package(_pack_custom(hdr_kdf_time))

    hdr_kdf_name = _valid_header_dict()
    hdr_kdf_name["kdf"] = {**hdr_kdf_name["kdf"], "name": "PBKDF2"}
    with pytest.raises(UnsupportedParametersError):
        parse_package(_pack_custom(hdr_kdf_name))


def test_parse_rejects_invalid_salt_nonce_and_size_fields():
    hdr_bad_salt = _valid_header_dict()
    hdr_bad_salt["salt"] = base64.b64encode(b"too-short").decode("ascii")
    with pytest.raises(InvalidPackageError):
        parse_package(_pack_custom(hdr_bad_salt))

    hdr_bad_b64 = _valid_header_dict()
    hdr_bad_b64["nonce"] = "not!valid!base64!"
    with pytest.raises(InvalidPackageError):
        parse_package(_pack_custom(hdr_bad_b64))

    hdr_bad_nonce = _valid_header_dict()
    hdr_bad_nonce["nonce"] = base64.b64encode(b"12345678").decode("ascii")
    with pytest.raises(InvalidPackageError):
        parse_package(_pack_custom(hdr_bad_nonce))

    hdr_neg_size = _valid_header_dict()
    hdr_neg_size["original_size"] = -1
    with pytest.raises(InvalidPackageError):
        parse_package(_pack_custom(hdr_neg_size))

    hdr_bool_size = _valid_header_dict()
    hdr_bool_size["original_size"] = False
    with pytest.raises(InvalidPackageError):
        parse_package(_pack_custom(hdr_bool_size))

    hdr_huge_size = _valid_header_dict()
    hdr_huge_size["original_size"] = MAX_PLAINTEXT_BYTES + 1
    with pytest.raises(FileTooLargeError):
        parse_package(_pack_custom(hdr_huge_size))


def test_parse_rejects_oversized_package_before_parsing():
    oversized = b"\x00" * (MAX_PACKAGE_BYTES + 1)
    with pytest.raises(FileTooLargeError):
        parse_package(oversized)


def test_sanitize_filename_removes_traversal_control_chars_and_reserved_names():
    assert sanitize_filename("../../etc/passwd") == "passwd"
    assert sanitize_filename(r"C:\Users\hp\Documents\report.pdf") == "report.pdf"
    assert sanitize_filename("C:drive-relative.txt") == "drive-relative.txt"
    assert sanitize_filename('bad"\r\n;name<1>.txt') == "bad__name_1_.txt"
    assert sanitize_filename("CON.txt") == "_CON.txt"
    assert sanitize_filename("..") == "file"
    assert sanitize_filename("") == "file"
    assert encrypted_download_filename("..\\secret.pdf") == "secret.pdf.cryptx"


def test_serialize_aad_checks_max_header_size():
    oversized_header = _valid_header_dict()
    oversized_header["original_filename"] = "a" * (MAX_HEADER_BYTES + 100)
    with pytest.raises(InvalidPackageError):
        serialize_aad(oversized_header)


def test_parse_rejects_missing_or_unexpected_header_keys_and_bad_filename():
    hdr_missing = _valid_header_dict()
    del hdr_missing["salt"]
    with pytest.raises(InvalidPackageError):
        parse_package(_pack_custom(hdr_missing))

    hdr_extra = _valid_header_dict()
    hdr_extra["unexpected"] = "value"
    with pytest.raises(InvalidPackageError):
        parse_package(_pack_custom(hdr_extra))

    hdr_empty_name = _valid_header_dict()
    hdr_empty_name["original_filename"] = ""
    with pytest.raises(InvalidPackageError):
        parse_package(_pack_custom(hdr_empty_name))

    hdr_nul_name = _valid_header_dict()
    hdr_nul_name["original_filename"] = "evil\x00.txt"
    with pytest.raises(InvalidPackageError):
        parse_package(_pack_custom(hdr_nul_name))

    hdr_bad_media = _valid_header_dict()
    hdr_bad_media["original_media_type"] = 123
    with pytest.raises(InvalidPackageError):
        parse_package(_pack_custom(hdr_bad_media))

