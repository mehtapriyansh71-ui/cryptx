"""Version 1 .cryptx binary container format builder and strict parser."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import json
import struct
from typing import Any

from crypto.key_derivation import APPROVED_KDF_PROFILE, Argon2idProfile
from crypto.validators import (
    MAX_HEADER_BYTES,
    MAX_PLAINTEXT_BYTES,
    FileTooLargeError,
    InvalidPackageError,
    UnsupportedParametersError,
    UnsupportedVersionError,
    sanitize_filename,
    sanitize_media_type,
)

MAGIC = b"CRYPTX\r\n"
HEADER_LENGTH_SIZE = 4
PREFIX_SIZE = len(MAGIC) + HEADER_LENGTH_SIZE  # 12 bytes
FORMAT_VERSION = 1
CIPHER_NAME = "AES-256-GCM"
SALT_LENGTH = APPROVED_KDF_PROFILE.salt_length  # 16 bytes
NONCE_LENGTH = 12
GCM_TAG_LENGTH = 16
MIN_PACKAGE_BYTES = PREFIX_SIZE + 1 + GCM_TAG_LENGTH
MAX_PACKAGE_BYTES = MAX_PLAINTEXT_BYTES + PREFIX_SIZE + MAX_HEADER_BYTES + GCM_TAG_LENGTH

_REQUIRED_HEADER_KEYS = frozenset(
    {
        "format_version",
        "cipher",
        "kdf",
        "salt",
        "nonce",
        "original_filename",
        "original_size",
    }
)
_ALLOWED_HEADER_KEYS = _REQUIRED_HEADER_KEYS | frozenset({"original_media_type"})
_REQUIRED_KDF_KEYS = frozenset(
    {
        "name",
        "version",
        "memory_cost_kib",
        "time_cost",
        "parallelism",
        "output_length",
    }
)


@dataclass(frozen=True, slots=True)
class ParsedPackage:
    """Validated representation of a parsed .cryptx v1 container."""

    aad: bytes
    header: dict[str, Any]
    salt: bytes
    nonce: bytes
    original_filename: str
    original_size: int
    original_media_type: str | None
    ciphertext_and_tag: bytes


def _is_strict_int(value: Any) -> bool:
    """Return True only for plain ints (rejecting bools which subclass int)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("Duplicate JSON key in package header.")
        obj[key] = value
    return obj


def _reject_json_constant(value: str) -> Any:
    raise ValueError(f"Non-standard JSON constant {value!r} is not allowed.")


def _decode_strict_b64(encoded: Any, expected_len: int, field_name: str) -> bytes:
    if not isinstance(encoded, str) or not encoded:
        raise InvalidPackageError(f"Missing or invalid {field_name} field.")
    try:
        raw_ascii = encoded.encode("ascii", errors="strict")
        decoded = base64.b64decode(raw_ascii, validate=True)
    except (UnicodeEncodeError, ValueError) as exc:
        raise InvalidPackageError(f"Invalid base64 encoding for {field_name}.") from exc

    if base64.b64encode(decoded).decode("ascii") != encoded:
        raise InvalidPackageError(f"Non-canonical base64 encoding for {field_name}.")
    if len(decoded) != expected_len:
        raise InvalidPackageError(f"Invalid {field_name} byte length.")
    return decoded


def build_header(
    *,
    salt: bytes,
    nonce: bytes,
    original_filename: str,
    original_size: int,
    original_media_type: str | None = None,
    profile: Argon2idProfile = APPROVED_KDF_PROFILE,
) -> dict[str, Any]:
    """Build a version 1 .cryptx metadata header dictionary."""
    if len(salt) != profile.salt_length:
        raise InvalidPackageError("Invalid salt length.")
    if len(nonce) != NONCE_LENGTH:
        raise InvalidPackageError("Invalid nonce length.")
    if not _is_strict_int(original_size) or original_size < 0 or original_size > MAX_PLAINTEXT_BYTES:
        raise InvalidPackageError("Invalid original file size.")

    header: dict[str, Any] = {
        "format_version": FORMAT_VERSION,
        "cipher": CIPHER_NAME,
        "kdf": profile.to_metadata(),
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "original_filename": sanitize_filename(original_filename),
        "original_size": original_size,
    }
    clean_media_type = sanitize_media_type(original_media_type)
    if clean_media_type is not None:
        header["original_media_type"] = clean_media_type
    return header


def serialize_aad(header: dict[str, Any]) -> bytes:
    """Serialize header JSON and return exact prefix + header bytes used as AAD."""
    header_json_bytes = json.dumps(
        header,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    header_len = len(header_json_bytes)
    if header_len == 0 or header_len > MAX_HEADER_BYTES:
        raise InvalidPackageError("Serialized header exceeds allowed size bounds.")
    header_len_bytes = struct.pack(">I", header_len)
    return MAGIC + header_len_bytes + header_json_bytes


def validate_header(header: Any) -> tuple[bytes, bytes, str, int, str | None]:
    """Strictly validate parsed v1 header metadata before key derivation."""
    if not isinstance(header, dict):
        raise InvalidPackageError("Package header must be a JSON object.")

    if "format_version" not in header:
        raise InvalidPackageError("Package header missing format_version.")
    format_version = header["format_version"]
    if not _is_strict_int(format_version):
        raise InvalidPackageError("Package format_version must be an integer.")
    if format_version != FORMAT_VERSION:
        raise UnsupportedVersionError("Unsupported .cryptx format version.")

    keys = set(header.keys())
    if not _REQUIRED_HEADER_KEYS.issubset(keys) or not keys.issubset(_ALLOWED_HEADER_KEYS):
        raise InvalidPackageError("Package header contains missing or unexpected fields.")

    cipher = header["cipher"]
    if not isinstance(cipher, str):
        raise InvalidPackageError("Package cipher field must be a string.")
    if cipher != CIPHER_NAME:
        raise UnsupportedParametersError("Unsupported cipher algorithm.")

    kdf = header["kdf"]
    if not isinstance(kdf, dict):
        raise InvalidPackageError("Package kdf field must be a JSON object.")
    if set(kdf.keys()) != _REQUIRED_KDF_KEYS:
        raise InvalidPackageError("Package kdf metadata is malformed.")

    if not isinstance(kdf["name"], str):
        raise InvalidPackageError("KDF name must be a string.")
    for int_field in ("version", "memory_cost_kib", "time_cost", "parallelism", "output_length"):
        if not _is_strict_int(kdf[int_field]):
            raise InvalidPackageError(f"KDF field {int_field} must be an integer.")

    expected_kdf = APPROVED_KDF_PROFILE.to_metadata()
    if any(kdf[field] != expected_kdf[field] for field in _REQUIRED_KDF_KEYS):
        raise UnsupportedParametersError("Unsupported KDF parameters in .cryptx package.")

    salt = _decode_strict_b64(header["salt"], SALT_LENGTH, "salt")
    nonce = _decode_strict_b64(header["nonce"], NONCE_LENGTH, "nonce")

    original_filename = header["original_filename"]
    if not isinstance(original_filename, str) or not original_filename or "\x00" in original_filename:
        raise InvalidPackageError("Package original_filename is missing or invalid.")
    safe_filename = sanitize_filename(original_filename)

    original_size = header["original_size"]
    if not _is_strict_int(original_size) or original_size < 0:
        raise InvalidPackageError("Package original_size must be a non-negative integer.")
    if original_size > MAX_PLAINTEXT_BYTES:
        raise FileTooLargeError("Declared original file size exceeds 20 MiB limit.")

    raw_media_type = header.get("original_media_type")
    if raw_media_type is not None and not isinstance(raw_media_type, str):
        raise InvalidPackageError("Package original_media_type must be a string.")
    safe_media_type = sanitize_media_type(raw_media_type)

    return salt, nonce, safe_filename, original_size, safe_media_type


def parse_package(package_bytes: bytes | bytearray) -> ParsedPackage:
    """Strictly parse and validate a .cryptx container without deriving keys."""
    if not isinstance(package_bytes, (bytes, bytearray)):
        raise InvalidPackageError("Package data must be bytes.")

    raw = bytes(package_bytes)
    total_len = len(raw)

    if total_len > MAX_PACKAGE_BYTES:
        raise FileTooLargeError("Encrypted package exceeds maximum allowed size.")
    if total_len < MIN_PACKAGE_BYTES:
        raise InvalidPackageError("Encrypted package is truncated or incomplete.")
    if raw[: len(MAGIC)] != MAGIC:
        raise InvalidPackageError("Invalid .cryptx magic header.")

    header_len = struct.unpack(">I", raw[len(MAGIC) : PREFIX_SIZE])[0]
    if header_len == 0 or header_len > MAX_HEADER_BYTES:
        raise InvalidPackageError("Invalid .cryptx header length.")
    if PREFIX_SIZE + header_len + GCM_TAG_LENGTH > total_len:
        raise InvalidPackageError("Encrypted package is truncated before payload and tag.")

    aad = raw[: PREFIX_SIZE + header_len]
    header_json_bytes = raw[PREFIX_SIZE : PREFIX_SIZE + header_len]
    if header_json_bytes.startswith(b"\xef\xbb\xbf"):
        raise InvalidPackageError("Header JSON must not include a UTF-8 BOM.")

    try:
        header_text = header_json_bytes.decode("utf-8", errors="strict")
        header = json.loads(
            header_text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise InvalidPackageError("Malformed UTF-8 JSON in .cryptx header.") from exc

    salt, nonce, safe_filename, original_size, safe_media_type = validate_header(header)
    ciphertext_and_tag = raw[PREFIX_SIZE + header_len :]
    if len(ciphertext_and_tag) < GCM_TAG_LENGTH:
        raise InvalidPackageError("Encrypted payload missing required GCM authentication tag.")

    return ParsedPackage(
        aad=aad,
        header=header,
        salt=salt,
        nonce=nonce,
        original_filename=safe_filename,
        original_size=original_size,
        original_media_type=safe_media_type,
        ciphertext_and_tag=ciphertext_and_tag,
    )
