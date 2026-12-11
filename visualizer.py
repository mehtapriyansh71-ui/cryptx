"""Encryption Process Visualizer telemetry builder backed by the real crypto engine."""

from __future__ import annotations

from dataclasses import dataclass
import struct
import time
from typing import Any

from crypto import (
    APPROVED_KDF_PROFILE,
    CIPHER_NAME,
    DECRYPTION_FAILED_MESSAGE,
    FORMAT_VERSION,
    GCM_TAG_LENGTH,
    MAGIC,
    MAX_HEADER_BYTES,
    NONCE_LENGTH,
    PREFIX_SIZE,
    CryptXError,
    DecryptionFailedError,
    DecryptionResult,
    ParsedPackage,
    decrypt_package,
    encrypt_bytes,
    encrypted_download_filename,
    parse_package,
    sanitize_filename,
)
from crypto.validators import (
    sanitize_media_type,
    validate_decryption_password,
    validate_encryption_password,
    validate_plaintext_bytes,
)

_MAGIC_HEX = MAGIC.hex()


@dataclass(frozen=True, slots=True)
class VisualizerEncryptOutcome:
    """Real encrypted container bytes paired with safe visualization telemetry."""

    package_bytes: bytes
    download_filename: str
    visualization: dict[str, Any]


@dataclass(frozen=True, slots=True)
class VisualizerDecryptOutcome:
    """Real decryption visualization telemetry plus optional authenticated plaintext."""

    success: bool
    visualization: dict[str, Any]
    decryption_result: DecryptionResult | None = None
    error_code: str | None = None
    error_message: str | None = None
    status_code: int = 200


def _build_container_layout(
    *,
    header_length: int,
    ciphertext_length: int,
    tag_length: int,
    package_size: int,
    header_len_bytes_hex: str,
    header_metadata: dict[str, Any],
) -> dict[str, Any]:
    """Describe the exact byte boundaries of a .cryptx v1 container."""
    header_end = PREFIX_SIZE + header_length
    ciphertext_end = header_end + ciphertext_length
    return {
        "format_version": FORMAT_VERSION,
        "magic_ascii": "CRYPTX\\r\\n",
        "magic_hex": _MAGIC_HEX,
        "magic_bytes": len(MAGIC),
        "header_length_bytes_len": 4,
        "header_length_hex": header_len_bytes_hex,
        "header_json_bytes": header_length,
        "aad_bytes": header_end,
        "ciphertext_bytes": ciphertext_length,
        "tag_bytes": tag_length,
        "total_bytes": package_size,
        "header_metadata": header_metadata,
        "segments": [
            {
                "id": "magic",
                "label": "MAGIC",
                "bytes": len(MAGIC),
                "offset_start": 0,
                "offset_end": len(MAGIC),
                "preview": _MAGIC_HEX,
                "authenticated_as_aad": True,
            },
            {
                "id": "header_length",
                "label": "Header Length (uint32 BE)",
                "bytes": 4,
                "offset_start": len(MAGIC),
                "offset_end": PREFIX_SIZE,
                "preview": f"0x{header_len_bytes_hex} ({header_length} B)",
                "authenticated_as_aad": True,
            },
            {
                "id": "json_header",
                "label": "UTF-8 JSON Header",
                "bytes": header_length,
                "offset_start": PREFIX_SIZE,
                "offset_end": header_end,
                "preview": (
                    f"v{header_metadata['format_version']} · {header_metadata['cipher']} · "
                    f"{header_metadata['kdf']['name']}"
                ),
                "authenticated_as_aad": True,
            },
            {
                "id": "ciphertext",
                "label": "AES-GCM Ciphertext",
                "bytes": ciphertext_length,
                "offset_start": header_end,
                "offset_end": ciphertext_end,
                "preview": f"{ciphertext_length:,} opaque encrypted bytes",
                "authenticated_as_aad": False,
            },
            {
                "id": "gcm_tag",
                "label": "Authentication Tag",
                "bytes": tag_length,
                "offset_start": ciphertext_end,
                "offset_end": package_size,
                "preview": "16 bytes (128 bits)",
                "authenticated_as_aad": False,
            },
        ],
    }


def encrypt_and_visualize(
    *,
    plaintext: bytes,
    password: str,
    raw_filename: str,
    media_type: str | None,
) -> VisualizerEncryptOutcome:
    """
    Execute the existing crypto.encrypt_bytes() pipeline and return real
    container metadata alongside the encrypted .cryptx package.
    """
    raw_plaintext = validate_plaintext_bytes(plaintext)
    validate_encryption_password(password)
    safe_filename = sanitize_filename(raw_filename)
    safe_media = sanitize_media_type(media_type) or "application/octet-stream"

    t_start = time.perf_counter()
    package_bytes = encrypt_bytes(
        plaintext=raw_plaintext,
        password_bytes=password,
        filename=raw_filename,
        media_type=media_type,
    )
    elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

    parsed: ParsedPackage = parse_package(package_bytes)
    header_length = len(parsed.aad) - PREFIX_SIZE
    header_len_hex = package_bytes[len(MAGIC) : PREFIX_SIZE].hex()
    ciphertext_length = len(parsed.ciphertext_and_tag) - GCM_TAG_LENGTH
    download_name = encrypted_download_filename(parsed.original_filename)
    kdf_meta = parsed.header["kdf"]

    salt_hex = parsed.salt.hex()
    nonce_hex = parsed.nonce.hex()
    container = _build_container_layout(
        header_length=header_length,
        ciphertext_length=ciphertext_length,
        tag_length=GCM_TAG_LENGTH,
        package_size=len(package_bytes),
        header_len_bytes_hex=header_len_hex,
        header_metadata=parsed.header,
    )

    steps = [
        {
            "step": 1,
            "id": "file_selection",
            "title": "File Selection",
            "status": "completed",
            "summary": f'Prepared plaintext "{safe_filename}" ({len(raw_plaintext):,} bytes).',
            "beginner_explanation": (
                "You picked a document from your device. In cryptography, the original readable "
                "file is called the plaintext input."
            ),
            "technical_explanation": (
                "The uploaded stream is bounded at <= 20 MiB without writing permanent plaintext "
                "files to disk. The filename is sanitized into a safe basename before packaging."
            ),
            "details": [
                {"label": "Filename", "value": safe_filename},
                {"label": "Detected Type", "value": safe_media},
                {"label": "Plaintext Size", "value": f"{len(raw_plaintext):,} bytes"},
            ],
        },
        {
            "step": 2,
            "id": "salt_generation",
            "title": "Salt Generation",
            "status": "completed",
            "summary": f"Generated a fresh 16-byte (128-bit) random salt: {salt_hex}",
            "beginner_explanation": (
                "CryptX rolls a unique 16-byte random salt using a secure random generator so "
                "even identical passwords produce completely different encryption keys. The salt "
                "is not a secret key."
            ),
            "technical_explanation": (
                "secrets.token_bytes(16) generates 128 bits of CSPRNG entropy. The raw 16-byte "
                "salt is stored Base64-encoded inside the authenticated JSON header (never used as AES key material)."
            ),
            "details": [
                {"label": "Salt (Hex)", "value": salt_hex},
                {"label": "Salt Length", "value": f"{len(parsed.salt)} bytes (128 bits)"},
                {"label": "Secret Key?", "value": "No — public per-file uniqueness input"},
            ],
        },
        {
            "step": 3,
            "id": "key_derivation",
            "title": "Password-Based Key Derivation",
            "status": "completed",
            "summary": (
                f"Derived a 256-bit (32-byte) key via Argon2id "
                f"(v{kdf_meta['version']}, {kdf_meta['memory_cost_kib']:,} KiB)."
            ),
            "beginner_explanation": (
                "Human passwords cannot safely be used as raw AES keys. Argon2id intentionally uses "
                "memory and CPU time to turn your password + salt into a strong 256-bit key, "
                "making password guessing much slower. CryptX never reveals the derived key."
            ),
            "technical_explanation": (
                "argon2.low_level.hash_secret_raw(..., type=Type.ID) runs Argon2id v19 on the strict "
                "UTF-8 password bytes (untrimmed, unnormalized) and 16-byte salt with OWASP "
                "minimum parameters. The 32-byte key stays ephemeral in memory and is omitted from responses and logs."
            ),
            "details": [
                {"label": "Algorithm", "value": f"{kdf_meta['name']} (Type.ID, v{kdf_meta['version']})"},
                {"label": "Memory Cost", "value": f"{kdf_meta['memory_cost_kib']:,} KiB"},
                {"label": "Time Cost / Parallelism", "value": f"t={kdf_meta['time_cost']}, p={kdf_meta['parallelism']}"},
                {"label": "Derived Key Length", "value": f"{kdf_meta['output_length'] * 8} bits ({kdf_meta['output_length']} bytes)"},
                {"label": "Derived Key Exposure", "value": "Withheld (never exposed or stored)"},
            ],
        },
        {
            "step": 4,
            "id": "nonce_generation",
            "title": "Nonce Generation",
            "status": "completed",
            "summary": f"Generated a fresh 12-byte (96-bit) AES-GCM nonce: {nonce_hex}",
            "beginner_explanation": (
                "A nonce is a single-use random number generated once per encryption so encrypting "
                "the same file twice creates completely different output. Reusing a nonce with "
                "the same AES-GCM key breaks confidentiality and authenticity."
            ),
            "technical_explanation": (
                "secrets.token_bytes(12) supplies the recommended 96-bit IV for NIST SP 800-38D "
                "AES-GCM. Never repeating a (key, nonce) pair prevents XOR keystream reuse and "
                "GHASH authentication-key recovery."
            ),
            "details": [
                {"label": "Nonce (Hex)", "value": nonce_hex},
                {"label": "Nonce Length", "value": f"{len(parsed.nonce)} bytes (96 bits)"},
                {"label": "Reuse Policy", "value": "Fresh CSPRNG nonce per encryption"},
            ],
        },
        {
            "step": 5,
            "id": "aes_gcm_encryption",
            "title": "AES-256-GCM Encryption",
            "status": "completed",
            "summary": (
                f"Encrypted {len(raw_plaintext):,} plaintext bytes into {ciphertext_length:,} ciphertext bytes "
                f"+ {GCM_TAG_LENGTH}-byte auth tag."
            ),
            "beginner_explanation": (
                "AES-256-GCM scrambles your file bytes so no one without the key can read them, "
                "and appends a 16-byte tamper-proof seal (authentication tag) covering both the "
                "encrypted file and header metadata."
            ),
            "technical_explanation": (
                "AESGCM(key).encrypt(nonce, plaintext, aad) encrypts using AES-256-CTR and computes "
                "a 128-bit GHASH authentication tag over the raw AAD prefix+header bytes and "
                "ciphertext. Intermediate round keys/states are never fabricated."
            ),
            "details": [
                {"label": "Cipher", "value": CIPHER_NAME},
                {"label": "Plaintext -> Ciphertext", "value": f"{len(raw_plaintext):,} B -> {ciphertext_length:,} B"},
                {"label": "Authenticated Data (AAD)", "value": f"{len(parsed.aad):,} header prefix+JSON bytes"},
                {"label": "Authentication Tag", "value": f"{GCM_TAG_LENGTH} bytes (128 bits)"},
                {"label": "Measured Backend Time", "value": f"{elapsed_ms:.2f} ms (full KDF + AEAD pipeline)"},
            ],
        },
        {
            "step": 6,
            "id": "container_creation",
            "title": "Container Creation",
            "status": "completed",
            "summary": (
                f"Assembled .cryptx v{FORMAT_VERSION} binary container "
                f"({len(package_bytes):,} total bytes)."
            ),
            "beginner_explanation": (
                "CryptX packs the file identifier (CRYPTX), metadata length, readable JSON settings "
                "(salt, nonce, original filename), encrypted bytes, and 16-byte authentication tag "
                "into one portable .cryptx file."
            ),
            "technical_explanation": (
                "Binary layout: MAGIC (8 B) | uint32 BE header_len (4 B) | UTF-8 JSON metadata | "
                "ciphertext || 16 B GCM tag. The exact raw slice raw[:12 + header_len] serves as AAD."
            ),
            "details": [
                {"label": "Magic Header", "value": f"CRYPTX\\r\\n ({_MAGIC_HEX})"},
                {"label": "Header Length", "value": f"{header_length:,} bytes (uint32 0x{header_len_hex})"},
                {"label": "Payload + Tag", "value": f"{ciphertext_length:,} B + {GCM_TAG_LENGTH} B tag"},
                {"label": "Package Size", "value": f"{len(package_bytes):,} bytes"},
            ],
        },
        {
            "step": 7,
            "id": "download_ready",
            "title": "Download Encrypted Package",
            "status": "completed",
            "summary": f'Encrypted package "{download_name}" ({len(package_bytes):,} bytes) is ready.',
            "beginner_explanation": (
                "Your file is locked and ready to save. Send the .cryptx file to anyone (for example, "
                "over WhatsApp or USB), and share the password separately."
            ),
            "technical_explanation": (
                "No plaintext file or encryption password was persisted by the backend. The resulting "
                "Bytes object verifies under decrypt_package() with the exact password."
            ),
            "details": [
                {"label": "Encrypted Filename", "value": download_name},
                {"label": "Final File Size", "value": f"{len(package_bytes):,} bytes"},
                {"label": "Download Status", "value": "Ready"},
            ],
        },
    ]

    visualization = {
        "mode": "encrypt",
        "outcome": "success",
        "elapsed_ms": elapsed_ms,
        "input": {
            "filename": safe_filename,
            "media_type": safe_media,
            "size_bytes": len(raw_plaintext),
        },
        "cryptographic_parameters": {
            "cipher": CIPHER_NAME,
            "kdf": kdf_meta,
            "salt_hex": salt_hex,
            "nonce_hex": nonce_hex,
            "derived_key_bits": kdf_meta["output_length"] * 8,
            "derived_key_exposed": False,
            "tag_bytes": GCM_TAG_LENGTH,
        },
        "container": container,
        "output": {
            "filename": download_name,
            "size_bytes": len(package_bytes),
        },
        "steps": steps,
    }
    return VisualizerEncryptOutcome(
        package_bytes=package_bytes,
        download_filename=download_name,
        visualization=visualization,
    )


def _inspect_invalid_prefix(package_bytes: bytes) -> dict[str, Any]:
    """Safely summarize container prefix structure on malformed/corrupted .cryptx rejections."""
    total = len(package_bytes)
    magic_ok = total >= len(MAGIC) and package_bytes[: len(MAGIC)] == MAGIC
    declared_header_len = None
    if total >= PREFIX_SIZE:
        declared_header_len = struct.unpack(">I", package_bytes[len(MAGIC) : PREFIX_SIZE])[0]
    return {
        "total_bytes": total,
        "magic_valid": magic_ok,
        "magic_hex_prefix": package_bytes[: min(8, total)].hex(),
        "declared_header_bytes": declared_header_len,
        "max_allowed_header_bytes": MAX_HEADER_BYTES,
    }


def _decrypt_steps_blueprint(
    *,
    upload_name: str,
    package_size: int,
    parsed: ParsedPackage | None = None,
    elapsed_ms: float | None = None,
) -> list[dict[str, Any]]:
    """Construct the 8-step decryption pipeline template backed by actual package metadata."""
    salt_hex = parsed.salt.hex() if parsed is not None else "Unavailable"
    nonce_hex = parsed.nonce.hex() if parsed is not None else "Unavailable"
    kdf = parsed.header["kdf"] if parsed is not None else APPROVED_KDF_PROFILE.to_metadata()
    header_len = (len(parsed.aad) - PREFIX_SIZE) if parsed is not None else 0
    ciphertext_len = (len(parsed.ciphertext_and_tag) - GCM_TAG_LENGTH) if parsed is not None else 0
    orig_name = parsed.original_filename if parsed is not None else "Unavailable"
    orig_size = parsed.original_size if parsed is not None else 0

    return [
        {
            "step": 1,
            "id": "select_package",
            "title": "Select .cryptx File",
            "status": "pending",
            "summary": f'Loaded package "{upload_name}" ({package_size:,} bytes).',
            "beginner_explanation": "CryptX receives the encrypted .cryptx file and supplied password.",
            "technical_explanation": (
                "Reads the uploaded stream with strict upper bounds (<= MAX_PACKAGE_BYTES) without trusting headers."
            ),
            "details": [
                {"label": "Uploaded Package", "value": upload_name},
                {"label": "Package Size", "value": f"{package_size:,} bytes"},
            ],
        },
        {
            "step": 2,
            "id": "parse_header",
            "title": "Parse & Validate Header",
            "status": "pending",
            "summary": (
                f"Verified MAGIC, v{FORMAT_VERSION} schema, and {header_len:,}-byte JSON header."
                if parsed is not None
                else "Checks magic bytes, bounds, JSON validity, and approved KDF policy pre-KDF."
            ),
            "beginner_explanation": (
                "Before trying your password, CryptX checks that the file has the valid CRYPTX format, "
                "uncorrupted header JSON, and supported encryption rules."
            ),
            "technical_explanation": (
                "parse_package() checks MAGIC == b'CRYPTX\\r\\n', 1 <= header_len <= 16,384, strict UTF-8 "
                "JSON (no BOM/duplicate keys/NaN), format_version == 1, cipher == AES-256-GCM, and approved KDF."
            ),
            "details": [
                {"label": "Magic Bytes", "value": "CRYPTX\\r\\n" if parsed is not None else "Pending"},
                {"label": "Header Length", "value": f"{header_len:,} bytes" if parsed is not None else "Pending"},
                {"label": "Embedded Filename", "value": orig_name},
            ],
        },
        {
            "step": 3,
            "id": "extract_salt_kdf",
            "title": "Extract Salt & KDF Params",
            "status": "pending",
            "summary": f"Extracted 16-byte salt ({salt_hex}) and verified Argon2id v{kdf['version']}.",
            "beginner_explanation": (
                "Reads the random 16-byte salt and key-derivation settings stored in the file header."
            ),
            "technical_explanation": (
                "Enforces APPROVED_KDF_PROFILE exact parameter equality before running Argon2id, "
                "blocking parameter downgrade or CPU/memory DoS headers."
            ),
            "details": [
                {"label": "Salt (Hex)", "value": salt_hex},
                {"label": "KDF Profile", "value": f"{kdf['name']} v{kdf['version']} ({kdf['memory_cost_kib']:,} KiB, t={kdf['time_cost']}, p={kdf['parallelism']})"},
            ],
        },
        {
            "step": 4,
            "id": "derive_key",
            "title": "Derive Key via Argon2id",
            "status": "pending",
            "summary": "Recomputes the 256-bit key from supplied password + extracted salt.",
            "beginner_explanation": (
                "Applies Argon2id to your password and the file's salt to try reproducing the exact "
                "256-bit key used during encryption."
            ),
            "technical_explanation": (
                "derive_key() runs Argon2id on the UTF-8 password and parsed 16-byte salt to produce "
                "32 raw key bytes transiently in RAM (never exposed)."
            ),
            "details": [
                {"label": "Target Key Size", "value": "256 bits (32 bytes)"},
                {"label": "Derived Key Exposure", "value": "Withheld (never logged or returned)"},
            ],
        },
        {
            "step": 5,
            "id": "extract_nonce_ciphertext",
            "title": "Extract Nonce & Ciphertext",
            "status": "pending",
            "summary": f"Separated {NONCE_LENGTH}-byte nonce ({nonce_hex}) and {ciphertext_len:,}-byte ciphertext + {GCM_TAG_LENGTH}-byte tag.",
            "beginner_explanation": (
                "Separates the 12-byte nonce, encrypted payload, 16-byte authentication tag, and raw header prefix."
            ),
            "technical_explanation": (
                "Slices parsed.aad = raw[:12 + header_len] directly without JSON reserialization so any "
                "metadata tampering will break AES-GCM verification."
            ),
            "details": [
                {"label": "Nonce (Hex)", "value": nonce_hex},
                {"label": "Ciphertext Size", "value": f"{ciphertext_len:,} bytes"},
                {"label": "GCM Tag Size", "value": f"{GCM_TAG_LENGTH} bytes"},
            ],
        },
        {
            "step": 6,
            "id": "aes_gcm_decryption",
            "title": "AES-256-GCM Decryption",
            "status": "pending",
            "summary": "Executes AES-256-GCM authenticated decryption in memory.",
            "beginner_explanation": (
                "Decrypts the payload candidate using the derived key and nonce while verifying integrity."
            ),
            "technical_explanation": (
                "Invokes cryptography.hazmat.primitives.ciphers.aead.AESGCM(key).decrypt(nonce, ciphertext_and_tag, aad)."
            ),
            "details": [
                {"label": "Cipher", "value": CIPHER_NAME},
                {
                    "label": "Measured Backend Time",
                    "value": f"{elapsed_ms:.2f} ms" if elapsed_ms is not None else "Pending",
                },
            ],
        },
        {
            "step": 7,
            "id": "validate_auth_tag",
            "title": "Validate Authentication Tag",
            "status": "pending",
            "summary": "Confirms the 16-byte GCM authentication tag and original_size match.",
            "beginner_explanation": (
                "Checks the cryptographic seal. If the password is wrong or a single byte changed, "
                "this check fails cleanly and nothing is decrypted."
            ),
            "technical_explanation": (
                "Any InvalidTag raises DecryptionFailedError with the uniform generic message (zero failure oracle), "
                "followed by post-auth len(plaintext) == original_size verification."
            ),
            "details": [
                {"label": "Expected Plaintext Size", "value": f"{orig_size:,} bytes" if parsed is not None else "Pending"},
                {"label": "Authentication Tag", "value": f"{GCM_TAG_LENGTH} bytes (128 bits)"},
            ],
        },
        {
            "step": 8,
            "id": "recover_original",
            "title": "Recover Original File",
            "status": "pending",
            "summary": f'Authenticated download ready: "{orig_name}" ({orig_size:,} bytes).',
            "beginner_explanation": (
                "Only after authentication passes does CryptX restore your original file and filename."
            ),
            "technical_explanation": (
                "Re-sanitizes original_filename via sanitize_filename() and returns plaintext only upon complete "
                "AES-GCM + size verification. Never returns unauthenticated bytes."
            ),
            "details": [
                {"label": "Restored Filename", "value": orig_name},
                {"label": "Restored Size", "value": f"{orig_size:,} bytes" if parsed is not None else "Blocked"},
            ],
        },
    ]


def decrypt_and_visualize(
    *,
    package_bytes: bytes,
    password: str,
    raw_upload_filename: str,
) -> VisualizerDecryptOutcome:
    """
    Validate, parse, and attempt authenticated decryption via crypto.decrypt_package(),
    returning honest stage-by-stage telemetry and zero plaintext on any failure.
    """
    upload_name = sanitize_filename(raw_upload_filename)
    package_size = len(package_bytes)

    # Validate password bounds identically to crypto.decrypt_package() first.
    try:
        validate_decryption_password(password)
    except CryptXError as exc:
        steps = _decrypt_steps_blueprint(upload_name=upload_name, package_size=package_size)
        steps[0]["status"] = "completed"
        steps[1]["status"] = "skipped"
        steps[1]["summary"] = "Skipped because decryption password failed basic boundary checks."
        steps[2]["status"] = "skipped"
        steps[3]["status"] = "failed"
        steps[3]["summary"] = exc.user_message
        for idx in range(4, 7):
            steps[idx]["status"] = "blocked"
            steps[idx]["summary"] = "Blocked: supply a valid non-empty UTF-8 password."
        steps[7]["status"] = "blocked"
        steps[7]["summary"] = "No plaintext released."
        return VisualizerDecryptOutcome(
            success=False,
            status_code=exc.status_code,
            error_code=exc.code,
            error_message=exc.user_message,
            visualization={
                "mode": "decrypt",
                "outcome": "failed",
                "failed_stage": 4,
                "failure_code": exc.code,
                "failure_message": exc.user_message,
                "input": {"filename": upload_name, "size_bytes": package_size},
                "steps": steps,
            },
        )

    # Step 2/3 pre-KDF package inspection using the canonical format parser.
    try:
        parsed = parse_package(package_bytes)
    except CryptXError as exc:
        prefix_info = _inspect_invalid_prefix(package_bytes)
        steps = _decrypt_steps_blueprint(upload_name=upload_name, package_size=package_size)
        steps[0]["status"] = "completed"
        steps[1]["status"] = "failed"
        steps[1]["summary"] = f"Rejected pre-KDF ({exc.code}): {exc.user_message}"
        steps[1]["details"] = [
            {"label": "Magic Valid?", "value": "Yes" if prefix_info["magic_valid"] else "No"},
            {"label": "Magic Prefix Hex", "value": prefix_info["magic_hex_prefix"] or "(empty)"},
            {
                "label": "Declared Header Length",
                "value": (
                    f"{prefix_info['declared_header_bytes']} B"
                    if prefix_info["declared_header_bytes"] is not None
                    else "Unavailable"
                ),
            },
            {"label": "Rejection Code", "value": exc.code},
        ]
        for idx in range(2, 7):
            steps[idx]["status"] = "blocked"
            steps[idx]["summary"] = "Blocked prior to Argon2id key derivation due to invalid container header."
        steps[7]["status"] = "blocked"
        steps[7]["summary"] = "No plaintext released."
        return VisualizerDecryptOutcome(
            success=False,
            status_code=exc.status_code,
            error_code=exc.code,
            error_message=exc.user_message,
            visualization={
                "mode": "decrypt",
                "outcome": "failed",
                "failed_stage": 2,
                "failure_code": exc.code,
                "failure_message": exc.user_message,
                "input": {"filename": upload_name, "size_bytes": package_size},
                "prefix_diagnostics": prefix_info,
                "steps": steps,
            },
        )

    # Real container metadata extracted cleanly; now invoke canonical crypto.decrypt_package().
    header_length = len(parsed.aad) - PREFIX_SIZE
    header_len_hex = package_bytes[len(MAGIC) : PREFIX_SIZE].hex()
    ciphertext_length = len(parsed.ciphertext_and_tag) - GCM_TAG_LENGTH
    container = _build_container_layout(
        header_length=header_length,
        ciphertext_length=ciphertext_length,
        tag_length=GCM_TAG_LENGTH,
        package_size=package_size,
        header_len_bytes_hex=header_len_hex,
        header_metadata=parsed.header,
    )

    t_start = time.perf_counter()
    try:
        dec_result = decrypt_package(package_bytes=package_bytes, password_bytes=password)
    except DecryptionFailedError as exc:
        elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        steps = _decrypt_steps_blueprint(
            upload_name=upload_name,
            package_size=package_size,
            parsed=parsed,
            elapsed_ms=elapsed_ms,
        )
        for idx in range(0, 5):
            steps[idx]["status"] = "completed"
        steps[5]["status"] = "failed"
        steps[5]["summary"] = "AES-256-GCM decryption failed tag verification."
        steps[6]["status"] = "failed"
        steps[6]["summary"] = DECRYPTION_FAILED_MESSAGE
        steps[7]["status"] = "blocked"
        steps[7]["summary"] = "Blocked: zero unauthenticated plaintext released."
        return VisualizerDecryptOutcome(
            success=False,
            status_code=exc.status_code,
            error_code=exc.code,
            error_message=exc.user_message,
            visualization={
                "mode": "decrypt",
                "outcome": "failed",
                "elapsed_ms": elapsed_ms,
                "failed_stage": 7,
                "failure_code": exc.code,
                "failure_message": exc.user_message,
                "input": {"filename": upload_name, "size_bytes": package_size},
                "cryptographic_parameters": {
                    "cipher": CIPHER_NAME,
                    "kdf": parsed.header["kdf"],
                    "salt_hex": parsed.salt.hex(),
                    "nonce_hex": parsed.nonce.hex(),
                    "derived_key_bits": parsed.header["kdf"]["output_length"] * 8,
                    "derived_key_exposed": False,
                    "tag_bytes": GCM_TAG_LENGTH,
                },
                "container": container,
                "steps": steps,
            },
        )
    except CryptXError as exc:
        elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        steps = _decrypt_steps_blueprint(
            upload_name=upload_name,
            package_size=package_size,
            parsed=parsed,
            elapsed_ms=elapsed_ms,
        )
        for idx in range(0, 6):
            steps[idx]["status"] = "completed"
        steps[6]["status"] = "failed"
        steps[6]["summary"] = exc.user_message
        steps[7]["status"] = "blocked"
        steps[7]["summary"] = "Blocked: metadata verification failed."
        return VisualizerDecryptOutcome(
            success=False,
            status_code=exc.status_code,
            error_code=exc.code,
            error_message=exc.user_message,
            visualization={
                "mode": "decrypt",
                "outcome": "failed",
                "elapsed_ms": elapsed_ms,
                "failed_stage": 7,
                "failure_code": exc.code,
                "failure_message": exc.user_message,
                "input": {"filename": upload_name, "size_bytes": package_size},
                "container": container,
                "steps": steps,
            },
        )

    elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
    steps = _decrypt_steps_blueprint(
        upload_name=upload_name,
        package_size=package_size,
        parsed=parsed,
        elapsed_ms=elapsed_ms,
    )
    for step in steps:
        step["status"] = "completed"
    steps[5]["summary"] = (
        f"Decrypted and authenticated {dec_result.original_size:,} plaintext bytes via AES-256-GCM."
    )
    steps[6]["summary"] = (
        f"16-byte authentication tag and original_size ({dec_result.original_size:,} B) verified."
    )
    steps[7]["summary"] = (
        f'Original file "{dec_result.filename}" ({dec_result.original_size:,} bytes) recovered safely.'
    )

    return VisualizerDecryptOutcome(
        success=True,
        decryption_result=dec_result,
        visualization={
            "mode": "decrypt",
            "outcome": "success",
            "elapsed_ms": elapsed_ms,
            "input": {"filename": upload_name, "size_bytes": package_size},
            "cryptographic_parameters": {
                "cipher": CIPHER_NAME,
                "kdf": parsed.header["kdf"],
                "salt_hex": parsed.salt.hex(),
                "nonce_hex": parsed.nonce.hex(),
                "derived_key_bits": parsed.header["kdf"]["output_length"] * 8,
                "derived_key_exposed": False,
                "tag_bytes": GCM_TAG_LENGTH,
            },
            "container": container,
            "output": {
                "filename": dec_result.filename,
                "size_bytes": dec_result.original_size,
                "media_type": dec_result.media_type or "application/octet-stream",
            },
            "steps": steps,
        },
    )
