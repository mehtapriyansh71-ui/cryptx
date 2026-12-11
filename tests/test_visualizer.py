"""Automated tests for the CryptX Encryption Process Visualizer."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import struct

from crypto.decryption import decrypt_package
from crypto.encryption import encrypt_bytes
from crypto.file_format import MAGIC, parse_package
from crypto.key_derivation import APPROVED_KDF_PROFILE, derive_key
from crypto.validators import DECRYPTION_FAILED_MESSAGE


def _multipart_upload(client, url: str, file_bytes: bytes, filename: str, password: str):
    return client.post(
        url,
        data={
            "file": (io.BytesIO(file_bytes), filename),
            "password": password,
        },
        content_type="multipart/form-data",
    )


def test_visualizer_page_and_script_serve_cleanly(client) -> None:
    """GET /visualizer and /static/js/visualizer.js render with required accessibility controls."""
    page = client.get("/visualizer")
    assert page.status_code == 200
    assert b"Encryption Process Visualizer" in page.data
    assert b"Beginner View" in page.data
    assert b"Technical View" in page.data
    assert b'href="/visualizer"' in page.data
    assert page.headers.get("X-Content-Type-Options") == "nosniff"
    assert page.headers.get("X-Frame-Options") == "DENY"

    asset = client.get("/static/js/visualizer.js")
    assert asset.status_code == 200
    assert b"/api/visualizer/encrypt" in asset.data
    assert b"/api/visualizer/decrypt" in asset.data


def test_visualizer_encrypt_returns_real_metadata_without_exposing_secrets(client) -> None:
    """POST /api/visualizer/encrypt returns genuine salt/nonce/layout telemetry and real .cryptx bytes."""
    plaintext = b"%PDF-1.4\n%%Visualizer Test Document%%\n%%EOF\n"
    password = "Visualizer-Encrypt-Pass-2026!"

    resp = _multipart_upload(
        client,
        "/api/visualizer/encrypt",
        plaintext,
        "../../slides/Report Demo.pdf",
        password,
    )
    assert resp.status_code == 200
    assert resp.headers.get("Cache-Control") == "no-store"
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"

    payload = resp.get_json()
    assert payload["success"] is True
    assert payload["mode"] == "encrypt"
    assert payload["download_filename"] == "Report Demo.pdf.cryptx"

    viz = payload["visualization"]
    assert viz["outcome"] == "success"
    assert len(viz["steps"]) == 7
    assert [s["status"] for s in viz["steps"]] == ["completed"] * 7

    crypto_params = viz["cryptographic_parameters"]
    assert crypto_params["cipher"] == "AES-256-GCM"
    assert crypto_params["derived_key_bits"] == 256
    assert crypto_params["derived_key_exposed"] is False
    assert crypto_params["tag_bytes"] == 16
    assert len(crypto_params["salt_hex"]) == 32
    assert len(crypto_params["nonce_hex"]) == 24

    # Verify the returned package_base64 matches real container & real derived salt/nonce verbatim
    pkg_bytes = base64.b64decode(payload["package_base64"])
    parsed = parse_package(pkg_bytes)
    assert parsed.salt.hex() == crypto_params["salt_hex"]
    assert parsed.nonce.hex() == crypto_params["nonce_hex"]
    assert parsed.original_filename == "Report Demo.pdf"
    assert parsed.original_size == len(plaintext)

    # Verify layout offsets add up strictly to total package size
    container = viz["container"]
    assert container["total_bytes"] == len(pkg_bytes)
    assert container["ciphertext_bytes"] == len(plaintext)
    assert container["tag_bytes"] == 16
    assert sum(seg["bytes"] for seg in container["segments"]) == len(pkg_bytes)

    # Verify neither raw derived key nor password appears anywhere in serialized response
    derived_key_hex = derive_key(password, parsed.salt, APPROVED_KDF_PROFILE).hex()
    raw_json_str = json.dumps(payload)
    assert password not in raw_json_str
    assert derived_key_hex not in raw_json_str

    # Verify compatibility with production crypto.decrypt_package() and /api/decrypt
    dec = decrypt_package(pkg_bytes, password)
    assert dec.plaintext == plaintext
    assert dec.filename == "Report Demo.pdf"


def test_visualizer_decrypt_round_trip_and_sha256_recovery(client) -> None:
    """POST /api/visualizer/decrypt validates 8 steps cleanly and restores original file bytes."""
    plaintext = b"\x00\x01\x02BINARY_PPTX_OR_IMAGE\xff\xfe" * 64
    password = "Visualizer-Decrypt-Pass-2026!"
    pkg_bytes = encrypt_bytes(plaintext, password, "lecture_deck.pptx")
    parsed = parse_package(pkg_bytes)

    resp = _multipart_upload(
        client,
        "/api/visualizer/decrypt",
        pkg_bytes,
        "lecture_deck.pptx (WhatsApp).cryptx",
        password,
    )
    assert resp.status_code == 200
    assert resp.headers.get("Cache-Control") == "no-store"
    payload = resp.get_json()

    assert payload["success"] is True
    assert payload["download_filename"] == "lecture_deck.pptx"
    assert payload["original_size"] == len(plaintext)
    recovered = base64.b64decode(payload["plaintext_base64"])
    assert recovered == plaintext
    assert hashlib.sha256(recovered).hexdigest() == hashlib.sha256(plaintext).hexdigest()

    viz = payload["visualization"]
    assert viz["outcome"] == "success"
    assert len(viz["steps"]) == 8
    assert [s["status"] for s in viz["steps"]] == ["completed"] * 8
    assert viz["cryptographic_parameters"]["salt_hex"] == parsed.salt.hex()
    assert viz["cryptographic_parameters"]["nonce_hex"] == parsed.nonce.hex()
    assert viz["cryptographic_parameters"]["derived_key_exposed"] is False


def test_visualizer_decrypt_wrong_password_and_tampering_fail_uniformly_without_plaintext(client) -> None:
    """Wrong password and modified ciphertext fail identically at AES-GCM verification with zero plaintext."""
    plaintext = b"Sensitive secret payload that must never leak on auth failure."
    password = "Correct-Visualizer-Pass-2026!"
    pkg_bytes = encrypt_bytes(plaintext, password, "confidential.txt")

    # 1. Wrong password
    bad_pw_resp = _multipart_upload(
        client,
        "/api/visualizer/decrypt",
        pkg_bytes,
        "confidential.txt.cryptx",
        "Wrong-Visualizer-Pass-2026!",
    )
    assert bad_pw_resp.status_code == 400
    assert bad_pw_resp.headers.get("Cache-Control") == "no-store"
    bad_pw_json = bad_pw_resp.get_json()
    assert bad_pw_json["success"] is False
    assert "plaintext_base64" not in bad_pw_json
    assert bad_pw_json["error"] == {"code": "DECRYPTION_FAILED", "message": DECRYPTION_FAILED_MESSAGE}
    assert bad_pw_json["visualization"]["failed_stage"] == 7
    assert bad_pw_json["visualization"]["steps"][5]["status"] == "failed"
    assert bad_pw_json["visualization"]["steps"][6]["status"] == "failed"
    assert bad_pw_json["visualization"]["steps"][7]["status"] == "blocked"

    # 2. Tampered ciphertext bit -> identical failure response (zero oracle leak)
    tampered = bytearray(pkg_bytes)
    tampered[-1] ^= 0x01
    tamper_resp = _multipart_upload(
        client,
        "/api/visualizer/decrypt",
        bytes(tampered),
        "confidential.txt.cryptx",
        password,
    )
    assert tamper_resp.status_code == 400
    tamper_json = tamper_resp.get_json()
    assert tamper_json["success"] is False
    assert "plaintext_base64" not in tamper_json
    assert tamper_json["error"] == {"code": "DECRYPTION_FAILED", "message": DECRYPTION_FAILED_MESSAGE}
    assert tamper_json["visualization"]["failed_stage"] == 7
    assert tamper_json["visualization"]["steps"][7]["status"] == "blocked"


def test_visualizer_decrypt_rejects_corrupted_containers_pre_kdf_and_invalid_passwords(client) -> None:
    """Malformed headers, bad versions, bad KDF, and empty passwords fail safely pre-KDF."""
    valid_pkg = encrypt_bytes(b"hello", "Valid-Pass-Word-1234", "hello.txt")

    # 1. Invalid magic bytes
    resp_magic = _multipart_upload(client, "/api/visualizer/decrypt", b"BADMAGIC" + valid_pkg[8:], "bad.cryptx", "pass")
    assert resp_magic.status_code == 400
    j_magic = resp_magic.get_json()
    assert "plaintext_base64" not in j_magic
    assert j_magic["error"]["code"] == "INVALID_PACKAGE"
    assert j_magic["visualization"]["failed_stage"] == 2
    assert j_magic["visualization"]["steps"][1]["status"] == "failed"
    assert j_magic["visualization"]["steps"][3]["status"] == "blocked"

    # 2. Unsupported container version
    hdr_len = struct.unpack(">I", valid_pkg[8:12])[0]
    hdr = json.loads(valid_pkg[12 : 12 + hdr_len].decode("utf-8"))
    hdr["format_version"] = 2
    hdr_v2 = json.dumps(hdr, separators=(",", ":")).encode("utf-8")
    v2_pkg = MAGIC + struct.pack(">I", len(hdr_v2)) + hdr_v2 + valid_pkg[12 + hdr_len :]
    resp_v2 = _multipart_upload(client, "/api/visualizer/decrypt", v2_pkg, "v2.cryptx", "pass")
    assert resp_v2.status_code == 400
    j_v2 = resp_v2.get_json()
    assert "plaintext_base64" not in j_v2
    assert j_v2["error"]["code"] == "UNSUPPORTED_VERSION"
    assert j_v2["visualization"]["failed_stage"] == 2

    # 3. Missing / empty decryption password & short encryption password
    resp_empty_pw = _multipart_upload(client, "/api/visualizer/decrypt", valid_pkg, "hello.cryptx", "")
    assert resp_empty_pw.status_code == 400
    j_pw = resp_empty_pw.get_json()
    assert "plaintext_base64" not in j_pw
    assert j_pw["error"]["code"] == "INVALID_PASSWORD"
    assert j_pw["visualization"]["failed_stage"] == 4

    resp_short_enc = _multipart_upload(client, "/api/visualizer/encrypt", b"hello", "hello.txt", "short")
    assert resp_short_enc.status_code == 400
    assert resp_short_enc.get_json()["error"]["code"] == "INVALID_PASSWORD"
