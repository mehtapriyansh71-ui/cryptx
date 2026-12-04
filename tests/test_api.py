"""Tests for CryptX page routes, health endpoint, static assets, and Phase 4 APIs."""

from __future__ import annotations

import io
import json
import os
import struct

import pytest

from crypto.encryption import encrypt_bytes
from crypto.file_format import MAGIC, parse_package
from crypto.validators import DECRYPTION_FAILED_MESSAGE, MAX_PLAINTEXT_BYTES


def test_home_route_returns_ok(client):
    """GET / renders the CryptX dashboard with HTTP 200 and expected security headers."""
    response = client.get("/")

    assert response.status_code == 200
    assert b"Your Files. Protected." in response.data
    assert response.headers.get("X-Content-Type-Options") == "nosniff"
    assert response.headers.get("X-Frame-Options") == "DENY"


def test_health_route_returns_expected_json(client):
    """GET /health returns the PRD-specified health status payload."""
    response = client.get("/health")

    assert response.status_code == 200
    assert response.get_json() == {"status": "ok", "application": "CryptX"}


@pytest.mark.parametrize(
    ("path", "expected_text"),
    [
        ("/", b"Your Files. Protected."),
        ("/encrypt", b"Encrypt a File"),
        ("/decrypt", b"Decrypt a File"),
        ("/mathlab", b"Password Search-Space Calculator"),
        ("/math-lab", b"Caesar Cipher Demonstration"),
        ("/about", b"Discrete Mathematical Structures"),
    ],
)
def test_all_page_routes_render_successfully(client, path, expected_text):
    """All required CryptX pages render cleanly with HTTP 200."""
    response = client.get(path)

    assert response.status_code == 200
    assert expected_text in response.data
    assert b'href="/encrypt"' in response.data
    assert b'href="/decrypt"' in response.data
    assert b'href="/mathlab"' in response.data
    assert b'href="/about"' in response.data


@pytest.mark.parametrize(
    "asset_path",
    [
        "/static/css/style.css",
        "/static/images/cryptx-logo.svg",
        "/static/js/main.js",
        "/static/js/encrypt.js",
        "/static/js/decrypt.js",
        "/static/js/mathlab.js",
    ],
)
def test_static_assets_are_served(client, asset_path):
    """All frontend CSS, SVG, and JavaScript assets load with HTTP 200."""
    response = client.get(asset_path)

    assert response.status_code == 200
    assert len(response.data) > 0


# ---------------------------------------------------------------------------
# Phase 4 API Integration Tests
# ---------------------------------------------------------------------------


def _assert_no_cache_binary_download(response, expected_filename: str) -> None:
    assert response.status_code == 200
    assert response.mimetype == "application/octet-stream"
    assert response.headers.get("Cache-Control") == "no-store"
    assert response.headers.get("X-Content-Type-Options") == "nosniff"
    disposition = response.headers.get("Content-Disposition", "")
    assert disposition.startswith("attachment")
    assert expected_filename in disposition


def _assert_json_error(response, status_code: int, code: str) -> dict:
    assert response.status_code == status_code
    assert response.mimetype == "application/json"
    assert response.headers.get("Cache-Control") == "no-store"
    assert "Content-Disposition" not in response.headers
    payload = response.get_json()
    assert payload is not None
    assert payload["success"] is False
    assert payload["error"]["code"] == code
    assert isinstance(payload["error"]["message"], str) and payload["error"]["message"]
    return payload


def test_api_encrypt_and_decrypt_text_file_round_trip(client):
    original_bytes = b"CryptX Phase 4 confidential text document.\r\nLine 2.\r\n"
    password = "Strong-Passphrase-2026!"

    enc_resp = client.post(
        "/api/encrypt",
        data={
            "file": (io.BytesIO(original_bytes), "notes.txt"),
            "password": password,
        },
        content_type="multipart/form-data",
    )
    _assert_no_cache_binary_download(enc_resp, "notes.txt.cryptx")
    encrypted_bytes = enc_resp.data
    assert encrypted_bytes.startswith(MAGIC)

    dec_resp = client.post(
        "/api/decrypt",
        data={
            "file": (io.BytesIO(encrypted_bytes), "notes.txt.cryptx"),
            "password": password,
        },
        content_type="multipart/form-data",
    )
    _assert_no_cache_binary_download(dec_resp, "notes.txt")
    assert dec_resp.data == original_bytes


def test_api_encrypt_and_decrypt_pdf_binary_round_trip(client):
    pdf_bytes = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n" + os.urandom(64 * 1024) + b"\n%%EOF\n"
    password = "PDF-Protection-Key-2026"

    enc_resp = client.post(
        "/api/encrypt",
        data={
            "file": (io.BytesIO(pdf_bytes), "report.pdf", "application/pdf"),
            "password": password,
        },
        content_type="multipart/form-data",
    )
    _assert_no_cache_binary_download(enc_resp, "report.pdf.cryptx")

    dec_resp = client.post(
        "/api/decrypt",
        data={
            "file": (io.BytesIO(enc_resp.data), "report.pdf.cryptx"),
            "password": password,
        },
        content_type="multipart/form-data",
    )
    _assert_no_cache_binary_download(dec_resp, "report.pdf")
    assert dec_resp.data == pdf_bytes


def test_api_encrypt_and_decrypt_empty_file_round_trip(client):
    password = "Empty-File-Pass-2026"

    enc_resp = client.post(
        "/api/encrypt",
        data={
            "file": (io.BytesIO(b""), "empty.txt"),
            "password": password,
        },
        content_type="multipart/form-data",
    )
    _assert_no_cache_binary_download(enc_resp, "empty.txt.cryptx")

    dec_resp = client.post(
        "/api/decrypt",
        data={
            "file": (io.BytesIO(enc_resp.data), "empty.txt.cryptx"),
            "password": password,
        },
        content_type="multipart/form-data",
    )
    _assert_no_cache_binary_download(dec_resp, "empty.txt")
    assert dec_resp.data == b""


def test_api_decrypt_wrong_password_returns_generic_failure_and_no_plaintext(client):
    secret = b"TopSecretPlaintextNeverLeakOnFailure"
    package = encrypt_bytes(secret, "Correct-Password-2026", "secret.txt")

    resp = client.post(
        "/api/decrypt",
        data={
            "file": (io.BytesIO(package), "secret.txt.cryptx"),
            "password": "Wrong-Password-2026",
        },
        content_type="multipart/form-data",
    )
    payload = _assert_json_error(resp, 400, "DECRYPTION_FAILED")
    assert payload["error"]["message"] == DECRYPTION_FAILED_MESSAGE
    assert secret not in resp.data


def test_api_decrypt_modified_ciphertext_returns_generic_failure(client):
    secret = b"ProtectedPayloadBytes"
    password = "Correct-Password-2026"
    package = bytearray(encrypt_bytes(secret, password, "payload.bin"))
    parsed = parse_package(bytes(package))
    package[len(parsed.aad)] ^= 0xFF

    resp = client.post(
        "/api/decrypt",
        data={
            "file": (io.BytesIO(bytes(package)), "payload.bin.cryptx"),
            "password": password,
        },
        content_type="multipart/form-data",
    )
    payload = _assert_json_error(resp, 400, "DECRYPTION_FAILED")
    assert payload["error"]["message"] == DECRYPTION_FAILED_MESSAGE
    assert secret not in resp.data


def test_api_decrypt_modified_metadata_returns_generic_failure(client):
    secret = b"MetadataAuthProtected"
    password = "Correct-Password-2026"
    package = encrypt_bytes(secret, password, "notes.txt")
    parsed = parse_package(package)

    modified_header = dict(parsed.header)
    modified_header["original_filename"] = "notex.txt"
    header_bytes = json.dumps(modified_header, separators=(",", ":")).encode("utf-8")
    tampered = (
        MAGIC
        + struct.pack(">I", len(header_bytes))
        + header_bytes
        + parsed.ciphertext_and_tag
    )

    resp = client.post(
        "/api/decrypt",
        data={
            "file": (io.BytesIO(tampered), "notes.txt.cryptx"),
            "password": password,
        },
        content_type="multipart/form-data",
    )
    payload = _assert_json_error(resp, 400, "DECRYPTION_FAILED")
    assert payload["error"]["message"] == DECRYPTION_FAILED_MESSAGE
    assert secret not in resp.data


def test_api_missing_or_invalid_password_rejected(client):
    resp_missing = client.post(
        "/api/encrypt",
        data={"file": (io.BytesIO(b"hello"), "a.txt")},
        content_type="multipart/form-data",
    )
    _assert_json_error(resp_missing, 400, "INVALID_PASSWORD")

    resp_short = client.post(
        "/api/encrypt",
        data={"file": (io.BytesIO(b"hello"), "a.txt"), "password": "short"},
        content_type="multipart/form-data",
    )
    _assert_json_error(resp_short, 400, "INVALID_PASSWORD")

    package = encrypt_bytes(b"hello", "Valid-Pass-2026", "a.txt")
    resp_dec_missing = client.post(
        "/api/decrypt",
        data={"file": (io.BytesIO(package), "a.txt.cryptx")},
        content_type="multipart/form-data",
    )
    _assert_json_error(resp_dec_missing, 400, "INVALID_PASSWORD")

    resp_dec_empty = client.post(
        "/api/decrypt",
        data={"file": (io.BytesIO(package), "a.txt.cryptx"), "password": ""},
        content_type="multipart/form-data",
    )
    _assert_json_error(resp_dec_empty, 400, "INVALID_PASSWORD")


def test_api_missing_file_rejected(client):
    resp_enc = client.post(
        "/api/encrypt",
        data={"password": "Valid-Password-2026"},
        content_type="multipart/form-data",
    )
    _assert_json_error(resp_enc, 400, "NO_FILE")

    resp_enc_blank_name = client.post(
        "/api/encrypt",
        data={"file": (io.BytesIO(b""), ""), "password": "Valid-Password-2026"},
        content_type="multipart/form-data",
    )
    _assert_json_error(resp_enc_blank_name, 400, "NO_FILE")

    resp_dec = client.post(
        "/api/decrypt",
        data={"password": "Valid-Password-2026"},
        content_type="multipart/form-data",
    )
    _assert_json_error(resp_dec, 400, "NO_FILE")


def test_api_oversized_upload_returns_413_json(client):
    just_over_20m = b"A" * (MAX_PLAINTEXT_BYTES + 1)
    resp_exact = client.post(
        "/api/encrypt",
        data={
            "file": (io.BytesIO(just_over_20m), "huge.bin"),
            "password": "Valid-Password-2026",
        },
        content_type="multipart/form-data",
    )
    _assert_json_error(resp_exact, 413, "FILE_TOO_LARGE")

    above_content_length = b"B" * (MAX_PLAINTEXT_BYTES + 1024 * 1024)
    resp_req_limit = client.post(
        "/api/decrypt",
        data={
            "file": (io.BytesIO(above_content_length), "huge.cryptx"),
            "password": "Valid-Password-2026",
        },
        content_type="multipart/form-data",
    )
    _assert_json_error(resp_req_limit, 413, "FILE_TOO_LARGE")


def test_api_invalid_and_unsupported_packages_rejected(client):
    resp_bad = client.post(
        "/api/decrypt",
        data={
            "file": (io.BytesIO(b"NOT_A_CRYPTX_FILE_AT_ALL_1234567890"), "fake.cryptx"),
            "password": "Valid-Password-2026",
        },
        content_type="multipart/form-data",
    )
    _assert_json_error(resp_bad, 400, "INVALID_PACKAGE")

    pkg = encrypt_bytes(b"abc", "Valid-Password-2026", "a.txt")
    parsed = parse_package(pkg)
    hdr_v99 = dict(parsed.header)
    hdr_v99["format_version"] = 99
    hdr_bytes = json.dumps(hdr_v99, separators=(",", ":")).encode("utf-8")
    pkg_v99 = MAGIC + struct.pack(">I", len(hdr_bytes)) + hdr_bytes + parsed.ciphertext_and_tag

    resp_v99 = client.post(
        "/api/decrypt",
        data={
            "file": (io.BytesIO(pkg_v99), "v99.cryptx"),
            "password": "Valid-Password-2026",
        },
        content_type="multipart/form-data",
    )
    _assert_json_error(resp_v99, 400, "UNSUPPORTED_VERSION")


def test_api_filename_traversal_sanitized_on_encrypt_and_decrypt(client):
    password = "Traversal-Test-Pass-2026"
    payload = b"Safe content"

    enc_resp = client.post(
        "/api/encrypt",
        data={
            "file": (io.BytesIO(payload), "../../etc/passwd"),
            "password": password,
        },
        content_type="multipart/form-data",
    )
    _assert_no_cache_binary_download(enc_resp, "passwd.cryptx")
    disposition_enc = enc_resp.headers["Content-Disposition"]
    assert ".." not in disposition_enc
    assert "/" not in disposition_enc
    assert "\\" not in disposition_enc

    dec_resp = client.post(
        "/api/decrypt",
        data={
            "file": (io.BytesIO(enc_resp.data), "passwd.cryptx"),
            "password": password,
        },
        content_type="multipart/form-data",
    )
    _assert_no_cache_binary_download(dec_resp, "passwd")
    assert dec_resp.data == payload


def test_api_repeated_encryption_produces_distinct_packages(client):
    data_bytes = b"Identical plaintext"
    password = "Repeat-Password-2026"

    r1 = client.post(
        "/api/encrypt",
        data={"file": (io.BytesIO(data_bytes), "same.txt"), "password": password},
        content_type="multipart/form-data",
    )
    r2 = client.post(
        "/api/encrypt",
        data={"file": (io.BytesIO(data_bytes), "same.txt"), "password": password},
        content_type="multipart/form-data",
    )
    assert r1.status_code == 200 and r2.status_code == 200
    assert r1.data != r2.data


def test_api_unexpected_error_returns_safe_json_500(client, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("sensitive internal path C:/secret/key")

    monkeypatch.setattr("app.encrypt_bytes", boom)

    resp = client.post(
        "/api/encrypt",
        data={
            "file": (io.BytesIO(b"hello"), "safe.txt"),
            "password": "Valid-Password-2026",
        },
        content_type="multipart/form-data",
    )
    payload = _assert_json_error(resp, 500, "INTERNAL_ERROR")
    assert "C:/secret/key" not in payload["error"]["message"]
    assert "Traceback" not in resp.get_data(as_text=True)


def test_api_method_not_allowed_returns_json(client):
    resp = client.get("/api/encrypt")
    _assert_json_error(resp, 405, "METHOD_NOT_ALLOWED")
