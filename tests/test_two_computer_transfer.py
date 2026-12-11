"""Two-computer isolated transfer simulation tests (Environment A -> Environment B)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct

import pytest

from app import create_app
from config import Config
from crypto.file_format import MAGIC
from sharing.email_service import MockEmailTransport


def _make_isolated_app(tmp_dir: Path, name: str):
    """Instantiate an isolated CryptX Flask instance simulating a separate computer."""
    inst_dir = tmp_dir / name / "instance"
    db_path = inst_dir / "cryptx.db"
    storage_dir = inst_dir / "storage"
    inst_dir.mkdir(parents=True, exist_ok=True)
    app = create_app(
        config_object=Config,
        test_config={
            "TESTING": True,
            "CRYPTX_ENV": "development",
            "SECRET_KEY": f"isolated-computer-{name}-secret-key-0123456789abcdef",
            "DATABASE_PATH": str(db_path),
            "STORAGE_PATH": str(storage_dir),
            "PUBLIC_BASE_URL": "http://127.0.0.1:5000",
        },
        transport_override=MockEmailTransport(),
    )
    app.extensions["cryptx_db"].initialize()
    return app


def _post_file(client, endpoint: str, file_bytes: bytes, filename: str, password: str):
    import io

    return client.post(
        endpoint,
        data={
            "file": (io.BytesIO(file_bytes), filename),
            "password": password,
        },
        content_type="multipart/form-data",
    )


def _sample_pdf_bytes() -> bytes:
    return (
        b"%PDF-1.4\n"
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n"
        b"%% CryptX Two-Computer Demo PDF Payload %%\n"
        b"%%EOF\n"
    )


def _sample_pptx_bytes() -> bytes:
    # Minimal PKZIP local header + XML slide marker representative of a binary .pptx OOXML container.
    return (
        b"PK\x03\x04\x14\x00\x06\x00\x08\x00\x00\x00!\x00"
        b"[Content_Types].xml"
        b"\x00\x01\x02\x03ppt/slides/slide1.xml\x00"
        + (b"CRYPTX_SLIDE_BINARY_" * 256)
        + b"PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    )


def test_two_computer_pdf_and_pptx_round_trip_with_sha256_and_filenames(tmp_path: Path) -> None:
    """
    Simulate Computer A encrypting a PDF and PPTX into .cryptx files, transferring them
    out-of-band (e.g., WhatsApp), and Computer B decrypting offline without shared DB/keys.
    """
    app_a = _make_isolated_app(tmp_path, "computer_a")
    app_b = _make_isolated_app(tmp_path, "computer_b")
    client_a = app_a.test_client()
    client_b = app_b.test_client()

    transfer_dir = tmp_path / "whatsapp_transfer"
    transfer_dir.mkdir()

    samples = [
        ("CS35 Lecture Notes.pdf", _sample_pdf_bytes(), "TwoComp-PDF-Secret-2026!"),
        ("Project Presentation (Final).pptx", _sample_pptx_bytes(), "TwoComp-PPTX-Secret-2026!"),
    ]

    for orig_name, orig_bytes, password in samples:
        orig_sha256 = hashlib.sha256(orig_bytes).hexdigest()

        # Sender Computer A encrypts and downloads .cryptx package.
        enc_resp = _post_file(client_a, "/api/encrypt", orig_bytes, orig_name, password)
        assert enc_resp.status_code == 200
        assert enc_resp.headers["Cache-Control"] == "no-store"
        assert f"{orig_name}.cryptx" in enc_resp.headers.get("Content-Disposition", "")
        cryptx_bytes = enc_resp.data
        assert cryptx_bytes.startswith(MAGIC)

        # Save transferred package (including a simulated messenger duplicate rename).
        transferred_path = transfer_dir / f"{orig_name}.cryptx"
        transferred_path.write_bytes(cryptx_bytes)
        renamed_copy = transfer_dir / f"{orig_name} (WhatsApp Copy).cryptx"
        renamed_copy.write_bytes(cryptx_bytes)

        # Recipient Computer B decrypts using only the transferred .cryptx file and shared password.
        dec_resp = _post_file(
            client_b,
            "/api/decrypt",
            renamed_copy.read_bytes(),
            renamed_copy.name,
            password,
        )
        assert dec_resp.status_code == 200
        assert dec_resp.headers["Cache-Control"] == "no-store"
        assert dec_resp.headers["X-Content-Type-Options"] == "nosniff"
        # Original sanitized filename & extension restored from authenticated AAD header.
        assert orig_name in dec_resp.headers.get("Content-Disposition", "")

        recovered_bytes = dec_resp.data
        assert recovered_bytes == orig_bytes
        assert hashlib.sha256(recovered_bytes).hexdigest() == orig_sha256

    # Decryption must not leave permanent plaintext files inside either computer's storage or instance.
    for comp in ("computer_a", "computer_b"):
        stored_names = [p.name for p in (tmp_path / comp).rglob("*") if p.is_file()]
        assert "CS35 Lecture Notes.pdf" not in stored_names
        assert "Project Presentation (Final).pptx" not in stored_names


def test_two_computer_failure_cases_prevent_download_on_computer_b(tmp_path: Path) -> None:
    """Wrong password, tampered ciphertext, corrupted header, and malformed packages fail cleanly on Computer B."""
    app_a = _make_isolated_app(tmp_path, "computer_a")
    app_b = _make_isolated_app(tmp_path, "computer_b")
    client_a = app_a.test_client()
    client_b = app_b.test_client()

    orig_bytes = _sample_pptx_bytes()
    pw = "Transfer-Integrity-Pass-987!"
    enc_resp = _post_file(client_a, "/api/encrypt", orig_bytes, "slides.pptx", pw)
    assert enc_resp.status_code == 200
    valid_pkg = enc_resp.data

    # 1. Wrong password on Computer B
    bad_pw = _post_file(client_b, "/api/decrypt", valid_pkg, "slides.pptx.cryptx", "Wrong-Transfer-Pass-987!")
    assert bad_pw.status_code == 400
    assert "Content-Disposition" not in bad_pw.headers
    assert bad_pw.get_json()["error"]["code"] == "DECRYPTION_FAILED"

    # 2. Modified ciphertext byte (flip last byte in ciphertext/tag region)
    tampered_ct = bytearray(valid_pkg)
    tampered_ct[-1] ^= 0x5A
    bad_ct = _post_file(client_b, "/api/decrypt", bytes(tampered_ct), "slides.pptx.cryptx", pw)
    assert bad_ct.status_code == 400
    assert "Content-Disposition" not in bad_ct.headers
    assert bad_ct.get_json()["error"]["code"] == "DECRYPTION_FAILED"

    # 3. Corrupted AAD header metadata (alter original_filename in JSON while updating header len cleanly)
    hdr_len = struct.unpack(">I", valid_pkg[8:12])[0]
    hdr_dict = json.loads(valid_pkg[12 : 12 + hdr_len].decode("utf-8"))
    hdr_dict["original_filename"] = "evil.exe"
    tampered_hdr_json = json.dumps(hdr_dict, separators=(",", ":")).encode("utf-8")
    tampered_hdr_pkg = (
        MAGIC + struct.pack(">I", len(tampered_hdr_json)) + tampered_hdr_json + valid_pkg[12 + hdr_len :]
    )
    bad_hdr = _post_file(client_b, "/api/decrypt", tampered_hdr_pkg, "slides.pptx.cryptx", pw)
    assert bad_hdr.status_code == 400
    assert "Content-Disposition" not in bad_hdr.headers
    assert bad_hdr.get_json()["error"]["code"] == "DECRYPTION_FAILED"

    # 4. Unsupported format_version & malformed package bytes
    hdr_v2 = dict(hdr_dict)
    hdr_v2["format_version"] = 2
    hdr_v2_json = json.dumps(hdr_v2, separators=(",", ":")).encode("utf-8")
    unsupported_pkg = MAGIC + struct.pack(">I", len(hdr_v2_json)) + hdr_v2_json + valid_pkg[12 + hdr_len :]
    bad_ver = _post_file(client_b, "/api/decrypt", unsupported_pkg, "slides.pptx.cryptx", pw)
    assert bad_ver.status_code == 400
    assert "Content-Disposition" not in bad_ver.headers
    assert bad_ver.get_json()["error"]["code"] == "UNSUPPORTED_VERSION"

    malformed = _post_file(client_b, "/api/decrypt", b"NOT_CRYPTX_DATA" * 4, "broken.cryptx", pw)
    assert malformed.status_code == 400
    assert "Content-Disposition" not in malformed.headers
    assert malformed.get_json()["error"]["code"] == "INVALID_PACKAGE"
