"""Stage 7G comprehensive security, concurrency, cryptographic-edge, and config audit tests."""

from __future__ import annotations

import io
import json
import smtplib
import sqlite3
import struct
import threading

import pytest

from app import create_app
from crypto import encrypt_bytes
from sharing.cleanup import recover_interrupted_outbox
from sharing.email_service import (
    DevOutboxEmailTransport,
    MockEmailTransport,
    SmtpEmailTransport,
    UnconfiguredEmailTransport,
)
from sharing.models import ShareRepository


def _extract_auth_token(email_body: str) -> str:
    token_line = [ln for ln in email_body.splitlines() if "token=" in ln][0]
    return token_line.split("token=", 1)[1].strip()


def _extract_share_token(email_body: str) -> str:
    line = [ln for ln in email_body.splitlines() if "/share/" in ln][0].strip()
    return line.rsplit("/share/", 1)[1].strip()


def _sign_in(client, transport, email: str) -> str:
    csrf = client.get("/api/auth/csrf").get_json()["csrf_token"]
    assert (
        client.post(
            "/api/auth/request-link",
            json={"email": email},
            headers={"X-CSRF-Token": csrf},
        ).status_code
        == 200
    )
    tok = _extract_auth_token(transport.sent_messages[-1].text_body)
    ver = client.post(
        "/api/auth/verify",
        json={"token": tok},
        headers={"X-CSRF-Token": csrf},
    )
    assert ver.status_code == 200
    return ver.get_json()["csrf_token"]


def _share_pdf(client, csrf: str, *, filename: str = "audit.pdf", recipient: str = "bob@example.com"):
    res = client.post(
        "/api/shares",
        data={
            "file": (io.BytesIO(b"%PDF-1.4\nSecurity Test PDF\n%%EOF\n"), filename, "application/pdf"),
            "password": "correct-horse-battery-123",
            "recipients": recipient,
            "expiry_option": "7d",
            "allow_view": "true",
            "allow_download": "true",
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf},
    )
    assert res.status_code == 201
    return res.get_json()


def test_xss_prevention_and_csp_across_pages(sharing_app, mock_transport):
    """Filename XSS payloads are neutralized cleanly and pages enforce strict 'self' CSP."""
    alice = sharing_app.test_client()
    alice_csrf = _sign_in(alice, mock_transport, "alice@example.com")
    xss_name = "<img src=x onerror=alert(1)><script>alert(1)</script>.pdf"
    created = _share_pdf(alice, alice_csrf, filename=xss_name, recipient="bob@example.com")
    assert "<script>" not in created["file"]["original_filename"]
    assert "<" not in created["file"]["original_filename"]

    bob = sharing_app.test_client()
    bob_csrf = _sign_in(bob, mock_transport, "bob@example.com")
    inv_id = created["invitations"][0]["id"]
    assert (
        bob.post(f"/api/invitations/{inv_id}/open", json={}, headers={"X-CSRF-Token": bob_csrf}).status_code
        == 200
    )
    assert (
        bob.post(
            "/api/share/verify-password",
            json={"password": "correct-horse-battery-123"},
            headers={"X-CSRF-Token": bob_csrf},
        ).status_code
        == 200
    )

    # Also test Stored-XSS resistance if raw HTML tags were ever present in DB metadata
    with sharing_app.extensions["cryptx_db"].transaction() as conn:
        conn.execute(
            "UPDATE stored_files SET original_filename = ? WHERE id = ?",
            ('"><img src=x onerror=alert(1)><script>alert(1)</script>.pdf', created["file"]["id"]),
        )

    for page_client, path in ((alice, "/shared"), (bob, "/invitations"), (bob, "/share/access"), (bob, "/share/view")):
        resp = page_client.get(path)
        assert resp.status_code == 200
        html = resp.get_data(as_text=True)
        assert "<script>alert(1)</script>" not in html
        assert "<img src=x" not in html
        csp = resp.headers.get("Content-Security-Policy", "")
        assert "script-src 'self'" in csp
        assert "object-src 'none'" in csp


def test_sql_injection_inputs_parameterized_or_rejected_cleanly(sharing_app, mock_transport):
    """SQL injection payloads across routes, query params, and IDs cannot alter schema or bypass access."""
    alice = sharing_app.test_client()
    alice_csrf = _sign_in(alice, mock_transport, "alice@example.com")
    created = _share_pdf(alice, alice_csrf)
    valid_file_id = created["file"]["id"]

    sqli_inputs = [
        "1' OR '1'='1",
        "'; DROP TABLE share_invitations; --",
        "1 UNION SELECT id, email, 1, '', '', '' FROM users--",
    ]
    for payload in sqli_inputs:
        assert (
            alice.post(
                "/api/auth/request-link",
                json={"email": f"{payload}@example.com"},
                headers={"X-CSRF-Token": alice_csrf},
            ).status_code
            == 400
        )
        assert alice.get(f"/api/shared/files/{payload}").status_code in (400, 404)
        assert (
            alice.delete(f"/api/shares/{payload}", headers={"X-CSRF-Token": alice_csrf}).status_code
            in (400, 404)
        )
        assert alice.get(f"/api/shared/files?page={payload}").status_code == 400
        assert (
            alice.post(
                "/api/share/verify-password",
                json={"password": payload},
                headers={"X-CSRF-Token": alice_csrf},
            ).status_code
            in (400, 404)
        )

    # Confirm table and rows remain completely intact
    with sharing_app.extensions["cryptx_db"].connection() as conn:
        count = int(conn.execute("SELECT COUNT(*) FROM stored_files WHERE id = ?", (valid_file_id,)).fetchone()[0])
    assert count == 1


def test_csrf_enforced_on_every_state_changing_endpoint(sharing_app, mock_transport):
    """Every POST and DELETE endpoint under sharing blueprint requires valid CSRF validation."""
    owner = sharing_app.test_client()
    owner_csrf = _sign_in(owner, mock_transport, "alice@example.com")
    created = _share_pdf(owner, owner_csrf, recipient="bob@example.com")
    file_id = created["file"]["id"]
    inv_id = created["invitations"][0]["id"]

    recip = sharing_app.test_client()
    recip_csrf = _sign_in(recip, mock_transport, "bob@example.com")
    assert (
        recip.post(
            f"/api/invitations/{inv_id}/open", json={}, headers={"X-CSRF-Token": recip_csrf}
        ).status_code
        == 200
    )

    owner_mutations = [
        ("POST", "/api/auth/request-link", {"email": "test@example.com"}),
        ("POST", "/api/auth/verify", {"token": "invalid"}),
        ("POST", "/api/auth/rotate-session", {}),
        ("POST", "/api/auth/logout", {}),
        ("POST", "/api/shares", {}),
        ("POST", f"/api/shares/{file_id}/recipients", {"recipients": "x@example.com"}),
        ("POST", f"/api/shares/{file_id}/recipients/{inv_id}/reissue", {}),
        ("POST", f"/api/shares/{file_id}/recipients/{inv_id}/extend-expiry", {"expiry_option": "30d"}),
        ("POST", f"/api/shares/{file_id}/recipients/{inv_id}/revoke", {}),
        ("DELETE", f"/api/shares/{file_id}/recipients/{inv_id}", None),
        ("POST", f"/api/shares/{file_id}/delete", {}),
        ("DELETE", f"/api/shares/{file_id}", None),
    ]
    for method, path, body in owner_mutations:
        res = owner.open(path, method=method, json=body, headers={"X-CSRF-Token": "forged-csrf-token"})
        assert res.status_code == 403, f"CSRF check missed for {method} {path}"
        assert res.get_json()["error"]["code"] == "CSRF_INVALID"

    recip_mutations = [
        ("POST", f"/api/invitations/{inv_id}/open", {}),
        ("POST", "/api/share/request-verification", {"email": "bob@example.com"}),
        ("POST", "/api/share/verify-email", {"email": "bob@example.com", "code": "ABCD2345"}),
        ("POST", "/api/share/verify-account", {}),
        ("POST", "/api/share/verify-password", {"password": "correct-horse-battery-123"}),
        ("POST", "/api/share/view", {"password": "correct-horse-battery-123"}),
        ("POST", "/api/share/download", {"password": "correct-horse-battery-123"}),
    ]
    for method, path, body in recip_mutations:
        res = recip.open(path, method=method, json=body)
        assert res.status_code == 403, f"CSRF check missed for {method} {path}"
        assert res.get_json()["error"]["code"] == "CSRF_INVALID"


def test_open_redirects_blocked_on_all_landing_routes(sharing_app, sharing_client, mock_transport):
    """Query parameters like next/redirect never induce external redirects on token landings."""
    alice = sharing_app.test_client()
    csrf = _sign_in(alice, mock_transport, "alice@example.com")
    _share_pdf(alice, csrf)
    share_tok = _extract_share_token(mock_transport.sent_messages[-1].text_body)

    for suffix in ("?next=https://evil.example", "?redirect=//evil.example/phish", "?next=javascript:alert(1)"):
        r1 = sharing_client.get(f"/share/{share_tok}{suffix}")
        assert r1.status_code == 302
        assert r1.headers["Location"] in ("/share/access", "http://localhost/share/access")

        r2 = sharing_client.get(f"/share/{share_tok}/view{suffix}")
        assert r2.status_code == 302
        assert r2.headers["Location"] in ("/share/view", "http://localhost/share/view")

        r3 = sharing_client.get(f"/share/verify-challenge?token=dummy1234567890&next=https://evil.example")
        assert r3.status_code == 302
        assert r3.headers["Location"] in ("/share/access", "http://localhost/share/access")


def test_rate_limit_ignores_xff_spoofing_and_throttles_verify_spraying(tmp_path):
    """Spoofed X-Forwarded-For headers cannot bypass IP rate limits across auth & verify routes."""
    transport = MockEmailTransport()
    app = create_app(
        test_config={
            "TESTING": True,
            "DATABASE_PATH": str(tmp_path / "xff.db"),
            "STORAGE_PATH": str(tmp_path / "xff_store"),
            "SECRET_KEY": "stage7g-rate-limit-secret-key-at-least-32-chars",
            "AUTH_IP_RATE_LIMIT_MAX": 4,
            "AUTH_RATE_LIMIT_MAX": 20,
        },
        transport_override=transport,
    )
    client = app.test_client()
    csrf = client.get("/api/auth/csrf").get_json()["csrf_token"]

    for i in range(4):
        res = client.post(
            "/api/auth/verify",
            json={"token": f"forged-spray-token-{i}-abcdefghijklm"},
            headers={"X-CSRF-Token": csrf, "X-Forwarded-For": f"198.51.100.{i + 1}"},
        )
        assert res.status_code == 400

    blocked = client.post(
        "/api/auth/verify",
        json={"token": "forged-spray-token-5-abcdefghijklm"},
        headers={"X-CSRF-Token": csrf, "X-Forwarded-For": "203.0.113.99"},
    )
    assert blocked.status_code == 429
    assert blocked.get_json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"


def test_production_fail_closed_configuration_and_secure_cookie_flags(tmp_path):
    """Production configuration requires strong secrets, disables dev mailbox, and enforces Secure cookies."""
    # 1. Missing or weak CRYPTX_SECRET_KEY fails closed at startup
    with pytest.raises(RuntimeError):
        create_app(
            test_config={
                "CRYPTX_ENV": "production",
                "DATABASE_PATH": str(tmp_path / "prod1.db"),
                "STORAGE_PATH": str(tmp_path / "prod1_store"),
                "SECRET_KEY": "",
            }
        )
    with pytest.raises(RuntimeError):
        create_app(
            test_config={
                "CRYPTX_ENV": "production",
                "DATABASE_PATH": str(tmp_path / "prod2.db"),
                "STORAGE_PATH": str(tmp_path / "prod2_store"),
                "SECRET_KEY": "too-short",
            }
        )

    # 2. Dev mailbox prohibited in production even if forced
    with pytest.raises(Exception):
        DevOutboxEmailTransport.assert_permitted(
            {
                "CRYPTX_ENV": "production",
                "HOST": "127.0.0.1",
                "PUBLIC_BASE_URL": "https://share.cryptx.example",
            }
        )

    # 3. Missing SMTP config in production defaults cleanly to unconfigured (503, never silent success)
    prod_app = create_app(
        test_config={
            "CRYPTX_ENV": "production",
            "DATABASE_PATH": str(tmp_path / "prod3.db"),
            "STORAGE_PATH": str(tmp_path / "prod3_store"),
            "PUBLIC_BASE_URL": "https://share.cryptx.example",
            "SECRET_KEY": "production-strong-key-exceeding-thirty-two-chars",
            "SESSION_COOKIE_SECURE": True,
            "SMTP_HOST": "",
            "MAIL_TRANSPORT": "",
        }
    )
    assert isinstance(prod_app.extensions["cryptx_transport"], UnconfiguredEmailTransport)

    # 4. SMTP with TLS disabled fails closed
    with pytest.raises(Exception):
        SmtpEmailTransport(
            host="smtp.example.com",
            port=25,
            from_email="noreply@example.com",
            use_tls=False,
            use_ssl=False,
        )

    # 5. All Set-Cookie headers carry Secure, HttpOnly, SameSite=Lax under production HTTPS
    mock = MockEmailTransport()
    secure_app = create_app(
        test_config={
            "CRYPTX_ENV": "production",
            "DATABASE_PATH": str(tmp_path / "prod4.db"),
            "STORAGE_PATH": str(tmp_path / "prod4_store"),
            "PUBLIC_BASE_URL": "https://share.cryptx.example",
            "SECRET_KEY": "production-strong-key-exceeding-thirty-two-chars",
            "SESSION_COOKIE_SECURE": True,
        },
        transport_override=mock,
    )
    c = secure_app.test_client()
    r_csrf = c.get("/api/auth/csrf", base_url="https://share.cryptx.example")
    csrf = r_csrf.get_json()["csrf_token"]
    c.post(
        "/api/auth/request-link",
        json={"email": "sec@example.com"},
        headers={"X-CSRF-Token": csrf},
        base_url="https://share.cryptx.example",
    )
    tok = _extract_auth_token(mock.sent_messages[-1].text_body)
    r_ver = c.post(
        "/api/auth/verify",
        json={"token": tok},
        headers={"X-CSRF-Token": csrf},
        base_url="https://share.cryptx.example",
    )
    set_cookies = r_csrf.headers.getlist("Set-Cookie") + r_ver.headers.getlist("Set-Cookie")
    assert len(set_cookies) >= 2
    for cookie_hdr in set_cookies:
        lowered = cookie_hdr.lower()
        assert "httponly" in lowered
        assert "samesite=lax" in lowered
        assert "secure" in lowered


def test_toctou_concurrent_revocation_or_deletion_during_kdf_blocks_plaintext(
    sharing_app, mock_transport, monkeypatch
):
    """If recipient is revoked or file deleted mid-Argon2id, plaintext is discarded and access denied."""
    import sharing.access_control as ac_mod

    alice = sharing_app.test_client()
    alice_csrf = _sign_in(alice, mock_transport, "alice@example.com")
    created = _share_pdf(alice, alice_csrf, recipient="bob@example.com")
    file_id = created["file"]["id"]
    inv_id = created["invitations"][0]["id"]

    bob = sharing_app.test_client()
    bob_csrf = _sign_in(bob, mock_transport, "bob@example.com")
    bob.post(f"/api/invitations/{inv_id}/open", json={}, headers={"X-CSRF-Token": bob_csrf})
    bob.post(
        "/api/share/verify-password",
        json={"password": "correct-horse-battery-123"},
        headers={"X-CSRF-Token": bob_csrf},
    )

    real_decrypt = ac_mod.decrypt_package
    share_repo: ShareRepository = sharing_app.extensions["cryptx_share_repo"]

    # Simulate another request revoking Bob right while Argon2id completes on /api/share/view
    def _decrypt_and_revoke(**kwargs):
        out = real_decrypt(**kwargs)
        with sharing_app.test_request_context():
            owner_row = sharing_app.extensions["cryptx_identity_repo"].get_user_by_email("alice@example.com")
            share_repo.revoke_recipient_invitation(
                file_id=file_id,
                invitation_id=inv_id,
                owner_id=owner_row.id,
            )
        return out

    monkeypatch.setattr(ac_mod, "decrypt_package", _decrypt_and_revoke)
    race_res = bob.post(
        "/api/share/view",
        json={"password": "correct-horse-battery-123"},
        headers={"X-CSRF-Token": bob_csrf},
    )
    monkeypatch.undo()

    assert race_res.status_code == 404
    assert b"Security Test PDF" not in race_res.get_data()
    events = share_repo.list_access_events(inv_id)
    assert not any(ev.event_type == "VIEW_GRANTED" for ev in events)


def test_concurrent_sqlite_challenge_consumption_and_smtp_ambiguity_recovery(
    sharing_app, mock_transport, fake_clock
):
    """Concurrent single-use challenge consumption yields strictly one winner; ambiguous SMTP failure rotates."""
    repo = sharing_app.extensions["cryptx_identity_repo"]
    challenge, _out, raw_tok, _code = repo.create_challenge_with_outbox(
        purpose="account_auth",
        target_email="race@example.com",
        email_type="auth_verification",
        subject="Race Check",
        ttl_seconds=900,
        max_attempts=5,
        hmac_secret=sharing_app.extensions["cryptx_auth"].secret_key,
    )

    outcomes: list[str] = []
    lock = threading.Lock()
    barrier = threading.Barrier(2)

    def _consume_worker():
        barrier.wait()
        try:
            repo.consume_challenge_by_token(purpose="account_auth", raw_token=raw_tok)
            with lock:
                outcomes.append("won")
        except Exception as exc:
            with lock:
                outcomes.append(type(exc).__name__)

    t1 = threading.Thread(target=_consume_worker)
    t2 = threading.Thread(target=_consume_worker)
    t1.start()
    t2.start()
    t1.join(timeout=5)
    t2.join(timeout=5)

    assert outcomes.count("won") == 1
    assert outcomes.count("ChallengeError") == 1

    # Ambiguous SMTP drop after remote accept -> delivery_failed honestly; crash recovery rotates token cleanly
    alice = sharing_app.test_client()
    csrf = _sign_in(alice, mock_transport, "alice@example.com")
    mock_transport.queue_failure(smtplib.SMTPServerDisconnected("Connection lost waiting for RCPT ACK"))
    res = alice.post(
        "/api/shares",
        data={
            "file": (io.BytesIO(b"%PDF-1.4\nAmbiguity\n%%EOF\n"), "ambig.pdf", "application/pdf"),
            "password": "correct-horse-battery-123",
            "recipients": "bob@example.com",
            "expiry_option": "7d",
            "allow_view": "true",
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf},
    )
    assert res.status_code == 503
    inv_id = res.get_json()["invitations"][0]["id"]

    # Simulate interrupted pending retry row left stale -> recovery rotates token without unstored raw secrets
    with sharing_app.extensions["cryptx_db"].transaction() as conn:
        conn.execute(
            "UPDATE email_outbox SET status = 'pending', updated_at = '2020-01-01T00:00:00.000000Z' WHERE share_id = ?",
            (inv_id,),
        )
    summary = recover_interrupted_outbox(
        db=sharing_app.extensions["cryptx_db"],
        transport=mock_transport,
        public_base_url="https://share.cryptx.test",
        hmac_secret=sharing_app.extensions["cryptx_auth"].secret_key,
        pending_grace_seconds=60,
        ttl_seconds=900,
        max_attempts=5,
        clock=fake_clock,
    )
    assert len(summary.delivered_new_outbox_ids) == 1


def test_cryptx_package_tamper_vectors_via_decrypt_api(client):
    """All malformed/tampered .cryptx vectors reject safely on /api/decrypt with zero leaked secrets."""
    pw = "strong-test-password-1234"
    valid_pkg = bytearray(encrypt_bytes(b"%PDF-1.4\nTamperCheck\n%%EOF", pw, "check.pdf", "application/pdf"))
    hdr_len = struct.unpack(">I", valid_pkg[8:12])[0]
    hdr_end = 12 + hdr_len

    # 1. Altered magic bytes
    bad_magic = bytearray(valid_pkg)
    bad_magic[0:6] = b"EVILXX"
    # 2. Unsupported version in JSON
    hdr_obj = json.loads(valid_pkg[12:hdr_end].decode("utf-8"))
    ver_obj = dict(hdr_obj, format_version=2)
    ver_hdr = json.dumps(ver_obj, separators=(",", ":")).encode("utf-8")
    bad_ver = b"CRYPTX\r\n" + struct.pack(">I", len(ver_hdr)) + ver_hdr + bytes(valid_pkg[hdr_end:])
    # 3. Trailing / flipped GCM tag byte
    bad_tag = bytearray(valid_pkg)
    bad_tag[-1] ^= 0x01
    # 4. Ciphertext truncated below 16-byte tag
    trunc = bytes(valid_pkg[:hdr_end + 10])
    # 5. Tampered authenticated filename inside header without re-encrypting
    tampered_hdr = json.loads(valid_pkg[12:hdr_end].decode("utf-8"))
    tampered_hdr["original_filename"] = "evil.exe"
    tampered_bytes = json.dumps(tampered_hdr, separators=(",", ":")).encode("utf-8")
    tampered_meta = b"CRYPTX\r\n" + struct.pack(">I", len(tampered_bytes)) + tampered_bytes + bytes(valid_pkg[hdr_end:])
    # 6. Non-standard NaN JSON constant in header
    nan_hdr = b'{"format_version":NaN}'
    bad_json = b"CRYPTX\r\n" + struct.pack(">I", len(nan_hdr)) + nan_hdr + bytes(valid_pkg[hdr_end:])

    for mutant in (bytes(bad_magic), bad_ver, bytes(bad_tag), trunc, tampered_meta, bad_json):
        res = client.post(
            "/api/decrypt",
            data={"file": (io.BytesIO(mutant), "mutant.cryptx"), "password": pw},
            content_type="multipart/form-data",
        )
        assert res.status_code == 400
        err_json = res.get_json()
        assert err_json["success"] is False
        assert pw not in str(err_json)
        assert "TamperCheck" not in res.get_data(as_text=True)
