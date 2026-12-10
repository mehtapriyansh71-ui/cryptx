"""Stage 7D tests for secure invitations, verification, password gate, recovery, and URL safety."""

from __future__ import annotations

import io
import logging
import smtplib
import socket

import pytest

from sharing.cleanup import recover_interrupted_outbox
from sharing.models import IdentityRepository, ShareRepository
from sharing.storage import LocalPrivateStorage


def _extract_auth_token(email_body: str) -> tuple[str, str]:
    token_line = [ln for ln in email_body.splitlines() if "token=" in ln][0]
    raw_token = token_line.split("token=", 1)[1].strip()
    raw_code = email_body.split("One-Time Verification Code:\n", 1)[1].splitlines()[0].strip()
    return raw_token, raw_code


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
    tok, _code = _extract_auth_token(transport.sent_messages[-1].text_body)
    res = client.post(
        "/api/auth/verify",
        json={"token": tok},
        headers={"X-CSRF-Token": csrf},
    )
    assert res.status_code == 200
    return res.get_json()["csrf_token"]


def _share_upload(
    client,
    csrf: str,
    *,
    content: bytes = b"%PDF-1.4\nConfidential Document\n%%EOF",
    filename: str = "contract.pdf",
    password: str = "correct-horse-battery-123",
    recipients: str = "bob@example.com",
    expiry_option: str = "7d",
    custom_expires_at: str = "",
    allow_view: str = "true",
    allow_download: str = "false",
):
    data = {
        "file": (io.BytesIO(content), filename, "application/pdf"),
        "password": password,
        "recipients": recipients,
        "expiry_option": expiry_option,
        "allow_view": allow_view,
        "allow_download": allow_download,
    }
    if custom_expires_at:
        data["custom_expires_at"] = custom_expires_at
    return client.post(
        "/api/shares",
        data=data,
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf},
    )


def test_share_creation_unauth_unverified_and_cross_owner_idor(
    sharing_app, sharing_client, mock_transport
):
    """Verified owners create shares; unauth/unverified owners and cross-owner IDOR fail."""
    # Unauthenticated upload rejected cleanly with 401
    anon_res = sharing_client.post("/api/shares", data={})
    assert anon_res.status_code == 401

    # Unverified or suspended user in DB cannot share directly via service
    repo: IdentityRepository = sharing_app.extensions["cryptx_identity_repo"]
    with sharing_app.extensions["cryptx_db"].transaction() as conn:
        conn.execute(
            """
            INSERT INTO users (id, email, email_verified, created_at, last_login_at, account_status)
            VALUES ('unv-1', 'unverified@example.com', 0, '2026-01-01T00:00:00.000000Z', NULL, 'active')
            """
        )
    with pytest.raises(Exception) as exc_info:
        sharing_app.extensions["cryptx_file_service"].store_encrypted_upload(
            owner_id="unv-1",
            stream=io.BytesIO(b"nope"),
            filename="x.txt",
            password="strong-password-1234",
        )
    assert exc_info.value.status_code == 401

    # Alice signs in, creates a share; Bob (different verified owner) tries IDOR actions on Alice's file
    alice_client = sharing_app.test_client()
    bob_client = sharing_app.test_client()
    alice_csrf = _sign_in(alice_client, mock_transport, "alice@example.com")
    bob_csrf = _sign_in(bob_client, mock_transport, "bob.attacker@example.com")

    res = _share_upload(alice_client, alice_csrf, recipients="carol@example.com")
    assert res.status_code == 201
    body = res.get_json()
    assert body["success"] is True
    file_id = body["file"]["id"]
    inv_id = body["invitations"][0]["id"]

    # Cross-owner IDOR read, add recipient, reissue, and revoke all return 403
    assert bob_client.get(f"/api/shares/{file_id}/recipients").status_code == 403
    assert (
        bob_client.post(
            f"/api/shares/{file_id}/recipients",
            json={"recipients": "eve@example.com"},
            headers={"X-CSRF-Token": bob_csrf},
        ).status_code
        == 403
    )
    assert (
        bob_client.post(
            f"/api/shares/{file_id}/recipients/{inv_id}/reissue",
            headers={"X-CSRF-Token": bob_csrf},
        ).status_code
        == 403
    )
    assert (
        bob_client.post(
            f"/api/shares/{file_id}/recipients/{inv_id}/revoke",
            headers={"X-CSRF-Token": bob_csrf},
        ).status_code
        == 403
    )


def test_multiple_recipients_token_entropy_hash_only_storage_and_duplicates(
    sharing_app, sharing_client, mock_transport
):
    """Multi-recipient sharing mints independent >=256-bit hashed tokens and rejects duplicates."""
    alice_csrf = _sign_in(sharing_client, mock_transport, "alice@example.com")

    # Reject duplicate recipients inside initial batch
    dup_batch = _share_upload(
        sharing_client,
        alice_csrf,
        recipients="Bob@Example.com, bob@example.com",
    )
    assert dup_batch.status_code == 409
    assert dup_batch.get_json()["error"]["code"] == "DUPLICATE_INVITATION"

    # Valid multi-recipient share with mixed normalization
    res = _share_upload(
        sharing_client,
        alice_csrf,
        recipients="  Bob@Example.COM\n carol@example.org ; dave@example.net  ",
        password="super-secret-doc-pass-99",
    )
    assert res.status_code == 201
    payload = res.get_json()
    file_id = payload["file"]["id"]
    invs = payload["invitations"]
    assert [i["recipient_email"] for i in invs] == [
        "bob@example.com",
        "carol@example.org",
        "dave@example.net",
    ]

    # Each recipient received an email with >= 43-char (256-bit) unique raw token and NO password
    invite_emails = [m for m in mock_transport.sent_messages if "Secure Share" in m.subject]
    assert len(invite_emails) == 3
    tokens = [_extract_share_token(m.text_body) for m in invite_emails]
    assert len(set(tokens)) == 3
    assert all(len(t) >= 43 for t in tokens)
    for m in invite_emails:
        assert "super-secret-doc-pass-99" not in m.text_body

    # Adding already-active recipient again fails with 409 DUPLICATE_INVITATION
    dup_add = sharing_client.post(
        f"/api/shares/{file_id}/recipients",
        json={"recipients": "BOB@example.com"},
        headers={"X-CSRF-Token": alice_csrf},
    )
    assert dup_add.status_code == 409

    # Raw tokens & file password never appear anywhere in SQLite database bytes
    db_bytes = open(sharing_app.extensions["cryptx_db"].db_path, "rb").read()
    assert b"super-secret-doc-pass-99" not in db_bytes
    for t in tokens:
        assert t.encode("utf-8") not in db_bytes


def test_email_validation_and_expiry_validation(sharing_client, mock_transport, fake_clock):
    """Header-injection emails, malformed emails, bad permissions, and invalid expiries fail."""
    alice_csrf = _sign_in(sharing_client, mock_transport, "alice@example.com")

    for bad_recipient in ["bad-email", "evil\r\n@example.com", "a@localhost", "a@bad_domain.com"]:
        r = _share_upload(sharing_client, alice_csrf, recipients=bad_recipient)
        assert r.status_code == 400

    # Both permissions disabled rejected
    no_perm = _share_upload(
        sharing_client,
        alice_csrf,
        allow_view="false",
        allow_download="false",
    )
    assert no_perm.status_code == 400

    # Custom expiry in past or > 90 days rejected
    past_res = _share_upload(
        sharing_client,
        alice_csrf,
        expiry_option="custom",
        custom_expires_at="2020-01-01T00:00:00Z",
    )
    assert past_res.status_code == 400

    too_far_res = _share_upload(
        sharing_client,
        alice_csrf,
        expiry_option="custom",
        custom_expires_at="2035-01-01T00:00:00Z",
    )
    assert too_far_res.status_code == 400


def test_token_rotation_old_token_rejection_expiry_and_independent_revocation(
    sharing_app, sharing_client, mock_transport, fake_clock
):
    """Rotating invalidates old token; revoking one recipient leaves siblings & file intact."""
    owner_csrf = _sign_in(sharing_client, mock_transport, "owner@example.com")
    res = _share_upload(
        sharing_client,
        owner_csrf,
        recipients="bob@example.com, carol@example.com",
        expiry_option="1d",
    )
    assert res.status_code == 201
    data = res.get_json()
    file_id = data["file"]["id"]
    bob_inv = data["invitations"][0]
    carol_inv = data["invitations"][1]
    bob_tok_1 = _extract_share_token(
        [m for m in mock_transport.sent_messages if m.to_email == "bob@example.com"][-1].text_body
    )
    carol_tok = _extract_share_token(
        [m for m in mock_transport.sent_messages if m.to_email == "carol@example.com"][-1].text_body
    )

    # Rotate Bob's invitation token
    reissue = sharing_client.post(
        f"/api/shares/{file_id}/recipients/{bob_inv['id']}/reissue",
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert reissue.status_code == 200
    bob_tok_2 = _extract_share_token(mock_transport.sent_messages[-1].text_body)
    assert bob_tok_2 != bob_tok_1

    # Old token redirects to /share/access showing unavailable state
    bob_client = sharing_app.test_client()
    old_landing = bob_client.get(f"/share/{bob_tok_1}", follow_redirects=True)
    assert old_landing.status_code == 404
    assert b"unavailable, expired, or has been revoked" in old_landing.data

    # New token works and preserves Carol's grant independently
    new_landing = bob_client.get(f"/share/{bob_tok_2}", follow_redirects=True)
    assert new_landing.status_code == 200

    # Revoke Bob ONLY -> Bob immediately denied; Carol unaffected; underlying file still active!
    rev = sharing_client.post(
        f"/api/shares/{file_id}/recipients/{bob_inv['id']}/revoke",
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert rev.status_code == 200
    assert rev.get_json()["invitation"]["invitation_status"] == "revoked"

    assert bob_client.get("/api/share/access").status_code == 404
    assert bob_client.get(f"/share/{bob_tok_2}", follow_redirects=True).status_code == 404

    # Revoked invitation cannot be restored via reissue
    reissue_revoked = sharing_client.post(
        f"/api/shares/{file_id}/recipients/{bob_inv['id']}/reissue",
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert reissue_revoked.status_code == 404

    # Carol can STILL open her link cleanly!
    carol_client = sharing_app.test_client()
    assert carol_client.get(f"/share/{carol_tok}", follow_redirects=True).status_code == 200

    # Re-inviting Bob after prior revocation creates a fresh new grant cleanly
    reinvited = sharing_client.post(
        f"/api/shares/{file_id}/recipients",
        json={"recipients": "bob@example.com"},
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert reinvited.status_code == 201

    # Server-side expiry (1d = 86400s): advance past 86401s -> Carol is denied immediately
    fake_clock.advance(86405)
    assert carol_client.get("/api/share/access").status_code == 404
    assert carol_client.get(f"/share/{carol_tok}", follow_redirects=True).status_code == 404


def test_recipient_email_verification_binding_mismatch_limits_and_password_gate(
    sharing_app, sharing_client, mock_transport, fake_clock
):
    """Test challenge isolation, attempt lockouts, signed-in user check, and password gate."""
    sender_csrf = _sign_in(sharing_client, mock_transport, "sender@example.com")
    file_secret = b"Classified text bytes that Stage 7D must never return."
    doc_pw = "exact-shared-file-password-2026"

    share_res = _share_upload(
        sharing_client,
        sender_csrf,
        content=file_secret,
        filename="secret.txt",
        password=doc_pw,
        recipients="bob@example.com, carol@example.com",
    )
    assert share_res.status_code == 201
    bob_tok = _extract_share_token(
        [m for m in mock_transport.sent_messages if m.to_email == "bob@example.com"][-1].text_body
    )
    carol_tok = _extract_share_token(
        [m for m in mock_transport.sent_messages if m.to_email == "carol@example.com"][-1].text_body
    )

    bob_client = sharing_app.test_client()
    carol_client = sharing_app.test_client()

    # Recipient cannot skip email verification to try file password directly
    bob_client.get(f"/share/{bob_tok}")
    bob_csrf = bob_client.get("/api/auth/csrf").get_json()["csrf_token"]
    skip_email = bob_client.post(
        "/api/share/verify-password",
        json={"password": doc_pw},
        headers={"X-CSRF-Token": bob_csrf},
    )
    assert skip_email.status_code == 403

    # Requesting verification for wrong email (eve@example.com) returns generic 200 without emailing Eve
    before_count = len(mock_transport.sent_messages)
    mismatch_req = bob_client.post(
        "/api/share/request-verification",
        json={"email": "eve@example.com"},
        headers={"X-CSRF-Token": bob_csrf},
    )
    assert mismatch_req.status_code == 200
    assert len(mock_transport.sent_messages) == before_count

    # Matching email sends a recipient_verify challenge bound to Bob's share_id
    ok_req = bob_client.post(
        "/api/share/request-verification",
        json={"email": "BOB@Example.COM"},
        headers={"X-CSRF-Token": bob_csrf},
    )
    assert ok_req.status_code == 200
    assert len(mock_transport.sent_messages) == before_count + 1
    chal_tok, chal_code = _extract_auth_token(mock_transport.sent_messages[-1].text_body)

    # Challenge bound to Bob's share_id CANNOT be consumed against Carol's share context OR /api/auth/verify!
    carol_client.get(f"/share/{carol_tok}")
    carol_csrf = carol_client.get("/api/auth/csrf").get_json()["csrf_token"]
    cross_share_token = carol_client.post(
        "/api/share/verify-email",
        json={"token": chal_tok},
        headers={"X-CSRF-Token": carol_csrf},
    )
    assert cross_share_token.status_code == 400
    cross_purpose_login = bob_client.post(
        "/api/auth/verify",
        json={"token": chal_tok},
        headers={"X-CSRF-Token": bob_csrf},
    )
    assert cross_purpose_login.status_code == 400

    # Wrong OTP code increments attempts; 5 wrong attempts lock out Bob's challenge
    for _ in range(5):
        bad_otp = bob_client.post(
            "/api/share/verify-email",
            json={"email": "bob@example.com", "code": "WRONG999"},
            headers={"X-CSRF-Token": bob_csrf},
        )
        assert bad_otp.status_code == 400
    assert (
        bob_client.post(
            "/api/share/verify-email",
            json={"email": "bob@example.com", "code": chal_code},
            headers={"X-CSRF-Token": bob_csrf},
        ).status_code
        == 400
    )

    # Request a fresh code, verify Bob cleanly via token -> replay fails
    assert (
        bob_client.post(
            "/api/share/request-verification",
            json={"email": "bob@example.com"},
            headers={"X-CSRF-Token": bob_csrf},
        ).status_code
        == 200
    )
    chal_tok_2, chal_code_2 = _extract_auth_token(mock_transport.sent_messages[-1].text_body)
    verified = bob_client.post(
        "/api/share/verify-email",
        json={"email": "bob@example.com", "code": chal_code_2},
        headers={"X-CSRF-Token": bob_csrf},
    )
    assert verified.status_code == 200
    assert verified.get_json()["email_verified"] is True

    # Replay fails
    assert (
        bob_client.post(
            "/api/share/verify-email",
            json={"token": chal_tok_2},
            headers={"X-CSRF-Token": bob_csrf},
        ).status_code
        == 400
    )

    # Wrong file password -> generic DECRYPTION_FAILED and ZERO plaintext released
    wrong_pw = bob_client.post(
        "/api/share/verify-password",
        json={"password": "definitely-wrong-password"},
        headers={"X-CSRF-Token": bob_csrf},
    )
    assert wrong_pw.status_code == 400
    assert wrong_pw.get_json()["error"]["code"] == "DECRYPTION_FAILED"
    assert file_secret not in wrong_pw.data

    # Correct file password verifies cryptographic authentication WITHOUT returning plaintext
    good_pw = bob_client.post(
        "/api/share/verify-password",
        json={"password": doc_pw},
        headers={"X-CSRF-Token": bob_csrf},
    )
    assert good_pw.status_code == 200
    pw_json = good_pw.get_json()
    assert pw_json["password_verified"] is True
    assert pw_json["unlock_expires_at"] is not None
    assert file_secret not in good_pw.data
    assert b"Classified" not in good_pw.data

    # Confirm neither password nor derived key nor plaintext was persisted in DB
    db_bytes = open(sharing_app.extensions["cryptx_db"].db_path, "rb").read()
    assert doc_pw.encode("utf-8") not in db_bytes
    assert b"Classified text bytes" not in db_bytes

    # Short-lived password unlock expires after SHARE_UNLOCK_TTL_SECONDS (900s)
    fake_clock.advance(905)
    status_after_ttl = bob_client.get("/api/share/access").get_json()["share"]
    assert status_after_ttl["email_verified"] is True
    assert status_after_ttl["password_unlocked"] is False

    # Underlying file deletion immediately denies subsequent recipient access
    file_id = share_res.get_json()["file"]["id"]
    owner_id = sharing_app.extensions["cryptx_identity_repo"].get_user_by_email("sender@example.com").id
    sharing_app.extensions["cryptx_file_service"].delete_owned_file(file_id=file_id, owner_id=owner_id)
    assert bob_client.get("/api/share/access").status_code == 404


def test_signed_in_account_acceptance_blocks_wrong_account_and_tampered_package(
    sharing_app, sharing_client, mock_transport
):
    """Wrong signed-in user cannot accept an invitation; tampered package fails password gate."""
    sender_csrf = _sign_in(sharing_client, mock_transport, "sender@example.com")
    share_res = _share_upload(
        sharing_client,
        sender_csrf,
        recipients="bob@example.com",
        password="original-doc-password-123",
    )
    file_id = share_res.get_json()["file"]["id"]
    bob_tok = _extract_share_token(mock_transport.sent_messages[-1].text_body)

    # Eve signs in with her own verified account and tries to accept Bob's link
    eve_client = sharing_app.test_client()
    eve_csrf = _sign_in(eve_client, mock_transport, "eve@example.com")
    eve_client.get(f"/share/{bob_tok}")
    eve_accept = eve_client.post(
        "/api/share/verify-account",
        headers={"X-CSRF-Token": eve_csrf},
    )
    assert eve_accept.status_code == 403
    assert eve_accept.get_json()["error"]["code"] == "ACCESS_DENIED"

    # Bob signs in with HIS matching verified account -> verify-account binds grant
    bob_client = sharing_app.test_client()
    bob_csrf = _sign_in(bob_client, mock_transport, "bob@example.com")
    bob_client.get(f"/share/{bob_tok}")
    bob_accept = bob_client.post(
        "/api/share/verify-account",
        headers={"X-CSRF-Token": bob_csrf},
    )
    assert bob_accept.status_code == 200
    assert bob_accept.get_json()["email_verified"] is True

    # Simulate tampered .cryptx object on disk -> file-password gate fails generically
    storage: LocalPrivateStorage = sharing_app.extensions["cryptx_storage"]
    stored = sharing_app.extensions["cryptx_stored_files_repo"].get_stored_file(file_id)
    raw_pkg = bytearray(storage.get_object(stored.encrypted_storage_key))
    raw_pkg[-1] ^= 0x01
    storage.put_object(stored.encrypted_storage_key, bytes(raw_pkg))

    tamper_res = bob_client.post(
        "/api/share/verify-password",
        json={"password": "original-doc-password-123"},
        headers={"X-CSRF-Token": bob_csrf},
    )
    assert tamper_res.status_code == 400
    assert tamper_res.get_json()["error"]["code"] == "DECRYPTION_FAILED"


def test_email_delivery_timeout_and_interrupted_invitation_outbox_recovery(
    sharing_app, sharing_client, mock_transport, fake_clock
):
    """
    SMTP failure or timeout (after possible remote acceptance without local confirmation) marks
    invitation delivery_failed honestly; interrupted pending recovery rotates invitation tokens.
    """
    sender_csrf = _sign_in(sharing_client, mock_transport, "sender@example.com")

    # Simulate timeout where SMTP may have queued mail but CryptX did not receive confirmation
    mock_transport.queue_failure(socket.timeout("Timed out waiting for SMTP 250 OK"))
    fail_res = _share_upload(
        sharing_client,
        sender_csrf,
        recipients="bob@example.com",
    )
    assert fail_res.status_code == 503
    fail_body = fail_res.get_json()
    assert fail_body["success"] is False
    assert fail_body["invitations"][0]["invitation_status"] == "delivery_failed"
    assert fail_body["invitations"][0]["delivery_status"] == "failed"
    assert fail_body["invitations"][0]["invitation_url"] is None

    file_id = fail_body["file"]["id"]
    inv_id = fail_body["invitations"][0]["id"]

    # Delivery_failed invitation itself cannot be opened until reissued cleanly
    share_repo: ShareRepository = sharing_app.extensions["cryptx_share_repo"]
    assert share_repo.list_file_invitations(file_id, sharing_app.extensions["cryptx_identity_repo"].get_user_by_email("sender@example.com").id)[0].invitation_status == "delivery_failed"

    # Safe reissue rotates token hash and delivers cleanly
    reissue = sharing_client.post(
        f"/api/shares/{file_id}/recipients/{inv_id}/reissue",
        headers={"X-CSRF-Token": sender_csrf},
    )
    assert reissue.status_code == 200
    assert reissue.get_json()["invitation"]["delivery_status"] == "delivered"
    reissued_tok = _extract_share_token(mock_transport.sent_messages[-1].text_body)

    # Now simulate a mid-send crash leaving an active invitation's outbox row stuck in 'pending'
    owner_id = sharing_app.extensions["cryptx_identity_repo"].get_user_by_email("sender@example.com").id
    stale_bundle = share_repo.create_invitations_with_outbox(
        file_id=file_id,
        owner_id=owner_id,
        recipient_emails=["crashed@example.com"],
        allow_view=True,
        allow_download=False,
        expires_at="2030-01-01T00:00:00.000000Z",
        subject="Crash test",
    )[0]
    stale_tok = stale_bundle.raw_token

    fake_clock.advance(130)
    recovery = recover_interrupted_outbox(
        sharing_app.extensions["cryptx_db"],
        mock_transport,
        public_base_url="https://share.cryptx.test",
        hmac_secret=sharing_app.extensions["cryptx_auth"].secret_key,
        pending_grace_seconds=120,
        clock=fake_clock,
    )
    assert recovery.superseded_outbox_ids == [stale_bundle.outbox.id]
    assert len(recovery.delivered_new_outbox_ids) == 1

    recovered_tok = _extract_share_token(mock_transport.sent_messages[-1].text_body)
    assert recovered_tok != stale_tok

    # Pre-crash stale token is permanently invalid; recovered token succeeds
    c_client = sharing_app.test_client()
    assert c_client.get(f"/share/{stale_tok}", follow_redirects=True).status_code == 404
    assert c_client.get(f"/share/{recovered_tok}", follow_redirects=True).status_code == 200


def test_url_token_leakage_mitigations_csrf_rate_limits_and_log_redaction(
    sharing_app, sharing_client, mock_transport, caplog
):
    """Verify URL token exchange, CSP/referrer/cache headers, open-redirect safety, and log scrubbing."""
    sender_csrf = _sign_in(sharing_client, mock_transport, "sender@example.com")
    share_res = _share_upload(
        sharing_client,
        sender_csrf,
        recipients="bob@example.com",
    )
    bob_tok = _extract_share_token(mock_transport.sent_messages[-1].text_body)

    # CSRF check rejects state-changing share calls missing valid token
    assert (
        sharing_client.post(
            "/api/shares",
            data={"file": (io.BytesIO(b"x"), "a.txt")},
            content_type="multipart/form-data",
        ).status_code
        == 403
    )

    # Opening /share/<token>?next=https://evil.test ignores external next (no open redirect)
    bob_client = sharing_app.test_client()
    with caplog.at_level(logging.INFO):
        sharing_app.logger.info("Request path /share/%s and ?token=%s", bob_tok, "secret-chal-999")
        logging.getLogger("werkzeug").info(
            '127.0.0.1 - - "GET /share/%s HTTP/1.1" 302 -', bob_tok
        )

    full_logs = "\n".join(r.getMessage() for r in caplog.records)
    assert bob_tok not in full_logs
    assert "secret-chal-999" not in full_logs
    assert "/share/[REDACTED]" in full_logs
    assert "?token=[REDACTED]" in full_logs

    landing = bob_client.get(f"/share/{bob_tok}?next=https://evil.example.com", follow_redirects=False)
    assert landing.status_code == 302
    assert landing.headers["Location"].endswith("/share/access")
    assert "evil.example.com" not in landing.headers["Location"]
    assert landing.headers.get("Cache-Control") == "no-store"
    assert landing.headers.get("Referrer-Policy") == "no-referrer"
    assert landing.headers.get("X-Content-Type-Options") == "nosniff"

    # Exchanged page /share/access carries strict CSP, no raw token in body/title, and loads cleanly
    access_page = bob_client.get("/share/access")
    assert access_page.status_code == 200
    html = access_page.get_data(as_text=True)
    assert bob_tok not in html
    csp = access_page.headers.get("Content-Security-Policy", "")
    assert "script-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp

    # Persistent rate limit on request-verification protects share from email bombing
    bob_csrf = bob_client.get("/api/auth/csrf").get_json()["csrf_token"]
    for _ in range(5):
        assert (
            bob_client.post(
                "/api/share/request-verification",
                json={"email": "bob@example.com"},
                headers={"X-CSRF-Token": bob_csrf},
            ).status_code
            == 200
        )
    limited = bob_client.post(
        "/api/share/request-verification",
        json={"email": "bob@example.com"},
        headers={"X-CSRF-Token": bob_csrf},
    )
    assert limited.status_code == 429
    assert limited.get_json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"

    # Unverified /api/share/access does NOT leak sender_email or file_size prior to verification
    pre_status = bob_client.get("/api/share/access").get_json()["share"]
    assert pre_status["sender_email"] is None
    assert pre_status["file_size"] is None
    assert "sender@example.com" not in bob_client.get("/share/access").get_data(as_text=True)

    # Staged /share/verify-challenge?token=... exchanges verification token to HttpOnly cookie & strips URL
    chal_tok, _ = _extract_auth_token(mock_transport.sent_messages[-1].text_body)
    chal_land = bob_client.get(f"/share/verify-challenge?token={chal_tok}", follow_redirects=False)
    assert chal_land.status_code == 302
    assert chal_land.headers["Location"].endswith("/share/access")
    assert chal_tok not in bob_client.get("/share/access").get_data(as_text=True)

    confirm_staged = bob_client.post("/api/share/verify-email", json={}, headers={"X-CSRF-Token": bob_csrf})
    assert confirm_staged.status_code == 200
    assert confirm_staged.get_json()["email_verified"] is True

    # Sender info is safely visible only after recipient verification succeeds
    post_status = bob_client.get("/api/share/access").get_json()["share"]
    assert post_status["sender_email"] == "sender@example.com"
    assert post_status["file_size"] == len(b"%PDF-1.4\nConfidential Document\n%%EOF")


def test_oversized_share_upload_and_share_creation_rate_limit(
    sharing_app, sharing_client, mock_transport
):
    """Uploads over 20 MiB fail safely; excessive share creation hits persistent rate limits."""
    from crypto import MAX_PLAINTEXT_BYTES

    csrf = _sign_in(sharing_client, mock_transport, "quota@example.com")
    oversized = _share_upload(
        sharing_client,
        csrf,
        content=b"A" * (MAX_PLAINTEXT_BYTES + 1),
        filename="too-big.bin",
        recipients="bob@example.com",
    )
    assert oversized.status_code == 413
    assert oversized.get_json()["error"]["code"] == "FILE_TOO_LARGE"
    assert sharing_app.extensions["cryptx_storage"].list_objects() == []

    # Oversized upload consumed slot 1 before bounded read; allow 2 valid uploads then block #4
    sharing_app.config["SHARE_RATE_LIMIT_MAX"] = 3
    assert _share_upload(sharing_client, csrf, recipients="bob@example.com").status_code == 201
    assert _share_upload(sharing_client, csrf, recipients="carol@example.com").status_code == 201
    blocked = _share_upload(sharing_client, csrf, recipients="dave@example.com")
    assert blocked.status_code == 429
    assert blocked.get_json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"

