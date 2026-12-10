"""Stage 7E tests for protected recipient PDF viewing, permitted downloads, and authorization."""

from __future__ import annotations

import io
import logging
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from crypto import MAX_PLAINTEXT_BYTES, decrypt_package
from sharing import redact_sensitive_text
from sharing.models import ShareRepository


def _extract_auth_token(email_body: str) -> str:
    token_line = [ln for ln in email_body.splitlines() if "token=" in ln][0]
    return token_line.split("token=", 1)[1].strip()


def _extract_share_token(email_body: str) -> str:
    line = [ln for ln in email_body.splitlines() if "/share/" in ln][0].strip()
    return line.rsplit("/share/", 1)[1].strip()


def _extract_recipient_code(email_body: str) -> str:
    return email_body.split("One-Time Verification Code:\n", 1)[1].splitlines()[0].strip()


def _sign_in(client, transport, email: str) -> str:
    csrf = client.get("/api/auth/csrf").get_json()["csrf_token"]
    req = client.post(
        "/api/auth/request-link",
        json={"email": email},
        headers={"X-CSRF-Token": csrf},
    )
    assert req.status_code == 200
    tok = _extract_auth_token(transport.sent_messages[-1].text_body)
    ver = client.post(
        "/api/auth/verify",
        json={"token": tok},
        headers={"X-CSRF-Token": csrf},
    )
    assert ver.status_code == 200
    return ver.get_json()["csrf_token"]


def _create_share(
    app,
    transport,
    *,
    owner_email: str = "alice@example.com",
    recipient_email: str = "bob@example.com",
    filename: str = "contract.pdf",
    content: bytes = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n",
    password: str = "correct-horse-battery-123",
    allow_view: str = "true",
    allow_download: str = "false",
    expiry_option: str = "7d",
) -> tuple[str, str, str]:
    owner_client = app.test_client()
    csrf = _sign_in(owner_client, transport, owner_email)
    res = owner_client.post(
        "/api/shares",
        data={
            "file": (io.BytesIO(content), filename, "application/pdf"),
            "password": password,
            "recipients": recipient_email,
            "expiry_option": expiry_option,
            "allow_view": allow_view,
            "allow_download": allow_download,
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf},
    )
    assert res.status_code == 201
    payload = res.get_json()
    file_id = payload["file"]["id"]
    inv_id = payload["invitations"][0]["id"]
    raw_share_token = _extract_share_token(transport.sent_messages[-1].text_body)
    return raw_share_token, file_id, inv_id


def _prepare_verified_recipient(
    app,
    transport,
    *,
    raw_share_token: str,
    recipient_email: str = "bob@example.com",
    file_password: str | None = "correct-horse-battery-123",
    use_signed_in_account: bool = False,
):
    client = app.test_client()
    if use_signed_in_account:
        _sign_in(client, transport, recipient_email)

    land = client.get(f"/share/{raw_share_token}")
    assert land.status_code == 302
    assert land.headers["Location"].endswith("/share/access")

    csrf = client.get("/api/auth/csrf").get_json()["csrf_token"]
    if use_signed_in_account:
        ver = client.post("/api/share/verify-account", json={}, headers={"X-CSRF-Token": csrf})
        assert ver.status_code == 200
    else:
        req = client.post(
            "/api/share/request-verification",
            json={"email": recipient_email},
            headers={"X-CSRF-Token": csrf},
        )
        assert req.status_code == 200
        code = _extract_recipient_code(transport.sent_messages[-1].text_body)
        ver = client.post(
            "/api/share/verify-email",
            json={"email": recipient_email, "code": code},
            headers={"X-CSRF-Token": csrf},
        )
        assert ver.status_code == 200

    if file_password is not None:
        pw = client.post(
            "/api/share/verify-password",
            json={"password": file_password},
            headers={"X-CSRF-Token": csrf},
        )
        assert pw.status_code == 200

    return client, csrf


def test_authorized_pdf_viewing_headers_framing_and_audit_events(
    sharing_app, sharing_client, mock_transport
):
    """Authorized PDF views stream inline with SAMEORIGIN + CSP; global DENY remains elsewhere."""
    pdf_bytes = b"%PDF-1.4\n%CryptX Stage 7E PDF Test\n%%EOF\n"
    raw_token, _file_id, inv_id = _create_share(
        sharing_app,
        mock_transport,
        filename="Board_Report.pdf",
        content=pdf_bytes,
        allow_view="true",
        allow_download="false",
    )

    # Verify global X-Frame-Options: DENY across main app routes
    for path in ("/", "/encrypt", "/auth", "/share-file"):
        resp = sharing_client.get(path)
        assert resp.status_code == 200
        assert resp.headers.get("X-Frame-Options") == "DENY"

    # Recipient verified email, BEFORE password unlock -> view & download blocked with 403
    recip_client, csrf = _prepare_verified_recipient(
        sharing_app,
        mock_transport,
        raw_share_token=raw_token,
        file_password=None,
    )
    assert recip_client.get("/share/view").status_code == 403
    locked_api = recip_client.post(
        "/api/share/view",
        json={"password": "correct-horse-battery-123"},
        headers={"X-CSRF-Token": csrf},
    )
    assert locked_api.status_code == 403
    assert locked_api.get_json()["error"]["code"] == "PASSWORD_VERIFICATION_REQUIRED"
    assert locked_api.headers.get("X-Frame-Options") == "DENY"

    # Unlock file password
    unlock = recip_client.post(
        "/api/share/verify-password",
        json={"password": "correct-horse-battery-123"},
        headers={"X-CSRF-Token": csrf},
    )
    assert unlock.status_code == 200

    # Dedicated viewer landing /share/<token>/view strips token into cookie & redirects to /share/view
    tok_view_land = recip_client.get(f"/share/{raw_token}/view")
    assert tok_view_land.status_code == 302
    assert tok_view_land.headers["Location"].endswith("/share/view")
    assert raw_token not in tok_view_land.headers["Location"]

    # Viewer page HTML preserves strict DENY, frame-src 'self', frame-ancestors 'none', no download UI
    view_page = recip_client.get("/share/view")
    assert view_page.status_code == 200
    assert view_page.headers.get("X-Frame-Options") == "DENY"
    assert view_page.headers.get("Cache-Control") == "no-store"
    assert view_page.headers.get("Referrer-Policy") == "no-referrer"
    page_csp = view_page.headers.get("Content-Security-Policy", "")
    assert "frame-ancestors 'none'" in page_csp
    assert "frame-src 'self'" in page_csp
    page_html = view_page.get_data(as_text=True)
    assert 'id="viewer-download-form"' not in page_html
    assert "Downloads Disabled by Sender" in page_html

    # Narrowly scoped PDF stream endpoint serves inline PDF with SAMEORIGIN + frame-ancestors 'self'
    pdf_resp = recip_client.post(
        "/api/share/view",
        data={"csrf_token": csrf, "password": "correct-horse-battery-123"},
    )
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers.get("Content-Type") == "application/pdf"
    assert pdf_resp.headers.get("Content-Disposition", "").startswith("inline;")
    assert "Board_Report.pdf" in pdf_resp.headers.get("Content-Disposition", "")
    assert pdf_resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert pdf_resp.headers.get("Cache-Control") == "no-store"
    assert pdf_resp.headers.get("Referrer-Policy") == "no-referrer"
    assert pdf_resp.headers.get("X-Frame-Options") == "SAMEORIGIN"
    pdf_csp = pdf_resp.headers.get("Content-Security-Policy", "")
    assert "frame-ancestors 'self'" in pdf_csp
    assert "script-src 'none'" in pdf_csp
    assert pdf_resp.get_data() == pdf_bytes

    # Failed /api/share/view (wrong password) keeps DENY rather than SAMEORIGIN
    bad_pw_view = recip_client.post(
        "/api/share/view",
        json={"password": "wrong-password-12345"},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad_pw_view.status_code == 400
    assert bad_pw_view.headers.get("X-Frame-Options") == "DENY"

    # Audit events check
    share_repo: ShareRepository = sharing_app.extensions["cryptx_share_repo"]
    events = share_repo.list_access_events(inv_id)
    assert any(ev.event_type == "VIEW_GRANTED" and ev.outcome == "success" for ev in events)
    assert any(
        ev.event_type == "ACCESS_DENIED"
        and ev.outcome == "failure"
        and ev.reason_code == "PASSWORD_VERIFICATION_REQUIRED"
        for ev in events
    )


def test_pdf_signature_and_non_pdf_inline_rejection(sharing_app, mock_transport):
    """Inline preview rejects fake-%PDF- files and non-PDF types; download remains safe attachment."""
    # 1. Spoofed .pdf filename carrying HTML script payload
    spoof_bytes = b"<html><script>alert(1)</script></html>"
    spoof_token, _f1, spoof_inv = _create_share(
        sharing_app,
        mock_transport,
        filename="spoofed.pdf",
        content=spoof_bytes,
        allow_view="true",
        allow_download="true",
    )
    c1, csrf1 = _prepare_verified_recipient(sharing_app, mock_transport, raw_share_token=spoof_token)
    bad_sig = c1.post(
        "/api/share/view",
        json={"password": "correct-horse-battery-123"},
        headers={"X-CSRF-Token": csrf1},
    )
    assert bad_sig.status_code == 415
    assert bad_sig.get_json()["error"]["code"] == "INLINE_PREVIEW_UNSUPPORTED"
    assert bad_sig.headers.get("X-Frame-Options") == "DENY"
    assert b"<script>" not in bad_sig.get_data()

    # 2. Active web formats (.html, .svg, .xml, .txt) must NEVER render inline
    for fname, body in (
        ("payload.html", b"<!doctype html><script>alert(1)</script>"),
        ("icon.svg", b"<svg onload='alert(1)'></svg>"),
        ("feed.xml", b"<?xml version='1.0'?><root/>"),
        ("readme.txt", b"Plain text notes."),
    ):
        tok, _fid, inv_id = _create_share(
            sharing_app,
            mock_transport,
            filename=fname,
            content=body,
            allow_view="true",
            allow_download="true",
        )
        c_file, csrf_file = _prepare_verified_recipient(
            sharing_app, mock_transport, raw_share_token=tok
        )
        view_res = c_file.post(
            "/api/share/view",
            json={"password": "correct-horse-battery-123"},
            headers={"X-CSRF-Token": csrf_file},
        )
        assert view_res.status_code == 415
        assert view_res.get_json()["error"]["code"] == "INLINE_PREVIEW_UNSUPPORTED"
        assert view_res.headers.get("X-Frame-Options") == "DENY"

        # Permitted download serves strictly as attachment octet-stream with nosniff + no-store
        dl_res = c_file.post(
            "/api/share/download",
            json={"password": "correct-horse-battery-123"},
            headers={"X-CSRF-Token": csrf_file},
        )
        assert dl_res.status_code == 200
        assert dl_res.headers.get("Content-Type") == "application/octet-stream"
        assert dl_res.headers.get("Content-Disposition", "").startswith("attachment;")
        assert fname in dl_res.headers.get("Content-Disposition", "")
        assert dl_res.headers.get("X-Content-Type-Options") == "nosniff"
        assert dl_res.headers.get("Cache-Control") == "no-store"
        assert dl_res.headers.get("Referrer-Policy") == "no-referrer"
        assert dl_res.headers.get("X-Frame-Options") == "DENY"
        assert dl_res.get_data() == body

        events = sharing_app.extensions["cryptx_share_repo"].list_access_events(inv_id)
        assert any(
            ev.event_type == "ACCESS_DENIED" and ev.reason_code == "INLINE_PREVIEW_NON_PDF"
            for ev in events
        )
        assert any(ev.event_type == "DOWNLOAD_INITIATED" and ev.outcome == "success" for ev in events)

    spoof_events = sharing_app.extensions["cryptx_share_repo"].list_access_events(spoof_inv)
    assert any(
        ev.event_type == "ACCESS_DENIED" and ev.reason_code == "INVALID_PDF_SIGNATURE"
        for ev in spoof_events
    )


def test_all_four_permission_combinations_enforced_server_side(sharing_app, mock_transport):
    """All 4 combinations of (allow_view, allow_download) are enforced strictly on server."""
    pdf_bytes = b"%PDF-1.7\nMatrix Permission Check\n%%EOF\n"
    pw = "correct-horse-battery-123"

    # Combo 1: allow_view=1, allow_download=1 -> both succeed
    tok1, _f1, _i1 = _create_share(
        sharing_app,
        mock_transport,
        filename="matrix1.pdf",
        content=pdf_bytes,
        allow_view="true",
        allow_download="true",
    )
    c1, csrf1 = _prepare_verified_recipient(sharing_app, mock_transport, raw_share_token=tok1)
    assert c1.get("/share/view").status_code == 200
    assert c1.post("/api/share/view", json={"password": pw}, headers={"X-CSRF-Token": csrf1}).status_code == 200
    dl1 = c1.post("/api/share/download", json={"password": pw}, headers={"X-CSRF-Token": csrf1})
    assert dl1.status_code == 200
    assert dl1.get_data() == pdf_bytes

    # Combo 2: allow_view=1, allow_download=0 -> view works, download rejected 403
    tok2, _f2, inv2 = _create_share(
        sharing_app,
        mock_transport,
        filename="matrix2.pdf",
        content=pdf_bytes,
        allow_view="true",
        allow_download="false",
    )
    c2, csrf2 = _prepare_verified_recipient(sharing_app, mock_transport, raw_share_token=tok2)
    assert c2.get("/share/view").status_code == 200
    assert c2.post("/api/share/view", json={"password": pw}, headers={"X-CSRF-Token": csrf2}).status_code == 200
    dl2 = c2.post("/api/share/download", json={"password": pw}, headers={"X-CSRF-Token": csrf2})
    assert dl2.status_code == 403
    assert dl2.get_json()["error"]["code"] == "ACCESS_DENIED"
    assert any(
        ev.reason_code == "DOWNLOAD_DISABLED"
        for ev in sharing_app.extensions["cryptx_share_repo"].list_access_events(inv2)
    )

    # Combo 3: allow_view=0, allow_download=1 -> view rejected 403, download succeeds independently
    tok3, _f3, inv3 = _create_share(
        sharing_app,
        mock_transport,
        filename="matrix3.pdf",
        content=pdf_bytes,
        allow_view="false",
        allow_download="true",
    )
    c3, csrf3 = _prepare_verified_recipient(sharing_app, mock_transport, raw_share_token=tok3)
    assert c3.get("/share/view").status_code == 403
    v3 = c3.post("/api/share/view", json={"password": pw}, headers={"X-CSRF-Token": csrf3})
    assert v3.status_code == 403
    assert v3.get_json()["error"]["code"] == "ACCESS_DENIED"
    dl3 = c3.post("/api/share/download", json={"password": pw}, headers={"X-CSRF-Token": csrf3})
    assert dl3.status_code == 200
    assert dl3.get_data() == pdf_bytes
    assert any(
        ev.reason_code == "VIEW_DISABLED"
        for ev in sharing_app.extensions["cryptx_share_repo"].list_access_events(inv3)
    )

    # Combo 4: allow_view=0, allow_download=0 -> share API rejects creating powerless invite;
    # and if an existing DB invitation has both flags disabled, both view and download return 403.
    owner_client = sharing_app.test_client()
    owner_csrf = _sign_in(owner_client, mock_transport, "alice@example.com")
    none_perm = owner_client.post(
        "/api/shares",
        data={
            "file": (io.BytesIO(pdf_bytes), "none.pdf", "application/pdf"),
            "password": pw,
            "recipients": "bob@example.com",
            "expiry_option": "7d",
            "allow_view": "false",
            "allow_download": "false",
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert none_perm.status_code == 400

    tok4, _f4, inv4 = _create_share(
        sharing_app,
        mock_transport,
        filename="matrix4.pdf",
        content=pdf_bytes,
        allow_view="true",
        allow_download="false",
    )
    c4, csrf4 = _prepare_verified_recipient(sharing_app, mock_transport, raw_share_token=tok4)
    with sharing_app.extensions["cryptx_db"].transaction() as conn:
        conn.execute(
            "UPDATE share_invitations SET allow_view = 0, allow_download = 0 WHERE id = ?",
            (inv4,),
        )
    assert c4.get("/share/view").status_code == 403
    assert c4.post("/api/share/view", json={"password": pw}, headers={"X-CSRF-Token": csrf4}).status_code == 403
    assert c4.post("/api/share/download", json={"password": pw}, headers={"X-CSRF-Token": csrf4}).status_code == 403


def test_revocation_and_expiry_block_outstanding_unlocked_sessions_immediately(
    sharing_app, mock_transport, fake_clock
):
    """Sender revocation or clock expiration immediately kills already-unlocked access."""
    pdf_bytes = b"%PDF-1.5\nRevocable Content\n%%EOF\n"
    pw = "correct-horse-battery-123"
    tok, file_id, inv_id = _create_share(
        sharing_app,
        mock_transport,
        filename="revocable.pdf",
        content=pdf_bytes,
        allow_view="true",
        allow_download="true",
        expiry_option="1d",
    )
    recip_client, recip_csrf = _prepare_verified_recipient(
        sharing_app, mock_transport, raw_share_token=tok
    )
    # Recipient actively views successfully before revocation
    assert (
        recip_client.post(
            "/api/share/view",
            json={"password": pw},
            headers={"X-CSRF-Token": recip_csrf},
        ).status_code
        == 200
    )

    # Owner revokes this recipient immediately
    owner_client = sharing_app.test_client()
    owner_csrf = _sign_in(owner_client, mock_transport, "alice@example.com")
    rev = owner_client.post(
        f"/api/shares/{file_id}/recipients/{inv_id}/revoke",
        json={},
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert rev.status_code == 200

    # Existing unlocked browser session/cookies are blocked IMMEDIATELY on view & download
    assert recip_client.get("/share/view").status_code == 404
    rev_view = recip_client.post(
        "/api/share/view",
        json={"password": pw},
        headers={"X-CSRF-Token": recip_csrf},
    )
    rev_dl = recip_client.post(
        "/api/share/download",
        json={"password": pw},
        headers={"X-CSRF-Token": recip_csrf},
    )
    assert rev_view.status_code == 404
    assert rev_dl.status_code == 404
    assert rev_view.headers.get("X-Frame-Options") == "DENY"
    assert any(
        ev.reason_code == "INVITATION_REVOKED"
        for ev in sharing_app.extensions["cryptx_share_repo"].list_access_events(inv_id)
    )

    # Separate invitation: verify short unlock TTL and full invitation expiry enforcement
    tok_exp, _f2, inv_exp = _create_share(
        sharing_app,
        mock_transport,
        filename="expiring.pdf",
        content=pdf_bytes,
        allow_view="true",
        allow_download="true",
        expiry_option="1d",
    )
    c_exp, csrf_exp = _prepare_verified_recipient(
        sharing_app, mock_transport, raw_share_token=tok_exp
    )
    fake_clock.advance(950)  # Past 900s SHARE_UNLOCK_TTL_SECONDS
    assert (
        c_exp.post(
            "/api/share/view", json={"password": pw}, headers={"X-CSRF-Token": csrf_exp}
        ).status_code
        == 403
    )
    # Re-unlock succeeds while grant is still valid, then expire entire invitation at 1d+
    assert (
        c_exp.post(
            "/api/share/verify-password",
            json={"password": pw},
            headers={"X-CSRF-Token": csrf_exp},
        ).status_code
        == 200
    )
    fake_clock.advance(90000)
    assert (
        c_exp.post(
            "/api/share/download", json={"password": pw}, headers={"X-CSRF-Token": csrf_exp}
        ).status_code
        == 404
    )
    assert any(
        ev.reason_code == "INVITATION_EXPIRED"
        for ev in sharing_app.extensions["cryptx_share_repo"].list_access_events(inv_exp)
    )


def test_invalid_revoked_and_rotated_sessions_behavior(
    sharing_app, mock_transport, fake_clock
):
    """Session rotation preserves access cleanly, whereas logout/revoked/forged sessions block access."""
    pdf_bytes = b"%PDF-1.4\nSession Bound PDF\n%%EOF\n"
    pw = "correct-horse-battery-123"
    tok, _file_id, inv_id = _create_share(
        sharing_app,
        mock_transport,
        filename="session_bound.pdf",
        content=pdf_bytes,
        allow_view="true",
        allow_download="true",
    )
    c_acct, csrf = _prepare_verified_recipient(
        sharing_app,
        mock_transport,
        raw_share_token=tok,
        use_signed_in_account=True,
    )

    # Periodic session rotation must smoothly carry forward the bound grant's auth_session_id
    sharing_app.config["SESSION_ROTATE_INTERVAL_SECONDS"] = 300
    fake_clock.advance(305)
    view_html = c_acct.get("/share/view")
    assert view_html.status_code == 200
    rotated_csrf = c_acct.get("/api/auth/session").get_json()["csrf_token"]
    assert (
        c_acct.post(
            "/api/share/view",
            json={"password": pw},
            headers={"X-CSRF-Token": rotated_csrf},
        ).status_code
        == 200
    )

    # Logout revokes session server-side; stale/forged session cookies must fail closed (403)
    logout_res = c_acct.post("/api/auth/logout", json={}, headers={"X-CSRF-Token": rotated_csrf})
    assert logout_res.status_code == 200

    fresh_csrf = c_acct.get("/api/auth/csrf").get_json()["csrf_token"]
    assert c_acct.get("/share/view").status_code == 403
    assert (
        c_acct.post(
            "/api/share/download",
            json={"password": pw},
            headers={"X-CSRF-Token": fresh_csrf},
        ).status_code
        == 403
    )

    # Even an email-link verified recipient carrying a tampered/revoked cryptx_session cookie fails closed
    c_link, link_csrf = _prepare_verified_recipient(
        sharing_app, mock_transport, raw_share_token=tok, use_signed_in_account=False
    )
    c_link.set_cookie("cryptx_session", "revoked-or-forged-session-token-123456")
    forged_view = c_link.post(
        "/api/share/view",
        json={"password": pw},
        headers={"X-CSRF-Token": link_csrf},
    )
    assert forged_view.status_code == 403
    assert forged_view.get_json()["error"]["code"] == "ACCESS_DENIED"
    events = sharing_app.extensions["cryptx_share_repo"].list_access_events(inv_id)
    assert any(ev.reason_code == "INVALID_OR_REVOKED_SESSION" for ev in events)


def test_missing_object_corrupted_package_wrong_password_and_size_bounds(
    sharing_app, mock_transport, monkeypatch
):
    """Wrong passwords, tampered packages, deleted storage objects, and >20 MiB decrypts fail safely."""
    pdf_bytes = b"%PDF-1.4\nIntegrity Verified Content\n%%EOF\n"
    pw = "correct-horse-battery-123"
    tok, file_id, inv_id = _create_share(
        sharing_app,
        mock_transport,
        filename="integrity.pdf",
        content=pdf_bytes,
        allow_view="true",
        allow_download="true",
    )
    c, csrf = _prepare_verified_recipient(sharing_app, mock_transport, raw_share_token=tok)

    # 1. Wrong password on view & download -> generic 400 DECRYPTION_FAILED
    bad_v = c.post(
        "/api/share/view", json={"password": "wrong-password-attempt"}, headers={"X-CSRF-Token": csrf}
    )
    bad_d = c.post(
        "/api/share/download",
        json={"password": "wrong-password-attempt"},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad_v.status_code == 400
    assert bad_d.status_code == 400
    assert bad_v.get_json()["error"]["code"] == "DECRYPTION_FAILED"
    assert bad_d.get_json()["error"]["code"] == "DECRYPTION_FAILED"

    # 2. Enforce MAX_PLAINTEXT_BYTES guard cleanly before streaming oversized payload
    monkeypatch.setattr(
        "sharing.access_control.decrypt_package",
        lambda **_kwargs: SimpleNamespace(
            plaintext=b"%PDF-1.4\n" + (b"A" * MAX_PLAINTEXT_BYTES),
            filename="integrity.pdf",
        ),
    )
    too_big = c.post("/api/share/download", json={"password": pw}, headers={"X-CSRF-Token": csrf})
    assert too_big.status_code == 413
    assert too_big.get_json()["error"]["code"] == "FILE_TOO_LARGE"
    monkeypatch.undo()

    # 3. Corrupted ciphertext in private storage rejects safely without plaintext release
    stored = sharing_app.extensions["cryptx_stored_files_repo"].get_stored_file(file_id)
    assert stored is not None
    obj_path = (
        Path(sharing_app.config["STORAGE_PATH"]) / f"{stored.encrypted_storage_key}.cryptx"
    )
    raw_pkg = bytearray(obj_path.read_bytes())
    raw_pkg[-3] ^= 0xFF
    obj_path.write_bytes(bytes(raw_pkg))

    corrupt_v = c.post("/api/share/view", json={"password": pw}, headers={"X-CSRF-Token": csrf})
    corrupt_d = c.post("/api/share/download", json={"password": pw}, headers={"X-CSRF-Token": csrf})
    assert corrupt_v.status_code == 400
    assert corrupt_d.status_code == 400
    assert corrupt_v.get_json()["error"]["code"] == "DECRYPTION_FAILED"
    assert corrupt_d.get_json()["error"]["code"] == "DECRYPTION_FAILED"

    # 4. Deleted storage object rejects cleanly without revealing storage filesystem paths
    obj_path.unlink()
    miss_page = c.get("/share/view")
    miss_view = c.post("/api/share/view", json={"password": pw}, headers={"X-CSRF-Token": csrf})
    miss_dl = c.post("/api/share/download", json={"password": pw}, headers={"X-CSRF-Token": csrf})
    assert miss_page.status_code == 404
    assert miss_view.status_code == 404
    assert miss_dl.status_code == 404
    assert str(sharing_app.config["STORAGE_PATH"]) not in miss_dl.get_data(as_text=True)

    events = sharing_app.extensions["cryptx_share_repo"].list_access_events(inv_id)
    assert any(ev.reason_code == "STORAGE_OBJECT_MISSING" for ev in events)


def test_no_plaintext_or_secrets_persisted_across_db_storage_and_logs(
    sharing_app, mock_transport, caplog
):
    """Plaintext bytes, file passwords, and raw share tokens never persist in DB, disk, or logs."""
    sentinel_plaintext = b"%PDF-1.4\nCONFIDENTIAL-SENTINEL-PLAINTEXT-9941\n%%EOF\n"
    sentinel_password = "Super-Secret-File-Password-8821!"

    caplog.set_level(logging.INFO)
    tok, file_id, _inv_id = _create_share(
        sharing_app,
        mock_transport,
        filename="confidential.pdf",
        content=sentinel_plaintext,
        password=sentinel_password,
        allow_view="true",
        allow_download="true",
    )
    c, csrf = _prepare_verified_recipient(
        sharing_app,
        mock_transport,
        raw_share_token=tok,
        file_password=sentinel_password,
    )
    v_res = c.post("/api/share/view", json={"password": sentinel_password}, headers={"X-CSRF-Token": csrf})
    d_res = c.post(
        "/api/share/download",
        json={"password": sentinel_password},
        headers={"X-CSRF-Token": csrf},
    )
    assert v_res.status_code == 200
    assert d_res.status_code == 200
    assert d_res.get_data() == sentinel_plaintext

    # Confirm private storage contains only .cryptx package, never raw plaintext/password
    stored = sharing_app.extensions["cryptx_stored_files_repo"].get_stored_file(file_id)
    storage_root = Path(sharing_app.config["STORAGE_PATH"])
    stored_files = [p for p in storage_root.rglob("*") if p.is_file()]
    assert len(stored_files) == 1
    assert stored_files[0].name == f"{stored.encrypted_storage_key}.cryptx"
    raw_stored = stored_files[0].read_bytes()
    assert b"CONFIDENTIAL-SENTINEL-PLAINTEXT-9941" not in raw_stored
    assert sentinel_password.encode("utf-8") not in raw_stored
    # Confirm stored object is still intact authenticatable .cryptx v1
    assert decrypt_package(raw_stored, sentinel_password).plaintext == sentinel_plaintext

    # Confirm SQLite DB contains no plaintext marker, no password, and no raw share token
    db_bytes = Path(sharing_app.config["DATABASE_PATH"]).read_bytes()
    assert b"CONFIDENTIAL-SENTINEL-PLAINTEXT-9941" not in db_bytes
    assert sentinel_password.encode("utf-8") not in db_bytes
    assert tok.encode("utf-8") not in db_bytes

    # Confirm static/template directories gained zero plaintext files and logs leak zero secrets
    for static_file in Path(sharing_app.static_folder).rglob("*"):
        if static_file.is_file():
            assert b"CONFIDENTIAL-SENTINEL-PLAINTEXT-9941" not in static_file.read_bytes()
    assert "CONFIDENTIAL-SENTINEL-PLAINTEXT-9941" not in caplog.text
    assert sentinel_password not in caplog.text
    assert tok not in caplog.text


def test_fresh_browser_csrf_cookie_alignment_and_log_redaction(sharing_app, mock_transport):
    """Fresh browser visiting /share/<token> -> /share/access gets aligned pre-auth CSRF cookie & meta."""
    tok, _fid, _inv_id = _create_share(sharing_app, mock_transport)
    fresh_client = sharing_app.test_client()
    landing = fresh_client.get(f"/share/{tok}", follow_redirects=True)
    assert landing.status_code == 200
    html = landing.get_data(as_text=True)
    match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    assert match is not None
    rendered_csrf = match.group(1)

    req_ver = fresh_client.post(
        "/api/share/request-verification",
        json={"email": "bob@example.com"},
        headers={"X-CSRF-Token": rendered_csrf},
    )
    assert req_ver.status_code == 200

    assert redact_sensitive_text(f"GET /share/{tok} HTTP/1.1") == "GET /share/[REDACTED] HTTP/1.1"
    assert redact_sensitive_text(f"GET /share/{tok}/view HTTP/1.1") == "GET /share/[REDACTED]/view HTTP/1.1"
    assert redact_sensitive_text("POST /api/share/request-verification HTTP/1.1") == (
        "POST /api/share/request-verification HTTP/1.1"
    )
